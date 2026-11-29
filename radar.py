"""BountyRadar: watch Certificate Transparency for brand-new hosts in HackerOne programs' scopes.

    python radar.py programs [search]        list HackerOne programs that pay bounties
    python radar.py scope <handle>           show the parsed in-scope / out-of-scope rules
    python radar.py watch <handle> [...]     stream CT logs and alert in this terminal (one or more programs)

No database, no queue: one process reads the certstream WebSocket, matches every hostname against the
programs' scopes, and prints an alert (with a terminal bell) the first time a host is seen. Seen hosts are
kept in state/<handle>.json so restarts don't re-alert. Every first sighting is checked against certificate
history (Cert Spotter, confirmed with crt.sh): only hosts with no earlier certificate alert loudly, renewals
are shown dimmed.
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
import websockets

H1_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json"
ROOT = Path(__file__).resolve().parent
CACHE = ROOT / "cache"
STATE = ROOT / "state"
UA = "BountyRadar/0.1"  # identifies the tool, never the user
WEB_TYPES = {"URL", "WILDCARD", "API"}
KEYWORDS = ("dev", "staging", "stage", "stg", "test", "qa", "uat", "preprod", "beta", "internal", "admin",
            "jenkins", "gitlab", "grafana", "kibana", "vpn", "sso", "api", "old", "legacy", "backup",
            "debug", "sandbox")

# ------------------------------------------------------------------ terminal output
if os.name == "nt":
    os.system("")  # enables ANSI escape codes in the Windows console
_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if _COLOR else s


def now() -> str:
    return dt.datetime.now().strftime("%H:%M:%S")


# ------------------------------------------------------------------ scope parsing
@dataclass(frozen=True)
class Rule:
    kind: str      # exact | suffix | glob
    pattern: str   # host, base domain, or glob
    raw: str
    bounty: bool

    def matches(self, host: str) -> bool:
        if self.kind == "exact":
            return host == self.pattern
        if self.kind == "suffix":
            return host.endswith("." + self.pattern)
        return bool(glob_regex(self.pattern).match(host))


_GLOBS: dict[str, re.Pattern] = {}
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")


def glob_regex(pattern: str) -> re.Pattern:
    if pattern not in _GLOBS:
        # A leading * may span labels (*app.x.com); an inner * stays inside one label (*-prod.x.com).
        body = "".join(("[a-z0-9.-]*" if i == 0 else "[a-z0-9-]*") if ch == "*" else re.escape(ch)
                       for i, ch in enumerate(pattern))
        _GLOBS[pattern] = re.compile(f"^{body}$")
    return _GLOBS[pattern]


def valid_hostname(h: str) -> bool:
    return bool(_HOST.match(h))


def parse_scope_string(raw: str) -> list[tuple[str, str]]:
    """'https://API.x.com/v2', '*.x.com', '*-prod.x.com', 'a.x.com, b.x.com' -> [(kind, pattern)]."""
    out = []
    for part in re.split(r"[,\s]+", (raw or "").strip().lower()):
        s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", part)
        s = re.split(r"[/?#\\]", s, maxsplit=1)[0]
        s = s.rsplit("@", 1)[-1]
        s = re.sub(r":(\d+|\*)$", "", s)
        s = re.sub(r"<[^>]*>|\{[^}]*\}", "*", s)          # <your-tenant>.x.com -> *.x.com
        s = re.sub(r"\*+", "*", s).rstrip(".")
        if s.startswith("."):
            s = "*" + s
        if not s or s == "*" or "." not in s or not re.fullmatch(r"[a-z0-9.*_-]+", s):
            continue
        try:  # IPs and CIDRs are not hostnames
            ipaddress.ip_network(s, strict=False)
            continue
        except ValueError:
            pass
        if "*" not in s:
            if valid_hostname(s):
                out.append(("exact", s))
        elif s.startswith("*.") and "*" not in s[2:]:
            base = s[2:]
            if base.count(".") >= 1 and valid_hostname(base):  # refuses *.com
                out.append(("suffix", base))
        elif "." in s.rsplit("*", 1)[1].strip("."):          # needs a real domain after the last *
            out.append(("glob", s))
    return out


def build_rules(targets: list[dict]) -> list[Rule]:
    rules = []
    for t in targets:
        if t.get("asset_type") not in WEB_TYPES:
            continue
        for kind, pattern in parse_scope_string(t.get("asset_identifier", "")):
            rules.append(Rule(kind, pattern, t.get("asset_identifier", ""), bool(t.get("eligible_for_bounty"))))
    return list(dict.fromkeys(rules))


class Scope:
    def __init__(self, include: list[Rule], exclude: list[Rule]):
        self.include, self.exclude = include, exclude
        self.exact = {r.pattern: r for r in include if r.kind == "exact"}
        self.suffix = {r.pattern: r for r in include if r.kind == "suffix"}
        self.globs = [r for r in include if r.kind == "glob"]

    def match(self, host: str) -> Rule | None:
        rule = self.exact.get(host)
        if rule is None:
            labels = host.split(".")
            for i in range(1, len(labels) - 1):          # a.b.x.com -> b.x.com -> x.com
                rule = self.suffix.get(".".join(labels[i:]))
                if rule:
                    break
        if rule is None:
            rule = next((g for g in self.globs if g.matches(host)), None)
        if rule is None or any(x.matches(host) for x in self.exclude):  # exclusions win
            return None
        return rule


# ------------------------------------------------------------------ HackerOne data
def load_programs(refresh: bool = False) -> list[dict]:
    """Download hackerone_data.json (ETag-cached, refreshed at most hourly)."""
    CACHE.mkdir(exist_ok=True)
    data, etag = CACHE / "hackerone_data.json", CACHE / "hackerone_data.etag"
    fresh = data.exists() and time.time() - data.stat().st_mtime < 3600
    if refresh or not fresh:
        headers = {"User-Agent": UA}
        if data.exists() and etag.exists():
            headers["If-None-Match"] = etag.read_text().strip()
        try:
            print(c("2", f"[{now()}] fetching HackerOne scopes from bounty-targets-data..."), file=sys.stderr)
            r = httpx.get(H1_URL, headers=headers, timeout=60, follow_redirects=True)
            if r.status_code == 200:
                data.write_bytes(r.content)
                if r.headers.get("etag"):
                    etag.write_text(r.headers["etag"])
            elif r.status_code == 304:
                data.touch()
            else:
                r.raise_for_status()
        except httpx.HTTPError as e:
            if not data.exists():
                sys.exit(f"cannot download HackerOne data: {e}")
            print(c("33", f"[{now()}] download failed ({e}), using cached copy"), file=sys.stderr)
    return json.loads(data.read_text(encoding="utf-8"))


def find_program(programs: list[dict], handle: str) -> dict:
    h = handle.lower().removeprefix("https://hackerone.com/").strip("/")
    for p in programs:
        if p.get("handle", "").lower() == h:
            return p
    close = [p["handle"] for p in programs if h in p.get("handle", "").lower() or h in p.get("name", "").lower()]
    sys.exit(f"no HackerOne program with handle '{handle}'." + (f" Did you mean: {', '.join(close[:8])}" if close else ""))


def program_scope(p: dict) -> Scope:
    t = p.get("targets", {})
    include = build_rules([x for x in t.get("in_scope", []) if x.get("eligible_for_submission", True)])
    exclude = build_rules(t.get("out_of_scope", []))
    return Scope(include, exclude)


@dataclass(eq=False)
class Target:
    """One watched program: its scope, its seen hosts, and whether it pays."""
    handle: str
    name: str
    scope: Scope
    seen: "Seen"
    pays: bool


def _glob_key(pattern: str) -> str:
    """Domain every match of a glob must end with: '*-prod.x.com' -> 'x.com', 'api.*.x.com' -> 'x.com'."""
    tail = pattern.rsplit("*", 1)[1]
    return tail[tail.index(".") + 1:] if "." in tail else tail


class Index:
    """Matches a hostname against several programs at once, with dict lookups instead of a loop per program."""

    def __init__(self, targets: list[Target]):
        self.targets = targets
        self.exact: dict[str, list[tuple[Target, Rule]]] = {}
        self.suffix: dict[str, list[tuple[Target, Rule]]] = {}
        self.globs: dict[str, list[tuple[Target, Rule]]] = {}
        for t in targets:
            for r in t.scope.include:
                key = r.pattern if r.kind != "glob" else _glob_key(r.pattern)
                getattr(self, r.kind if r.kind != "glob" else "globs").setdefault(key, []).append((t, r))

    def match(self, host: str) -> tuple[Target, Rule] | None:
        labels = host.split(".")
        tails = [".".join(labels[i:]) for i in range(1, len(labels) - 1)]   # a.b.x.com -> b.x.com, x.com
        hits = list(self.exact.get(host, ()))
        for tail in tails:                                                   # most specific first
            hits += self.suffix.get(tail, ())
        for tail in tails + [labels[-1]]:
            hits += [(t, g) for t, g in self.globs.get(tail, ()) if g.matches(host)]
        for t, r in hits:
            if not any(x.matches(host) for x in t.scope.exclude):           # each program's exclusions win
                return t, r
        return None


# ------------------------------------------------------------------ scoring (explainable)
def score(host: str, rule: Rule, wildcard: bool, pays: bool) -> tuple[int, list[str]]:
    s, why = 20, []
    # words inside machine-made labels don't count: "ipv4-i-01a1...-use001-dev" is a CDN node, not a dev server
    words = [w for label in host.split(".") if not auto_generated(label) for w in label.split("-")]
    kw = [k for k in KEYWORDS if k in words]
    if kw:
        s += min(45, 15 * len(kw)); why.append("+".join(kw))
    if pays:
        s += 15
    if rule.bounty:
        s += 10; why.append("bounty-eligible")
    if wildcard:
        s += 10; why.append("wildcard cert")
    if any(auto_generated(l) for l in host.split(".")):
        s -= 20; why.append("auto-generated")
    return max(0, min(100, s)), why


_HEX_RUN = re.compile(r"[0-9a-f]{10,}")


def auto_generated(label: str) -> bool:
    """Machine-made labels: CDN nodes, cloud instance ids, hashes (ipv4-i-0cedbed2b44690810-sae001-ix).

    Only a long hex run with both digits and letters counts; length alone doesn't, or human-named hosts like
    fne023-westeurope-grafana would be hidden."""
    return any(re.search(r"\d", m) and re.search(r"[a-f]", m) for m in _HEX_RUN.findall(label))


# ------------------------------------------------------------------ state
class Seen:
    def __init__(self, handle: str):
        STATE.mkdir(exist_ok=True)
        self.path = STATE / f"{handle}.json"
        self.hosts: dict[str, str] = json.loads(self.path.read_text()) if self.path.exists() else {}
        self._dirty = False

    def add(self, host: str) -> bool:
        if host in self.hosts:
            return False
        self.hosts[host] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        self._dirty = True
        return True

    def save(self):
        if self._dirty:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.hosts, indent=0))
            tmp.replace(self.path)
            self._dirty = False


# ------------------------------------------------------------------ live terminal output
class Stats:
    """Counters shared by the stream reader, the history checker and the status line."""

    def __init__(self):
        self.certs = self.matches = self.skipped = 0  # skipped: first-seen but below --min-score
        self.counts = {"new": 0, "renewal": 0, "unknown": 0}
        self.rate = 0.0
        self.checking = ""   # name being looked up right now
        self.note = ""       # e.g. "connecting", "Cert Spotter rate limit, resuming in 40s"


_SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if (sys.stdout.encoding or "").lower().replace("-", "") == "utf8" else "-\\|/"


class Screen:
    """Alerts scroll up; on a terminal, one status line stays at the bottom and redraws in place."""

    def __init__(self, live: bool):
        self.live = live and sys.stdout.isatty()
        self.text = ""
        self.tick = 0

    def _draw(self):
        width = shutil.get_terminal_size((100, 20)).columns - 1
        sys.stdout.write("\r\033[K" + c("2", self.text[:width]))  # never wrap, or \r can't redraw it
        sys.stdout.flush()

    def line(self, s: str):
        if self.live:
            sys.stdout.write("\r\033[K")
        print(s, flush=True)
        if self.live and self.text:
            self._draw()

    def status(self, st: Stats, verify: bool):
        if not self.live:
            return
        self.tick += 1
        parts = [f"{_SPIN[self.tick % len(_SPIN)]} {st.certs:,} certificates ({st.rate:,.0f}/s)",
                 f"{st.matches} first-seen in scope"]
        if st.skipped:
            parts[-1] += f" (+{st.skipped} low-score hidden)"
        if verify:
            parts.append(f"{st.counts['new']} new, {st.counts['renewal']} renewals, {st.counts['unknown']} unverified")
        if st.note:
            parts.append(st.note)
        elif st.checking:
            parts.append(f"checking {st.checking}")
        self.text = "  |  ".join(parts)
        self._draw()

    def close(self):
        if self.live:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()


SCREEN = Screen(live=False)  # replaced by watch()


# ------------------------------------------------------------------ "is it really new?" check
CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
CRTSH = "https://crt.sh/"
RENEWAL_WINDOW = dt.timedelta(hours=48)  # a certificate older than this before detection means the host existed
MAX_PAGES = 5                            # Cert Spotter pages of 100 issuances, oldest first
MAX_ATTEMPTS = 3                         # rate-limit waits per host before it is shown as unverified


@dataclass
class Candidate:
    host: str          # without "*."
    wildcard: bool
    rule: Rule
    score: int
    why: list[str]
    detected: dt.datetime
    program: str = ""  # handle, shown when several programs are watched

    @property
    def name(self) -> str:
        return ("*." if self.wildcard else "") + self.host

    @property
    def cutoff(self) -> str:
        return (self.detected - RENEWAL_WINDOW).strftime("%Y-%m-%dT%H:%M:%S")


class LookupFailed(Exception):
    pass


class RateLimited(Exception):
    def __init__(self, wait: float):
        super().__init__(f"rate limited for {wait:.0f}s")
        self.wait = wait


def _older(row: dict, cutoff: str) -> bool:
    return (row.get("not_before") or "9")[:19] < cutoff  # "2026-08-01T00:00:00Z" and crt.sh's "2026-08-01T00:00:00"


def classify(rows: list[dict], cand: Candidate) -> tuple[str, str]:
    """rows: [{"dns_names": [...], "not_before": "..."}]. Only certificates naming this exact name count."""
    older = sorted(x["not_before"] for x in rows if cand.name in x.get("dns_names", []) and _older(x, cand.cutoff))
    if older:
        return "renewal", f"certificates since {older[0][:10]}, {len(older)} earlier"
    return "new", "no earlier certificate in CT"


async def certspotter_rows(client: httpx.AsyncClient, cand: Candidate) -> tuple[list[dict], bool]:
    """Cert Spotter issuances naming the candidate. Returns (rows, complete).

    Cert Spotter leaves out certificates that name only "*.base" (not "base") unless include_subdomains=true,
    so wildcard names are queried with subdomains and filtered to the exact "*.base" name by classify().
    """
    rows: list[dict] = []
    after = None
    for _ in range(MAX_PAGES):
        params = {"domain": cand.host, "include_subdomains": "true" if cand.wildcard else "false",
                  "expand": "dns_names"}
        if after:
            params["after"] = after
        try:
            r = await client.get(CERTSPOTTER, params=params)
        except httpx.HTTPError as e:
            raise LookupFailed(f"Cert Spotter unreachable ({type(e).__name__})") from e
        if r.status_code == 429:
            try:
                wait = float(r.headers.get("retry-after", 60))
            except ValueError:
                wait = 60.0
            raise RateLimited(min(max(wait, 5), 600))
        if r.status_code in (502, 503, 504):
            raise LookupFailed(f"Cert Spotter timed out (HTTP {r.status_code}), domain may be too large to check")
        if r.status_code != 200:
            raise LookupFailed(f"Cert Spotter HTTP {r.status_code}")
        try:
            page = r.json()
        except ValueError as e:
            raise LookupFailed("Cert Spotter returned no JSON") from e
        if not isinstance(page, list):
            raise LookupFailed("Cert Spotter returned an unexpected answer")
        rows += [{"dns_names": [n.lower() for n in x.get("dns_names", [])], "not_before": x.get("not_before") or ""}
                 for x in page]
        if len(page) < 100 or classify(rows, cand)[0] == "renewal":
            return rows, True
        after = page[-1].get("id")
    return rows, False  # more pages left: an older certificate could still be further on


async def crtsh_rows(client: httpx.AsyncClient, cand: Candidate) -> list[dict]:
    """crt.sh keeps expired certificates too (Cert Spotter only returns unexpired ones). Often slow or down."""
    q = "%." + cand.host if cand.wildcard else cand.host  # "%" is crt.sh's wildcard; it matches the literal "*."
    try:
        r = await client.get(CRTSH, params={"q": q, "output": "json"}, timeout=15)
    except httpx.HTTPError as e:
        raise LookupFailed(f"crt.sh unreachable ({type(e).__name__})") from e
    if r.status_code != 200 or "json" not in r.headers.get("content-type", ""):
        raise LookupFailed(f"crt.sh HTTP {r.status_code}")  # crt.sh answers 502 or an HTML error page when busy
    try:
        data = r.json() if r.content.strip() else []
    except ValueError as e:
        raise LookupFailed("crt.sh returned invalid JSON") from e
    if not isinstance(data, list):
        raise LookupFailed("crt.sh returned an unexpected answer")
    rows = []
    for x in data:
        names = [n.strip().lower() for n in (x.get("name_value") or "").split("\n")]
        if x.get("common_name"):
            names.append(str(x["common_name"]).lower())
        rows.append({"dns_names": names, "not_before": x.get("not_before") or ""})
    return rows


class History:
    """Decides new vs renewal for each candidate, with as few API calls as possible."""

    def __init__(self, client: httpx.AsyncClient):
        self.client = client
        self.known: dict[str, str] = {}  # name -> earliest not_before of an older certificate already seen

    def remember(self, rows: list[dict], cutoff: str):
        # A renewal certificate usually carries many names; one lookup answers for all of them.
        for x in rows:
            if _older(x, cutoff):
                for n in x["dns_names"]:
                    if n not in self.known or x["not_before"] < self.known[n]:
                        self.known[n] = x["not_before"]

    async def check(self, cand: Candidate) -> tuple[str, str]:
        if cand.name in self.known:
            return "renewal", f"certificates since {self.known[cand.name][:10]}, on a certificate already looked up"
        error = ""
        try:
            rows, complete = await certspotter_rows(self.client, cand)
        except LookupFailed as e:
            rows, complete, error = [], False, str(e)
        self.remember(rows, cand.cutoff)
        verdict, detail = classify(rows, cand)
        if verdict == "renewal":
            return verdict, detail
        if cand.wildcard:  # crt.sh can't look up "*.base" exactly, it returns every subdomain (too slow)
            if complete:
                return "new", "no earlier wildcard certificate in Cert Spotter"
            return "unknown", error or "too many certificates to check"
        # Cert Spotter says new (or could not answer): confirm with crt.sh, which also has expired certificates.
        try:
            crt = await crtsh_rows(self.client, cand)
        except LookupFailed as e:
            if complete:
                return "new", "no earlier certificate in Cert Spotter (crt.sh unavailable)"
            return "unknown", f"{error}; {e}" if error else f"too many certificates to check ({e})"
        self.remember(crt, cand.cutoff)
        verdict, detail = classify(crt, cand)
        if verdict == "renewal":
            return verdict, detail + " (crt.sh)"
        return "new", "no earlier certificate in CT (Cert Spotter + crt.sh)"


def alert(cand: Candidate, verdict: str, detail: str, bell: bool, only_new: bool):
    if verdict == "renewal":
        if not only_new:
            prog = f"  {cand.program}" if cand.program else ""
            SCREEN.line(c("2", f"[{now()}] renewal   {cand.score:3d}  {cand.name}{prog}  ({detail})"))
        return
    if verdict == "new":
        kind, col = ("NEW NAMESPACE" if cand.wildcard else "NEW HOST"), "1;32"
    else:
        kind, col = "UNVERIFIED", "1;33"
    SCREEN.line(f"{chr(7) if bell else ''}[{now()}] {c(col, f'{kind} {cand.score:3d}')}  {c('1', cand.name)}"
                + (f"  {c('35', cand.program)}" if cand.program else "")
                + f"  {c('2', 'rule ' + cand.rule.raw)}" + (f"  {c('36', ', '.join(cand.why))}" if cand.why else "")
                + f"  {c('2', '(' + detail + ')')}")


async def verifier(queue: asyncio.Queue, st: Stats, bell: bool, only_new: bool):
    headers = {"User-Agent": UA}
    if os.environ.get("CERTSPOTTER_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['CERTSPOTTER_TOKEN']}"
    async with httpx.AsyncClient(timeout=httpx.Timeout(20, connect=5), headers=headers) as client:
        history = History(client)
        while True:
            cand = await queue.get()
            st.checking = cand.name
            for attempt in range(1, MAX_ATTEMPTS + 1):
                try:
                    verdict, detail = await history.check(cand)
                    break
                except RateLimited as e:
                    verdict, detail = "unknown", "Cert Spotter rate limit, set CERTSPOTTER_TOKEN for more lookups"
                    if attempt == MAX_ATTEMPTS:
                        break
                    for left in range(int(e.wait), 0, -1):
                        st.note = f"Cert Spotter rate limit, resuming in {left}s ({queue.qsize() + 1} waiting)"
                        await asyncio.sleep(1)
                    st.note = ""
                except Exception as e:  # never let one odd answer stop the checker
                    verdict, detail = "unknown", f"history check error ({type(e).__name__})"
                    break
            st.checking = ""
            st.counts[verdict] += 1
            alert(cand, verdict, detail, bell, only_new)


async def ticker(st: Stats, targets: list[Target], verify: bool):
    """Redraws the status line twice a second; without a terminal (piped to a file), logs a line every minute."""
    last_t, last_n, last_log = time.monotonic(), 0, time.monotonic()
    while True:
        await asyncio.sleep(0.5)
        t = time.monotonic()
        if t - last_t >= 2:
            inst = (st.certs - last_n) / (t - last_t)
            st.rate = 0.5 * st.rate + 0.5 * inst if st.rate else inst
            last_t, last_n = t, st.certs
        SCREEN.status(st, verify)
        if t - last_log >= 60:
            last_log = t
            for tg in targets:
                tg.seen.save()
            if not SCREEN.live:
                extra = (f": {st.counts['new']} new, {st.counts['renewal']} renewals, {st.counts['unknown']} unverified"
                         if verify else "")
                hidden = f" (+{st.skipped} low-score hidden)" if st.skipped else ""
                SCREEN.line(f"[{now()}] {st.certs:,} certificates checked, {st.matches} first-seen in-scope hosts"
                            f"{hidden}{extra}")


# ------------------------------------------------------------------ watch
def domains_of(msg: dict) -> list[str]:
    if msg.get("message_type") != "certificate_update":
        return []
    return (msg.get("data", {}).get("leaf_cert") or {}).get("all_domains") or []


def make_targets(programs: list[dict]) -> list[Target]:
    targets = []
    for p in programs:
        scope = program_scope(p)
        if not scope.include:
            print(c("33", f"note: {p['handle']} has no hostname-based targets in scope, skipped"))
            continue
        targets.append(Target(p["handle"], p.get("name", p["handle"]), scope, Seen(p["handle"]),
                              bool(p.get("offers_bounties"))))
    if not targets:
        sys.exit("nothing to watch: no hostname-based targets in scope")
    return targets


async def watch(programs: list[dict], url: str, min_score: int, bell: bool, verify: bool, only_new: bool,
                live: bool = True):
    global SCREEN
    targets = make_targets(programs)
    index = Index(targets)
    many = len(targets) > 1
    SCREEN = Screen(live)
    st = Stats()
    queue: asyncio.Queue = asyncio.Queue(maxsize=500)
    tasks = [asyncio.create_task(ticker(st, targets, verify))]
    if verify:
        tasks.append(asyncio.create_task(verifier(queue, st, bell, only_new)))

    if many:
        print(c("1", f"BountyRadar: watching {len(targets)} programs"))
    else:
        p = programs[0]
        print(c("1", f"BountyRadar: watching {p['name']} ({p['url']})"))
    for t in targets:
        s = t.scope
        print(c("2", f"  {t.handle + ': ' if many else ''}{len(s.include)} in-scope rules ({len(s.suffix)} wildcard, "
                     f"{len(s.exact)} exact, {len(s.globs)} glob), {len(s.exclude)} exclusions, "
                     f"{len(t.seen.hosts)} hosts already seen, bounties: {'yes' if t.pays else 'no'}"))
    print(c("2", f"  history check: {'Cert Spotter + crt.sh' if verify else 'off, every first sighting alerts'}"
                 f"   min score {min_score}   Ctrl+C to stop\n"))

    try:
        st.note = "connecting"
        SCREEN.line(c("2", f"[{now()}] connecting to {url} ..."))
        async for ws in websockets.connect(url, max_size=None, ping_interval=20, ping_timeout=30, open_timeout=15):
            try:
                st.note = ""
                SCREEN.line(c("2", f"[{now()}] connected, reading Certificate Transparency logs"))
                async for raw in ws:
                    try:
                        msg = json.loads(raw)
                    except ValueError:
                        continue
                    doms = domains_of(msg)
                    if doms:
                        st.certs += 1
                    for d in doms:
                        host = d.lower().rstrip(".")
                        wildcard = host.startswith("*.")
                        host = host[2:] if wildcard else host
                        if not valid_hostname(host):
                            continue
                        hit = index.match(host)
                        if hit is None:
                            continue
                        target, rule = hit
                        if not target.seen.add(("*." if wildcard else "") + host):
                            continue
                        s, why = score(host, rule, wildcard, target.pays)
                        if s < min_score:
                            st.skipped += 1
                            continue
                        st.matches += 1
                        cand = Candidate(host, wildcard, rule, s, why, dt.datetime.now(dt.timezone.utc),
                                         target.handle if many else "")
                        if not verify:
                            alert(cand, "new", "first sighting, not verified", bell, only_new)
                        elif queue.full():
                            st.counts["unknown"] += 1
                            alert(cand, "unknown", "history queue full", bell, only_new)
                        else:
                            queue.put_nowait(cand)
            except websockets.ConnectionClosed:
                st.note = "reconnecting"
                SCREEN.line(c("33", f"[{now()}] connection lost, reconnecting..."))
                continue
            finally:
                for t in targets:
                    t.seen.save()
    finally:
        for t in tasks:
            t.cancel()
        SCREEN.close()


# ------------------------------------------------------------------ CLI
def main(argv: list[str] | None = None):
    ap = argparse.ArgumentParser(prog="radar", description="New in-scope hosts for HackerOne programs, live from CT logs.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("programs", help="list HackerOne programs that pay bounties")
    pl.add_argument("search", nargs="?", default="")
    sc = sub.add_parser("scope", help="show a program's parsed scope")
    sc.add_argument("handle")
    w = sub.add_parser("watch", help="stream CT logs and alert on new in-scope hosts")
    w.add_argument("handles", nargs="+", metavar="handle",
                   help="one or more HackerOne handles, e.g. netflix shopify (from hackerone.com/netflix)")
    w.add_argument("--certstream", default=os.environ.get("CERTSTREAM_URL", "ws://localhost:8080/"))
    w.add_argument("--min-score", type=int, default=30,
                   help="hide hosts scoring below this (default 30 hides auto-generated names; 0 shows all)")
    w.add_argument("--no-bell", action="store_true")
    w.add_argument("--no-verify", action="store_true",
                   help="alert on every first sighting without checking certificate history (Cert Spotter)")
    w.add_argument("--only-new", action="store_true", help="hide renewals, show only brand-new hosts")
    w.add_argument("--plain", action="store_true", help="no live status line (for logs and piping)")
    for p in (pl, sc, w):
        p.add_argument("--refresh", action="store_true", help="re-download scope data now")
    a = ap.parse_args(argv)

    programs = load_programs(a.refresh)
    if a.cmd == "programs":
        q = a.search.lower()
        rows = [p for p in programs if p.get("offers_bounties") and p.get("submission_state") == "open"
                and (q in p["handle"].lower() or q in p.get("name", "").lower())]
        for p in sorted(rows, key=lambda p: p["handle"]):
            s = program_scope(p)
            print(f"{p['handle']:32s} {p.get('name', '')[:40]:40s} {len(s.suffix):3d} wildcard  {len(s.exact):4d} exact")
        print(c("2", f"\n{len(rows)} bounty programs. Then: python radar.py watch <handle> [<handle> ...]"))
    elif a.cmd == "scope":
        p = find_program(programs, a.handle)
        s = program_scope(p)
        print(c("1", f"{p['name']}  {p['url']}  bounties: {'yes' if p.get('offers_bounties') else 'no'}"))
        for title, rules in (("in scope", s.include), ("out of scope (wins)", s.exclude)):
            print(c("1", f"\n{title}: {len(rules)}"))
            for r in rules:
                print(f"  {r.kind:6s} {r.pattern:45s} {c('2', r.raw if r.raw.lower() != r.pattern else '')}")
    else:
        chosen = list({p["handle"]: p for p in (find_program(programs, h) for h in a.handles)}.values())
        for p in chosen:
            if not p.get("offers_bounties"):
                print(c("33", f"note: {p['handle']} does not pay bounties"))
        try:
            asyncio.run(watch(chosen, a.certstream, a.min_score, not a.no_bell, not a.no_verify, a.only_new, not a.plain))
        except KeyboardInterrupt:
            print(c("2", "\nstopped."))
        except OSError as e:
            sys.exit(f"cannot reach certstream at {a.certstream}: {e}\n"
                     "start it with: docker compose up -d   (see README)")


if __name__ == "__main__":
    main()
