import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import radar  # noqa: E402
from radar import Rule, Scope, build_rules, parse_scope_string, score  # noqa: E402


def t(ident, typ="WILDCARD", bounty=True):
    return {"asset_identifier": ident, "asset_type": typ, "eligible_for_bounty": bounty}


def test_parse_messy_scope_strings():
    assert parse_scope_string("*.example.com") == [("suffix", "example.com")]
    assert parse_scope_string("https://API.Example.com:8443/v2?x=1") == [("exact", "api.example.com")]
    assert parse_scope_string("*-prod.arlo.com") == [("glob", "*-prod.arlo.com")]
    assert parse_scope_string("*dev*.arlo.com") == [("glob", "*dev*.arlo.com")]
    assert parse_scope_string("<your-own-account>.1password.com") == [("suffix", "1password.com")]
    assert parse_scope_string("a.example.com, b.example.com") == [("exact", "a.example.com"), ("exact", "b.example.com")]
    for junk in ("*.com", "10.0.0.0/8", "192.168.1.1", "example.*", "Corporate Assets", "", "*"):
        assert parse_scope_string(junk) == [], junk


def test_build_rules_keeps_only_web_assets():
    rules = build_rules([t("*.x.com"), t("com.x.app", "GOOGLE_PLAY_APP_ID"), t("1.2.3.0/24", "CIDR"),
                         t("https://shop.x.com", "URL", bounty=False)])
    assert [(r.kind, r.pattern, r.bounty) for r in rules] == [("suffix", "x.com", True), ("exact", "shop.x.com", False)]


def scope():
    inc = build_rules([t("*.x.com"), t("api.y.com", "URL"), t("*-prod.z.com")])
    exc = build_rules([t("*.cdn.x.com"), t("legacy.x.com", "URL")])
    return Scope(inc, exc)


def test_match_suffix_exact_glob():
    s = scope()
    assert s.match("staging.x.com").kind == "suffix"
    assert s.match("a.b.c.x.com").kind == "suffix"
    assert s.match("x.com") is None                     # *.x.com does not include the apex
    assert s.match("api.y.com").kind == "exact"
    assert s.match("www.y.com") is None
    assert s.match("pay-prod.z.com").kind == "glob"
    assert s.match("pay-dev.z.com") is None
    assert s.match("evilx.com") is None                 # suffix must be on a label boundary


def test_exclusions_win():
    s = scope()
    assert s.match("img.cdn.x.com") is None
    assert s.match("legacy.x.com") is None
    assert s.match("legacy2.x.com") is not None


def test_score_is_explainable():
    r = Rule("suffix", "x.com", "*.x.com", True)
    s, why = score("jenkins.staging.x.com", r, wildcard=False, pays=True)
    assert s == 20 + 30 + 15 + 10
    assert any(set(w.split("+")) == {"staging", "jenkins"} for w in why)
    low, why2 = score("a1b2c3d4e5f6g7h8i9j0k1.x.com", r, wildcard=False, pays=False)
    assert "auto-generated" in why2 and low < 30


def test_domains_of_certstream_message():
    msg = {"message_type": "certificate_update",
           "data": {"leaf_cert": {"all_domains": ["a.x.com", "*.b.x.com"]}}}
    assert radar.domains_of(msg) == ["a.x.com", "*.b.x.com"]
    assert radar.domains_of({"message_type": "heartbeat"}) == []


def test_classify_new_vs_renewal():
    import datetime as dt
    now = dt.datetime(2026, 11, 27, 3, 0, tzinfo=dt.timezone.utc)
    cand = radar.Candidate("app.x.com", False, Rule("suffix", "x.com", "*.x.com", True), 50, [], now)
    today = {"dns_names": ["app.x.com"], "not_before": "2026-11-27T02:00:00Z"}       # the triggering cert
    old = {"dns_names": ["app.x.com", "x.com"], "not_before": "2026-08-01T00:00:00Z"}
    other = {"dns_names": ["other.x.com"], "not_before": "2025-01-01T00:00:00Z"}
    assert radar.classify([today], cand)[0] == "new"
    assert radar.classify([today, other], cand)[0] == "new"          # other names don't count
    verdict, detail = radar.classify([today, old], cand)
    assert verdict == "renewal" and "2026-08-01" in detail
    wild = radar.Candidate("ns.x.com", True, cand.rule, 50, [], now)
    assert radar.classify([{"dns_names": ["*.ns.x.com"], "not_before": "2026-01-01T00:00:00Z"}], wild)[0] == "renewal"




def cand(host, wildcard=False):
    import datetime as dt
    now = dt.datetime(2026, 11, 27, 3, 0, tzinfo=dt.timezone.utc)
    return radar.Candidate(host, wildcard, Rule("suffix", "x.com", "*.x.com", True), 50, [], now)


def fake_client(handler):
    import httpx
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def run(coro):
    import asyncio
    return asyncio.run(coro)


def cs(names, nb, i=1):
    return {"id": str(i), "dns_names": names, "not_before": nb}


def test_wildcard_is_queried_with_subdomains():
    calls = []

    def handler(req):
        import httpx
        calls.append(dict(req.url.params))
        # Cert Spotter only returns the wildcard-only certificate when include_subdomains=true
        rows = [cs(["*.ns.x.com"], "2026-09-21T00:00:00Z")] if req.url.params["include_subdomains"] == "true" else []
        return httpx.Response(200, json=rows)

    async def go():
        async with fake_client(handler) as cl:
            return await radar.History(cl).check(cand("ns.x.com", wildcard=True))

    verdict, detail = run(go())
    assert verdict == "renewal" and "2026-09-21" in detail
    assert calls[0] == {"domain": "ns.x.com", "include_subdomains": "true", "expand": "dns_names"}


def test_exact_host_is_queried_without_subdomains_and_paginates():
    import httpx
    pages = []

    def handler(req):
        p = dict(req.url.params)
        pages.append(p)
        assert p["include_subdomains"] == "false"
        if "after" not in p:  # a full first page of unrelated recent rows, the old one is on page 2
            return httpx.Response(200, json=[cs(["app.x.com"], "2026-11-27T02:00:00Z", i) for i in range(100)])
        return httpx.Response(200, json=[cs(["app.x.com"], "2025-03-01T00:00:00Z", 200)])

    async def go():
        async with fake_client(handler) as cl:
            return await radar.History(cl).check(cand("app.x.com"))

    verdict, detail = run(go())
    assert verdict == "renewal" and "2025-03-01" in detail
    assert pages[1]["after"] == "99"


def test_new_is_confirmed_with_crtsh_and_crtsh_can_overrule():
    import httpx

    def handler(req):
        if req.url.host == "crt.sh":  # crt.sh still has the expired certificate
            return httpx.Response(200, json=[{"name_value": "old.x.com", "not_before": "2024-01-01T00:00:00"}])
        return httpx.Response(200, json=[cs(["old.x.com"], "2026-11-27T02:00:00Z")])

    async def go():
        async with fake_client(handler) as cl:
            return await radar.History(cl).check(cand("old.x.com"))

    verdict, detail = run(go())
    assert verdict == "renewal" and "crt.sh" in detail


def test_new_when_crtsh_is_down_and_unknown_when_both_fail():
    import httpx

    def ok_then_down(req):
        if req.url.host == "crt.sh":
            return httpx.Response(502, text="<html>busy</html>", headers={"content-type": "text/html"})
        return httpx.Response(200, json=[cs(["fresh.x.com"], "2026-11-27T02:00:00Z")])

    def all_down(req):
        return httpx.Response(503, text="down")

    async def go(h, name):
        async with fake_client(h) as cl:
            return await radar.History(cl).check(cand(name))

    assert run(go(ok_then_down, "fresh.x.com"))[0] == "new"
    verdict, detail = run(go(all_down, "fresh.x.com"))
    assert verdict == "unknown"                              # an outage must never look like "new"
    assert "Cert Spotter" in detail and "crt.sh" in detail   # both failures are reported


def test_rate_limit_is_raised_for_the_verifier_to_wait():
    import httpx
    import pytest

    async def go():
        async with fake_client(lambda req: httpx.Response(429, headers={"retry-after": "42"})) as cl:
            return await radar.History(cl).check(cand("a.x.com"))

    with pytest.raises(radar.RateLimited) as e:
        run(go())
    assert e.value.wait == 42


def test_one_lookup_answers_for_every_name_on_an_old_certificate():
    import httpx
    n = {"calls": 0}

    def handler(req):
        n["calls"] += 1
        return httpx.Response(200, json=[cs(["a.x.com", "b.x.com", "c.x.com"], "2026-05-01T00:00:00Z")])

    async def go():
        async with fake_client(handler) as cl:
            h = radar.History(cl)
            return [await h.check(cand(x)) for x in ("a.x.com", "b.x.com", "c.x.com")]

    assert [v for v, _ in run(go())] == ["renewal"] * 3
    assert n["calls"] == 1


def test_seen_persists(tmp_path, monkeypatch):
    monkeypatch.setattr(radar, "STATE", tmp_path)
    s = radar.Seen("prog")
    assert s.add("a.x.com") and not s.add("a.x.com")
    s.save()
    assert not radar.Seen("prog").add("a.x.com")


def test_real_program_from_cached_data_if_present():
    data = radar.CACHE / "hackerone_data.json"
    if not data.exists():
        return
    import json
    progs = json.loads(data.read_text(encoding="utf-8"))
    p = radar.find_program(progs, "netflix")
    s = radar.program_scope(p)
    assert s.match("foo.nflxvideo.net") is not None


def test_auto_generated_names_are_recognized():
    # real names from a live run: Netflix Open Connect nodes, hundreds per hour
    for label in ("ipv4-i-0cedbed2b44690810-sae001-ix", "ipv6-only-i-06c1508caac15e47f-sae001-ix",
                  "3f2a9c1b7e4d", "a1b2c3d4e5f6g7h8i9j0k1"):
        assert radar.auto_generated(label), label
    for label in ("staging", "jenkins01", "api-v2", "web-123", "eu-west-1", "deadbeef", "2024", "preprod-us2",
                  "fne023-westeurope-grafana", "speeds-8163-rs-matching-point", "qe-job-49205015"):
        assert not radar.auto_generated(label), label
    r = Rule("suffix", "nflxvideo.net", "*.nflxvideo.net", True)
    s, why = score("ipv4-i-0cedbed2b44690810-sae001-ix.vocga.nflxvideo.net", r, wildcard=False, pays=True)
    assert s < 30 and "auto-generated" in why          # hidden by the default --min-score 30
    s2, _ = score("checkout.nflxvideo.net", r, wildcard=False, pays=True)
    assert s2 >= 30                                     # a plain new host still shows


def test_new_wildcard_does_not_ask_crtsh():
    import httpx
    hosts = []

    def handler(req):
        hosts.append(req.url.host)
        return httpx.Response(200, json=[cs(["*.fresh.x.com"], "2026-11-27T02:00:00Z")])

    async def go():
        async with fake_client(handler) as cl:
            return await radar.History(cl).check(cand("fresh.x.com", wildcard=True))

    assert run(go())[0] == "new"
    assert hosts == ["api.certspotter.com"]


def target(handle, scope_, tmp_path, monkeypatch):
    monkeypatch.setattr(radar, "STATE", tmp_path)
    return radar.Target(handle, handle, scope_, radar.Seen(handle), True)


def test_index_matches_like_scope_for_one_program(tmp_path, monkeypatch):
    s = scope()
    idx = radar.Index([target("a", s, tmp_path, monkeypatch)])
    hosts = ["staging.x.com", "a.b.c.x.com", "x.com", "api.y.com", "www.y.com", "pay-prod.z.com",
             "pay-dev.z.com", "evilx.com", "img.cdn.x.com", "legacy.x.com", "legacy2.x.com", "a.pay-prod.z.com"]
    for h in hosts:
        hit = idx.match(h)
        assert (hit[1] if hit else None) == s.match(h), h


def test_index_keeps_each_programs_exclusions_and_names_the_program(tmp_path, monkeypatch):
    a = Scope(build_rules([t("*.x.com")]), build_rules([t("*.cdn.x.com")]))
    b = Scope(build_rules([t("*.cdn.x.com"), t("*-prod.q.io"), t("shop.y.com", "URL")]), [])
    idx = radar.Index([target("a", a, tmp_path, monkeypatch), target("b", b, tmp_path, monkeypatch)])
    assert idx.match("app.x.com")[0].handle == "a"
    assert idx.match("img.cdn.x.com")[0].handle == "b"     # excluded by a, in scope for b
    assert idx.match("api-prod.q.io")[0].handle == "b"     # glob
    assert idx.match("shop.y.com")[0].handle == "b"        # exact
    assert idx.match("other.y.com") is None


def test_glob_key_is_the_domain_every_match_ends_with():
    assert radar._glob_key("*-prod.x.com") == "x.com"
    assert radar._glob_key("api.*.x.com") == "x.com"
    assert radar._glob_key("*app.x.com") == "x.com"


def test_keywords_inside_auto_generated_labels_do_not_count():
    r = Rule("suffix", "nflxvideo.net", "*.nflxvideo.net", True)
    s, why = score("ipv4-i-01a10492b9336cd6a-use001-dev.vocga.nflxvideo.net", r, False, True)
    assert "dev" not in why and "auto-generated" in why and s < 30
    s2, why2 = score("jenkins-dev.nflxvideo.net", r, False, True)
    assert "dev+jenkins" in why2 or "jenkins+dev" in why2
