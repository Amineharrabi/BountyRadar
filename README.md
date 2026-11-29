# BountyRadar

**Know the moment a new host goes live in a bug bounty program's scope.**

Every TLS certificate issued on the internet is published to public Certificate Transparency (CT) logs, usually
before the site behind it is even finished. BountyRadar reads those logs live, keeps only hostnames that are in
scope for the HackerOne programs you pick, and alerts you in your terminal the first time a brand-new one shows up.

Fresh hosts are the ones nobody has tested yet: staging servers, new APIs, forgotten admin panels.

![BountyRadar catching brand-new hosts live in five HackerOne programs](docs/demo.gif)

*Real detections from the morning of Nov 27, 2026: 12 hosts that had never had a certificate before, found
among 7.5 million certificates in 3 h 14 min, sped up. Recorded by the BountyRadar server version, which uses the
same CT stream and history check, and shown in this CLI's output format with this CLI's scoring.*

<details>
<summary>Terminal output</summary>

```
$ python radar.py watch tomtom grab veeam planet-labs 8x8-bounty --only-new
note: tomtom does not pay bounties
note: veeam does not pay bounties
note: planet-labs does not pay bounties
BountyRadar: watching 5 programs
  tomtom: 3 in-scope rules (3 wildcard, 0 exact, 0 glob), 0 exclusions, 0 hosts already seen, bounties: no
  grab: 18 in-scope rules (9 wildcard, 9 exact, 0 glob), 1 exclusions, 0 hosts already seen, bounties: yes
  veeam: 4 in-scope rules (4 wildcard, 0 exact, 0 glob), 0 exclusions, 0 hosts already seen, bounties: no
  planet-labs: 4 in-scope rules (4 wildcard, 0 exact, 0 glob), 0 exclusions, 0 hosts already seen, bounties: no
  8x8-bounty: 91 in-scope rules (44 wildcard, 42 exact, 4 glob), 18 exclusions, 0 hosts already seen, bounties: yes
  history check: Cert Spotter + crt.sh   min score 30   Ctrl+C to stop

[04:54:45] connecting to ws://localhost:8080/ ...
[04:54:45] connected, reading Certificate Transparency logs
[04:55:55] NEW HOST  35  speeds-8163-rs-matching-point.dev.tti-cancun.tomtomgroup.com  tomtom  rule *.tomtomgroup.com  dev  (no earlier certificate in CT (Cert Spotter + crt.sh))
[05:39:09] NEW HOST  45  helpcenter.ovo.id  grab  rule *.ovo.id  bounty-eligible  (no earlier certificate in CT (Cert Spotter + crt.sh))
[05:44:36] NEW HOST  35  fne023-westeurope-prom.ngs-dev.tomtomgroup.com  tomtom  rule *.tomtomgroup.com  dev  (no earlier certificate in Cert Spotter (crt.sh unavailable))
[05:44:38] NEW HOST  50  fne023-westeurope-grafana.ngs-dev.tomtomgroup.com  tomtom  rule *.tomtomgroup.com  dev+grafana  (no earlier certificate in Cert Spotter (crt.sh unavailable))
[05:58:38] NEW HOST  35  fne023-westeurope-alert.ngs-dev.tomtomgroup.com  tomtom  rule *.tomtomgroup.com  dev  (no earlier certificate in CT (Cert Spotter + crt.sh))
[06:23:32] NEW HOST  35  beholder-next.internal.cloud.veeam.com  veeam  rule *.veeam.com  internal  (no earlier certificate in Cert Spotter (crt.sh unavailable))
[06:52:00] NEW HOST  35  speeds-6077-remove-layer-disco.dev.tti-cancun.tomtomgroup.com  tomtom  rule *.tomtomgroup.com  dev  (no earlier certificate in Cert Spotter (crt.sh unavailable))
[07:05:05] NEW HOST  35  speeds-6466-speed-near-exit-re.dev.tti-cancun.tomtomgroup.com  tomtom  rule *.tomtomgroup.com  dev  (no earlier certificate in Cert Spotter (crt.sh unavailable))
[07:09:43] NEW HOST  30  alertmanager-fee8268f264bd3f94.traffic-api-dev.tomtom-global.com  tomtom  rule *.tomtom-global.com  dev+api, auto-generated  (no earlier certificate in Cert Spotter (crt.sh unavailable))
[07:12:00] NEW HOST  30  prometheus-fee8268f264bd3f94.traffic-api-dev.tomtom-global.com  tomtom  rule *.tomtom-global.com  dev+api, auto-generated  (no earlier certificate in CT (Cert Spotter + crt.sh))
[07:14:47] NEW NAMESPACE  30  *.qe-job-49205015.pw.qualityeng-01.prod.k8s.planet-labs.com  planet-labs  rule *.planet-labs.com  wildcard cert  (no earlier wildcard certificate in Cert Spotter)
[08:08:01] NEW HOST  65  attendee-api-stage.rekap.8x8.com  8x8-bounty  rule *.rekap.8x8.com  stage+api  (no earlier certificate in Cert Spotter (crt.sh unavailable))
⠼ 7,544,400 certificates (649/s)  |  14 first-seen in scope (+5 low-score hidden)  |  12 new, 2 renewals, 0 unverified
```

</details>

## How it works

```
CT logs ──► certstream (Docker) ──► radar.py ──► scope match ──► first sighting? ──► history check ──► alert
                                                                                     │
                                                                  had a certificate before? = renewal (dimmed)
```

1. **Stream.** A local [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go) container follows
   about 40 CT logs and serves every new certificate over a WebSocket, roughly 500 to 1,000 a second.
2. **Scope.** Scopes come from [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data), refreshed
   hourly. Messy entries are normalized (`https://API.x.com:8443/v2`, `*.x.com`, `*-prod.x.com`,
   `<tenant>.x.com`), IPs and CIDRs are dropped, and out-of-scope rules always win.
3. **First sighting.** Each in-scope hostname alerts once. Seen hosts are saved in `state/<handle>.json`, so a
   restart doesn't repeat alerts.
4. **Is it really new?** Most hosts you see for the first time are just renewing a certificate. In our tests
   about 94 to 97% were renewals. So every first sighting is checked against certificate history:
   - [Cert Spotter](https://sslmate.com/certspotter/) is asked for earlier certificates naming that exact host.
   - If it finds none, [crt.sh](https://crt.sh) is asked too, because it also keeps expired certificates.
   - A certificate on the same older certificate as a host already checked is answered without another lookup.
   - A certificate issued more than 48 hours before the sighting means the host already existed: **renewal**.
   - No earlier certificate anywhere: **NEW HOST**, with a terminal bell.

## Quick start

You need [Docker](https://docs.docker.com/get-docker/) and Python 3.10 or newer.

```bash
git clone https://github.com/Amineharrabi/BountyRadar.git
cd BountyRadar
docker compose up -d                 # starts the local certstream server on :8080

python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python radar.py programs shop        # find a program's handle
python radar.py scope shopify        # check what counts as in scope
python radar.py watch shopify        # watch it live
python radar.py watch shopify netflix gitlab   # or several programs at once
```

The handle is the last part of the program's URL: `hackerone.com/shopify` → `shopify`.

Watching several programs makes real finds more frequent: a single program can go hours without a new host.
When you watch more than one, each alert names its program.

## Commands

| Command | What it does |
|---|---|
| `python radar.py programs [search]` | Lists open HackerOne programs that pay bounties, with their number of wildcard and exact targets |
| `python radar.py scope <handle>` | Shows how the program's scope was parsed: in scope, and out of scope |
| `python radar.py watch <handle> [<handle> ...]` | Streams CT logs and alerts on new in-scope hosts, for one or more programs |

Options for `watch`:

| Option | Effect |
|---|---|
| `--only-new` | Hide renewals, show only new hosts |
| `--min-score N` | Hide hosts scoring below N, 0 to 100 (default 30, which hides auto-generated names; `0` shows everything) |
| `--no-verify` | Skip the history check: every first sighting alerts (faster, mostly renewals) |
| `--no-bell` | No terminal bell on alerts |
| `--plain` | No live status line, plus a summary line every minute (for logs or `nohup`) |
| `--certstream URL` | Another certstream server (default `ws://localhost:8080/`, or `CERTSTREAM_URL`) |
| `--refresh` | Download scope data now instead of using the hourly cache |

## Reading the output

| Label | Meaning |
|---|---|
| **NEW HOST** (green, bell) | First certificate ever seen for this exact hostname |
| **NEW NAMESPACE** (green, bell) | First wildcard certificate for it, like `*.dev.example.com`. A whole new subdomain tree |
| **UNVERIFIED** (yellow, bell) | The history check couldn't answer (rate limit, sources down, or a domain too large to check). Could be new, worth a look |
| renewal (dimmed) | The host already had certificates, so it isn't new |

The number after the label is a score from 0 to 100, and the reasons are printed next to it:
- Interesting words in the name add points: `staging`, `dev`, `admin`, `jenkins`, `vpn`, `internal`, and others.
- Bounty-eligible targets and wildcard certificates add points.
- Auto-generated names lose 20 points, which puts them under the default `--min-score 30`. That covers CDN
  nodes, cloud instance IDs and hashes, like `ipv4-i-0cedbed2b44690810-sae001-ix.vocga.nflxvideo.net`. Netflix's
  CDN alone creates hundreds of these an hour. They're counted in the status line as "low-score hidden" and
  never use up history lookups.

## Rate limits

Cert Spotter allows about 100 lookups an hour without an account. One program rarely needs more; several busy
programs can, especially in the first hour, when every host is a first sighting. If you hit the
limit, BountyRadar waits and retries, and the status line shows a countdown. For more lookups, create a free
account at [sslmate.com](https://sslmate.com/signup?for=certspotter_api) and set your key:

```bash
export CERTSPOTTER_TOKEN=your_key        # Windows PowerShell: $env:CERTSPOTTER_TOKEN="your_key"
```

## Limits

- **HackerOne only.** Bugcrowd, Intigriti and YesWeHack scopes aren't supported yet.
- **New means new to CT.** A host first used years ago with plain HTTP, then given a certificate today, counts as new.
- **48-hour window.** A host created 3 days ago that only shows up now counts as a renewal.
- **Hosts behind wildcard certificates are invisible.** A new host served by an existing `*.example.com`
  certificate never appears in CT under its own name, so no CT-based tool can see it.
- **Slow machines miss certificates.** If your machine can't keep up with the stream, certstream drops
  certificates for your connection rather than waiting.

## Responsible use

BountyRadar only reads public data: CT logs and published program scopes. What you do with a hostname is up to
you. Test only what the program's policy allows, respect its out-of-scope list and rules, and remember that a new
host can be work in progress that isn't ready for traffic.

## Running tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

## Credits

- [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go) by d-Rickyy-b, for the CT stream
- [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data) by arkadiyt, for program scopes
- [Cert Spotter](https://sslmate.com/certspotter/) by SSLMate and [crt.sh](https://crt.sh) by Sectigo, for certificate history

## License

[MIT](LICENSE)
