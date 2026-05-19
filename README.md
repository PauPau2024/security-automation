# 🔍 Security Automation Framework

> End-to-end bug bounty pipeline: recon → JS analysis → attack surface mapping → vulnerability hunting → validated reports.

Loop-based. Every phase feeds the next. Runs until the attack surface is exhausted.

---

## Features

- **Subdomain enumeration** via `subfinder`, `amass`, `httpx`
- **URL & JS crawling** via `katana`, `waybackurls`, `gau`
- **Concurrent JS analysis** in Go — extracts API endpoints, API keys, Sentry DSNs, internal URLs, Next.js action IDs, OAuth params
- **Attack surface mapper** — fingerprints CDN, proxy chain, framework, auth surface per host
- **11 automated hunt modules** — CORS, clickjacking, HSTS, host header injection, env leaks, Sentry DSN write, open redirect, subdomain takeover, WAF bypass, GraphQL introspection, information disclosure
- **Finding validator** — reproduces each finding, scores CVSS 3.1, generates impact statement
- **Report generator** — outputs `REPORT.md` + `poc.py` + `meta.json` per finding, ready to submit

---

## How It Works

```
┌─────────────────────────────────────────────────┐
│                  run_loop.sh                    │
│                                                 │
│  Phase 1 ──► Phase 2 ──► Phase 3               │
│  Recon       JS           Surface              │
│              Analysis     Map                  │
│                              │                 │
│                              ▼                 │
│                           Phase 4             │
│                           Hunt                │
│                              │                 │
│                         new findings?          │
│                         YES ──► loop back      │
│                         NO  ──► continue       │
│                              │                 │
│                           Phase 5             │
│                           Validate            │
│                              │                 │
│                           Phase 6             │
│                           Report              │
└─────────────────────────────────────────────────┘
```

---

## Tech Stack

| Tool | Purpose |
|---|---|
| `subfinder` / `amass` | Passive subdomain enumeration |
| `httpx` | Live host probing — status, title, tech, server headers |
| `katana` / `waybackurls` / `gau` | URL crawling + historical URLs |
| `ffuf` | Directory and endpoint fuzzing |
| **Go** (`02_js_extract.go`) | Concurrent JS bundle analysis — secrets, endpoints, keys |
| **Python** (`03_surface_map.py`) | Per-host CDN/proxy/framework fingerprinting |
| **Python** (`04_hunt.py`) | Modular vulnerability hunting |
| **Python** (`05_validate.py`) | Finding reproduction + CVSS 3.1 scoring |
| **Python** (`06_report.py`) | POC + structured report generation |

---

## Project Structure

```
security-automation/
├── CLAUDE.md                  ← AI agent instructions (autonomous loop mode)
├── WORKFLOW.md                ← Detailed per-phase usage guide
│
├── config/
│   ├── scope.yaml.example     ← Copy → scope.yaml, fill in target
│   ├── headers.yaml           ← Default request headers
│   └── rate.yaml              ← Per-phase rate limit config
│
├── scripts/
│   ├── run_loop.sh            ← Master orchestration loop
│   ├── 01_recon.sh            ← Subdomain enum + live host + crawl
│   ├── 02_js_extract.go       ← Concurrent JS secrets/endpoint extractor
│   ├── 03_surface_map.py      ← Attack surface mapper
│   ├── 04_hunt.py             ← Vulnerability hunter (11 modules)
│   ├── 05_validate.py         ← Reproduce + CVSS score + impact
│   └── 06_report.py           ← REPORT.md + poc.py generator
│
├── wordlists/
│   ├── subdomains.txt
│   ├── directories.txt
│   └── payloads.txt
│
├── reports/
│   └── template/
│       └── REPORT.md          ← Report template
│
├── recon/                     ← Phase output (gitignored)
└── evidence/                  ← Raw HTTP evidence (gitignored)
```

---

## Quick Start

### 1. Install dependencies

```bash
# Go tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install    github.com/tomnomnom/waybackurls@latest
go install    github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/ffuf/ffuf/v2@latest

# Python
pip3 install requests pyyaml
```

### 2. Configure target

```bash
cp config/scope.yaml.example config/scope.yaml
```

Edit `config/scope.yaml`:

```yaml
target:
  domain: "example.com"
  wildcard: "*.example.com"

in_scope:
  - "*.example.com"

out_of_scope:
  - "example.com/whistleblowing"

required_headers:
  X-HackerOne-Research: "your-h1-handle"

rate_limits:
  default_rps: 5
  auth_endpoints_rps: 1
```

### 3. Run

```bash
# Full automated loop
bash scripts/run_loop.sh config/scope.yaml

# With Burp Suite proxy
bash scripts/run_loop.sh config/scope.yaml --proxy http://127.0.0.1:8080
```

---

## Running Phases Individually

```bash
# Phase 1 — Recon
bash scripts/01_recon.sh config/scope.yaml

# Phase 2 — JS Analysis (Go, fast)
go run scripts/02_js_extract.go \
  -input  recon/example.com/js-files.txt \
  -output recon/example.com/js-analysis/ \
  -workers 50 \
  -headers "X-HackerOne-Research:your-handle"

# Phase 3 — Surface Map
python3 scripts/03_surface_map.py \
  --hosts  recon/example.com/live-hosts.txt \
  --js-dir recon/example.com/js-analysis \
  --scope  config/scope.yaml \
  --output recon/example.com/surface.json

# Phase 4 — Hunt (all modules)
python3 scripts/04_hunt.py \
  --surface recon/example.com/surface.json \
  --scope   config/scope.yaml \
  --output  recon/example.com/findings.json

# Phase 4 — Hunt (single module)
python3 scripts/04_hunt.py --module env_endpoints ...

# Phase 5 — Validate
python3 scripts/05_validate.py \
  --findings recon/example.com/findings.json \
  --scope    config/scope.yaml \
  --output   recon/example.com/findings-validated.json

# Phase 6 — Report
python3 scripts/06_report.py \
  --findings recon/example.com/findings-validated.json \
  --scope    config/scope.yaml \
  --output   reports/example.com/
```

---

## Hunt Modules

| Module | What It Tests |
|---|---|
| `cors` | Origin reflection + credentialed CORS misconfiguration |
| `clickjacking` | Missing `X-Frame-Options` / `CSP: frame-ancestors` on auth forms |
| `hsts` | Missing HSTS, plain HTTP serving real content |
| `host_header_injection` | `X-Forwarded-Host` / `X-Host` reflection → password reset poisoning |
| `env_endpoints` | Unauthenticated `/env.json`, `/.env`, `/config.json`, etc. |
| `sentry_dsn` | Sentry DSN unauth event write |
| `open_redirect` | Common redirect params (`redirect`, `next`, `url`, `goto`, `return`) |
| `subdomain_takeover` | Unclaimed third-party CNAME fingerprints (Framer, Heroku, Netlify, etc.) |
| `waf_bypass` | Multipart junk prefix body inspection bypass |
| `graphql` | GraphQL introspection enabled |
| `information_disclosure` | `.git`, Spring Actuator, `phpinfo`, Swagger, server-status |

---

## Output

Each validated finding gets its own folder:

```
reports/example.com/
└── CORS-A1B2C3/
    ├── REPORT.md     ← Title, summary, steps to reproduce, impact, references, remediation
    ├── poc.py        ← Executable proof of concept
    └── meta.json     ← CVSS score, vector, severity, endpoint
```

Evidence (raw HTTP request/response) saved to `evidence/` with timestamps.

---

## Adding a New Hunt Module

Add a function to `scripts/04_hunt.py`:

```python
def hunt_my_check(session, host_data, findings, scope):
    url = host_data["url"]
    r = session.get(url + "/target-path", timeout=10)
    if r.status_code == 200 and "sensitive" in r.text:
        fid = "MYCHECK-" + uuid.uuid4().hex[:6].upper()
        ev = save_evidence(url, fid, "hunt", {"method": "GET", "url": url}, r, "what this proves")
        findings.append(finding(fid, url, "my_vector", "medium", "Short title", ev, "Detail"))

# Register:
HUNT_MODULES = [
    ...
    ("my_check", hunt_my_check),
]
```

---

## Security & Ethics

- Only test assets explicitly listed in `in_scope` in `config/scope.yaml`
- Always include required program headers on every request
- Never exceed configured rate limits
- Never automate destructive or irreversible actions
- Do not store or exfiltrate real user PII found during testing
- Report findings only after validation — never report theoretical issues

---

## License

MIT — use for authorized security testing only.
