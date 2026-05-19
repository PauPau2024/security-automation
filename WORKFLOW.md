# Security Automation Workflow

## Before You Start

### 1. Install dependencies

```bash
# Go tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/ffuf/ffuf/v2@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Python dependencies
pip3 install requests pyyaml

# Optional: amass (heavier, more passive sources)
# https://github.com/owasp-amass/amass/releases
```

### 2. Configure scope

```bash
cp config/scope.yaml.example config/scope.yaml
# Edit config/scope.yaml:
#   - Set domain, wildcard, in_scope, out_of_scope
#   - Add required_headers (e.g. X-HackerOne-Research)
#   - Set rate_limits
#   - Add credentials if the program provides test accounts
```

---

## Running the Full Loop

```bash
bash scripts/run_loop.sh config/scope.yaml
```

With Burp proxy for traffic capture:
```bash
bash scripts/run_loop.sh config/scope.yaml --proxy http://127.0.0.1:8080
```

---

## Running Phases Individually

### Phase 1 — Recon
```bash
bash scripts/01_recon.sh config/scope.yaml
```
**Produces:** `recon/<target>/subdomains.txt`, `live-hosts.txt`, `urls.txt`, `js-files.txt`, `directories.txt`

### Phase 2 — JS Analysis
```bash
go run scripts/02_js_extract.go \
  -input recon/<target>/js-files.txt \
  -output recon/<target>/js-analysis/ \
  -workers 50 \
  -headers "X-HackerOne-Research:your-handle"
```
**Produces:** `endpoints.txt`, `secrets.txt`, `api-keys.txt`, `env-vars.txt`, `nextjs-actions.txt`, `oauth-params.txt`

### Phase 3 — Surface Map
```bash
python3 scripts/03_surface_map.py \
  --hosts recon/<target>/live-hosts.txt \
  --js-dir recon/<target>/js-analysis \
  --scope config/scope.yaml \
  --output recon/<target>/surface.json
```
**Produces:** `surface.json` — per-host: CDN, proxy chain, framework, auth surface, attack vectors

### Phase 4 — Hunt
```bash
# Full hunt
python3 scripts/04_hunt.py \
  --surface recon/<target>/surface.json \
  --scope config/scope.yaml \
  --output recon/<target>/findings.json

# Single module
python3 scripts/04_hunt.py \
  --surface recon/<target>/surface.json \
  --scope config/scope.yaml \
  --output recon/<target>/findings.json \
  --module env_endpoints

# Resume (skip already-tested hosts)
python3 scripts/04_hunt.py \
  --surface recon/<target>/surface.json \
  --scope config/scope.yaml \
  --output recon/<target>/findings.json \
  --resume
```
**Available modules:** `cors`, `clickjacking`, `hsts`, `host_header_injection`, `env_endpoints`, `sentry_dsn`, `open_redirect`, `subdomain_takeover`, `waf_bypass`, `graphql`, `information_disclosure`

### Phase 5 — Validate
```bash
python3 scripts/05_validate.py \
  --findings recon/<target>/findings.json \
  --scope config/scope.yaml \
  --output recon/<target>/findings-validated.json
```
**Produces:** `findings-validated.json` — reproduced findings with CVSS scores and impact statements

### Phase 6 — Report
```bash
python3 scripts/06_report.py \
  --findings recon/<target>/findings-validated.json \
  --scope config/scope.yaml \
  --output reports/<target>/
```
**Produces:** Per finding: `REPORT.md`, `poc.py`, `meta.json`

---

## Hunt Modules Reference

| Module | What it tests |
|---|---|
| `cors` | Origin reflection, credentialed CORS |
| `clickjacking` | Missing X-Frame-Options / CSP frame-ancestors on auth forms |
| `hsts` | Missing HSTS, plain HTTP serving real content |
| `host_header_injection` | X-Forwarded-Host / X-Host reflection in body or Location |
| `env_endpoints` | Common env/config endpoints — `/env.json`, `/.env`, etc. |
| `sentry_dsn` | Sentry DSN unauthenticated event write |
| `open_redirect` | Common redirect params (redirect, next, url, return, goto) |
| `subdomain_takeover` | Third-party "unclaimed" fingerprints in response |
| `waf_bypass` | Multipart junk prefix body inspection bypass |
| `graphql` | Introspection enabled on GraphQL endpoints |
| `information_disclosure` | .git, actuator, phpinfo, swagger, server-status, etc. |

---

## Adding a New Hunt Module

In `scripts/04_hunt.py`:

```python
def hunt_my_new_check(session, host_data, findings, scope):
    url = host_data["url"]
    # ... your testing logic ...
    if vulnerable:
        fid = "MY-" + uuid.uuid4().hex[:6].upper()
        ev = save_evidence(url, fid, "hunt", req_dict, response_obj, "what this proves")
        findings.append(finding(
            fid, url, "my_vector_name",
            "medium",                    # severity
            "Short title of finding",
            ev,
            "Detail: what was observed",
            request_info={"method": "GET", "url": url},
        ))

# Register it:
HUNT_MODULES = [
    ...
    ("my_new_check", hunt_my_new_check),  # add here
]
```

---

## Loop Strategy

The loop is designed to keep running as long as new findings appear:

```
Iteration 1: Full recon + hunt → N findings
Iteration 2: Re-recon (new subdomains?) + hunt with new JS endpoints → M new findings
Iteration 3: No new findings → loop exits

Manual next steps when loop exits:
  - Review surface.json for untested vectors
  - Add authenticated test account credentials to scope.yaml
  - Run manual Burp testing on high-value hosts
  - Try new attack class not covered by automated modules
```

---

## Output Structure

```
recon/<target>/
  subdomains.txt
  live-hosts.txt
  urls.txt
  js-files.txt
  directories.txt
  js-analysis/
    endpoints.txt
    secrets.txt
    api-keys.txt
    env-vars.txt
    nextjs-actions.txt
    oauth-params.txt
  surface.json
  findings.json
  findings-validated.json

reports/<target>/
  <finding-id>/
    REPORT.md
    poc.py
    meta.json

evidence/<target>/
  <timestamp>-<finding-id>-<phase>.json
```

---

## Common Issues

**`subfinder: command not found`**
→ Install Go toolchain + `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`

**`ModuleNotFoundError: No module named 'yaml'`**
→ `pip3 install pyyaml`

**`go run scripts/02_js_extract.go` fails with import errors**
→ Run from project root: `cd /path/to/security-automation && go run scripts/02_js_extract.go ...`

**Rate limited (429) during hunt**
→ Lower `rate_limits.default_rps` in `config/scope.yaml`. Rate limiter in hunt.py backs off automatically on 429.

**All findings failing validation**
→ Check that `required_headers` in scope.yaml match what the program expects. Some programs need specific cookies or tokens.
