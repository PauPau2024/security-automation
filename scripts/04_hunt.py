#!/usr/bin/env python3
"""
Phase 4: Vulnerability Hunter
Iterates surface.json → tests each attack vector → outputs findings.json

Usage:
    python3 scripts/04_hunt.py \
        --surface recon/example.com/surface.json \
        --scope config/scope.yaml \
        --output recon/example.com/findings.json \
        [--resume]   # skip already-tested vectors

Add new hunt modules at the bottom under HUNT_MODULES.
"""

import argparse
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, urlencode

import requests
import yaml

requests.packages.urllib3.disable_warnings()

EVIDENCE_BASE = "evidence"


# ─── Helpers ──────────────────────────────────────────────────────────────────

def load_scope(path):
    with open(path) as f:
        return yaml.safe_load(f)


def build_session(scope, proxy=None):
    s = requests.Session()
    s.verify = False
    s.headers.update({"User-Agent": "Mozilla/5.0 (Security Research)"})
    s.headers.update(scope.get("required_headers", {}))
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    return s


def save_evidence(target, finding_id, phase, req, resp, note):
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    parsed = urlparse(target)
    host = parsed.netloc.replace(":", "_")
    out_dir = os.path.join(EVIDENCE_BASE, host)
    os.makedirs(out_dir, exist_ok=True)
    fname = f"{ts}-{finding_id}-{phase}.json"
    entry = {
        "timestamp": ts,
        "phase": phase,
        "finding_id": finding_id,
        "note": note,
        "request": {
            "method": req.get("method"),
            "url": req.get("url"),
            "headers": req.get("headers", {}),
            "body": req.get("body", ""),
        },
        "response": {
            "status": getattr(resp, "status_code", None),
            "headers": dict(getattr(resp, "headers", {})),
            "body_excerpt": (getattr(resp, "text", "") or "")[:1000],
        },
    }
    with open(os.path.join(out_dir, fname), "w") as f:
        json.dump(entry, f, indent=2)
    return os.path.join(out_dir, fname)


def finding(fid, host, vector, severity, title, evidence_path, detail, request_info=None):
    return {
        "id": fid,
        "host": host,
        "vector": vector,
        "severity": severity,
        "title": title,
        "detail": detail,
        "evidence": evidence_path,
        "request": request_info,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "validated": False,
    }


# ─── Hunt Modules ─────────────────────────────────────────────────────────────

def hunt_cors(session, host_data, findings, scope):
    """Test for CORS misconfiguration: wildcard + credentialed, origin reflection."""
    url = host_data["url"]
    origin_payloads = [
        "https://evil.com",
        "null",
        f"https://{urlparse(url).netloc}.evil.com",
        "https://evil." + urlparse(url).netloc,
    ]

    for origin in origin_payloads:
        try:
            r = session.get(url, headers={"Origin": origin}, timeout=10)
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "")

            if acao == origin or (acao == "*" and acac.lower() == "true"):
                fid = "CORS-" + uuid.uuid4().hex[:6].upper()
                ev = save_evidence(url, fid, "hunt",
                    {"method": "GET", "url": url, "headers": {"Origin": origin}},
                    r,
                    f"ACAO: {acao}, ACAC: {acac}")
                findings.append(finding(
                    fid, url, "cors_misconfiguration",
                    "high" if acac.lower() == "true" else "medium",
                    f"CORS: Origin '{origin}' reflected with ACAC={acac}",
                    ev,
                    f"ACAO={acao}, ACAC={acac}. With credentialed request, attacker can read authenticated responses.",
                ))
                break
        except Exception:
            pass


def hunt_clickjacking(session, host_data, findings, scope):
    """Check for missing framing protection on sensitive forms."""
    if host_data.get("has_frame_protection"):
        return
    url = host_data["url"]
    auth = host_data.get("auth_surface", {})
    if not any(k in auth for k in ("login", "register", "password_reset", "otp")):
        return  # Only flag if auth forms present

    fid = "CJ-" + uuid.uuid4().hex[:6].upper()
    findings.append(finding(
        fid, url, "clickjacking",
        "low",
        f"Clickjacking: No X-Frame-Options / CSP frame-ancestors on {url}",
        None,
        "Auth form iframeable. Overlay fake UI → trick victim into submitting real credentials.",
    ))


def hunt_hsts(session, host_data, findings, scope):
    """Check for missing HSTS or plain HTTP serving."""
    url = host_data["url"]
    if host_data.get("has_hsts"):
        return
    if not url.startswith("https://"):
        return

    # Check if HTTP version also responds
    http_url = url.replace("https://", "http://", 1)
    try:
        r = session.get(http_url, timeout=8, allow_redirects=False)
        if r.status_code < 400:
            fid = "HSTS-" + uuid.uuid4().hex[:6].upper()
            ev = save_evidence(url, fid, "hunt",
                {"method": "GET", "url": http_url, "headers": {}}, r,
                f"HTTP {r.status_code} on plain HTTP — no HSTS")
            findings.append(finding(
                fid, url, "missing_hsts",
                "medium",
                f"No HSTS + HTTP serves content: {http_url} → {r.status_code}",
                ev,
                "MitM can intercept/modify requests. PII in transit exposed.",
            ))
    except Exception:
        pass


def hunt_host_header_injection(session, host_data, findings, scope):
    """Test X-Forwarded-Host injection for password reset poisoning / cache poisoning."""
    url = host_data["url"]
    injection_headers_list = [
        {"X-Forwarded-Host": "evil.com"},
        {"X-Host": "evil.com"},
        {"X-Forwarded-Server": "evil.com"},
        {"Forwarded": "host=evil.com"},
        {"X-Original-URL": "https://evil.com/"},
    ]

    for extra_headers in injection_headers_list:
        try:
            r = session.get(url, headers=extra_headers, timeout=10)
            body = r.text[:3000]
            header_name = list(extra_headers.keys())[0]

            # Check if injected value appears in response (Location, body, or Set-Cookie)
            if "evil.com" in body or "evil.com" in r.headers.get("Location", ""):
                fid = "HHI-" + uuid.uuid4().hex[:6].upper()
                ev = save_evidence(url, fid, "hunt",
                    {"method": "GET", "url": url, "headers": extra_headers}, r,
                    f"'evil.com' reflected in response via {header_name}")
                findings.append(finding(
                    fid, url, "host_header_injection",
                    "high",
                    f"Host header injection via {header_name} — evil.com reflected in response",
                    ev,
                    "If password reset URL built from Host header, poisoned link delivered to victim.",
                    request_info={"method": "GET", "url": url, "headers": extra_headers},
                ))
                break
        except Exception:
            pass


def hunt_env_endpoints(session, host_data, findings, scope):
    """Probe common env leak endpoints."""
    base = host_data["url"].rstrip("/")
    candidates = [
        "/envs/env.json",
        "/env.json",
        "/.env",
        "/config.json",
        "/app-config.json",
        "/runtime-config.json",
        "/static/config.json",
        "/assets/config.json",
        "/api/config",
    ]

    secret_patterns = [
        (r'AIza[0-9A-Za-z\-_]{35}', "Google Maps API key", "medium"),
        (r'sk_live_[0-9a-zA-Z]{24,}', "Stripe live secret key", "critical"),
        (r'AKIA[0-9A-Z]{16}', "AWS Access Key ID", "critical"),
        (r'https://[a-f0-9]{32}@[a-zA-Z0-9\-\.]+/\d+', "Sentry DSN", "medium"),
        (r'SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}', "SendGrid API key", "high"),
        (r'(?i)"(password|secret|private_key|api_key)":\s*"[^"]{8,}"', "Credential in config", "high"),
        (r'svc\.cluster\.local', "Internal cluster DNS URL", "low"),
    ]

    for path in candidates:
        url = base + path
        try:
            r = session.get(url, timeout=10, allow_redirects=False)
            if r.status_code in (200, 206):
                body = r.text
                for pattern, label, severity in secret_patterns:
                    matches = re.findall(pattern, body)
                    if matches:
                        fid = "ENV-" + uuid.uuid4().hex[:6].upper()
                        ev = save_evidence(url, fid, "hunt",
                            {"method": "GET", "url": url, "headers": {}}, r,
                            f"{label} found at {path}")
                        findings.append(finding(
                            fid, url, "env_var_leak",
                            severity,
                            f"Env/config leak at {path}: {label}",
                            ev,
                            f"Found: {matches[:3]}. Exposed at unauthenticated endpoint.",
                            request_info={"method": "GET", "url": url},
                        ))
        except Exception:
            pass
        time.sleep(0.2)


def hunt_sentry_dsn(session, host_data, findings, scope):
    """Test Sentry DSN for unauthenticated write (event injection)."""
    # Look in evidence dir for DSN leaks found during JS analysis
    # Also check any dsn found in the body_excerpt
    body = host_data.get("body_excerpt", "")
    dsn_pat = re.compile(r'https://([a-f0-9]{32})@([a-zA-Z0-9\-\.]+)/(\d+)')
    matches = dsn_pat.findall(body)

    for key, host, project_id in matches:
        store_url = f"https://{host}/api/{project_id}/store/"
        payload = {
            "event_id": uuid.uuid4().hex,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "platform": "python",
            "level": "info",
            "message": "security-research-probe",
            "tags": {"researcher": "security-test"},
        }
        try:
            r = session.post(
                store_url,
                json=payload,
                headers={"X-Sentry-Auth": f"Sentry sentry_version=7, sentry_key={key}"},
                timeout=10,
            )
            if r.status_code == 200 and "id" in r.text:
                fid = "SENTRY-" + uuid.uuid4().hex[:6].upper()
                ev = save_evidence(store_url, fid, "hunt",
                    {"method": "POST", "url": store_url, "headers": {}, "body": json.dumps(payload)},
                    r, "Sentry DSN accepts unauth event write")
                findings.append(finding(
                    fid, host_data["url"], "sentry_unauth_write",
                    "medium",
                    f"Sentry DSN unauthenticated write — project {project_id} at {host}",
                    ev,
                    "Attacker can inject fake error events, manipulate dashboards, or exfil DSN metadata.",
                    request_info={"method": "POST", "url": store_url, "body": payload},
                ))
        except Exception:
            pass


def hunt_open_redirect(session, host_data, findings, scope):
    """Test common open redirect vectors."""
    url = host_data["url"]
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    redirect_params = ["redirect", "redirect_uri", "next", "url", "return", "returnUrl",
                       "goto", "to", "continue", "callback", "redir", "r", "location"]
    payloads = ["https://evil.com", "//evil.com", "/\\evil.com", "///evil.com"]

    for param in redirect_params:
        for payload in payloads:
            test_url = f"{base}/?{param}={payload}"
            try:
                r = session.get(test_url, timeout=8, allow_redirects=False)
                loc = r.headers.get("Location", "") or r.headers.get("Refresh", "")
                if "evil.com" in loc or r.status_code in (301, 302, 307, 308):
                    if "evil.com" in loc:
                        fid = "OR-" + uuid.uuid4().hex[:6].upper()
                        ev = save_evidence(test_url, fid, "hunt",
                            {"method": "GET", "url": test_url, "headers": {}}, r,
                            f"Open redirect: Location={loc}")
                        findings.append(finding(
                            fid, url, "open_redirect",
                            "medium",
                            f"Open redirect via ?{param}= → {loc}",
                            ev,
                            "Phishing vector. Chain with OAuth redirect_uri for token theft.",
                            request_info={"method": "GET", "url": test_url},
                        ))
                        return
            except Exception:
                pass
            time.sleep(0.1)


def hunt_subdomain_takeover(session, host_data, findings, scope):
    """Detect CNAME-to-unclaimed-service patterns in response."""
    url = host_data["url"]
    body = host_data.get("body_excerpt", "").lower()
    status = host_data.get("status", 0)

    takeover_sigs = {
        "framer": ["site not found | framer", "framer site not found"],
        "github_pages": ["there isn't a github pages site here", "404 there is no github pages"],
        "heroku": ["no such app", "herokucdn.com/error-pages/no-such-app"],
        "netlify": ["not found - request id"],
        "vercel": ["the deployment you are looking for does not exist"],
        "shopify": ["sorry, this shop is currently unavailable"],
        "surge": ["project not found"],
        "readme": ["project doesnt exist... yet!"],
        "fastly": ["fastly error: unknown domain"],
        "zendesk": ["help center closed"],
        "wordpress": ["do you want to register"],
        "tumblr": ["there's nothing here"],
    }

    for service, sigs in takeover_sigs.items():
        if any(sig in body for sig in sigs):
            fid = "TAKEOVER-" + uuid.uuid4().hex[:6].upper()
            findings.append(finding(
                fid, url, "subdomain_takeover",
                "medium",
                f"Possible subdomain takeover ({service}): {url} shows unclaimed service page",
                None,
                f"CNAME points to {service} but account is unclaimed. Register account to serve content under {urlparse(url).netloc}.",
            ))


def hunt_waf_bypass(session, host_data, findings, scope):
    """Test multipart junk prefix WAF bypass — check if payloads reach origin."""
    url = host_data["url"]
    cdns = host_data.get("cdn", [])
    if not any(c in cdns for c in ("cloudflare", "akamai", "incapsula")):
        return  # Only meaningful with WAF present

    # 8KB junk prefix to push WAF inspection boundary
    junk = "x" * 8192
    boundary = "----FormBoundary" + uuid.uuid4().hex[:16]
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="junk"\r\n\r\n'
        f"{junk}\r\n"
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="test"\r\n\r\n'
        f"<script>alert(1)</script>\r\n"
        f"--{boundary}--"
    ).encode()

    try:
        r = session.post(
            url,
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            timeout=15,
        )
        # WAF block = 403/406. Bypass = 200/400/500 (origin reached)
        if r.status_code not in (403, 406, 429):
            fid = "WAF-" + uuid.uuid4().hex[:6].upper()
            ev = save_evidence(url, fid, "hunt",
                {"method": "POST", "url": url, "headers": {"Content-Type": f"multipart/form-data; boundary={boundary}"}, "body": "8KB junk + <script>alert(1)</script>"},
                r,
                f"WAF bypass: payload returned {r.status_code} (not 403/406) — origin reached")
            findings.append(finding(
                fid, url, "waf_bypass",
                "medium",
                f"WAF bypass via multipart junk prefix — origin reached ({r.status_code})",
                ev,
                "Payloads >7KB junk prefix bypass body inspection. RCE/LFI/SQLi payloads reach origin server.",
                request_info={"method": "POST", "url": url, "note": "8KB junk prefix multipart"},
            ))
    except Exception:
        pass


def hunt_graphql(session, host_data, findings, scope):
    """Probe for GraphQL endpoint + introspection enabled."""
    base = host_data["url"].rstrip("/")
    endpoints = ["/graphql", "/api/graphql", "/query", "/gql", "/v1/graphql"]

    introspection_query = {"query": "{ __schema { types { name } } }"}

    for ep in endpoints:
        url = base + ep
        try:
            r = session.post(url, json=introspection_query, timeout=10)
            if r.status_code == 200 and "__schema" in r.text:
                fid = "GQL-" + uuid.uuid4().hex[:6].upper()
                ev = save_evidence(url, fid, "hunt",
                    {"method": "POST", "url": url, "body": json.dumps(introspection_query)}, r,
                    "GraphQL introspection enabled")
                type_count = r.text.count('"name"')
                findings.append(finding(
                    fid, host_data["url"], "graphql_introspection",
                    "low",
                    f"GraphQL introspection enabled at {ep} — {type_count} type names returned",
                    ev,
                    "Full schema enumerable. Attack: enumerate mutations for IDOR/auth bypass, batch query DoS.",
                    request_info={"method": "POST", "url": url, "body": introspection_query},
                ))
                break
        except Exception:
            pass
        time.sleep(0.2)


def hunt_information_disclosure(session, host_data, findings, scope):
    """Probe common info disclosure paths."""
    base = host_data["url"].rstrip("/")
    probes = [
        ("/robots.txt", 200, "robots_txt"),
        ("/sitemap.xml", 200, "sitemap"),
        ("/.git/HEAD", 200, "git_exposure"),
        ("/.git/config", 200, "git_exposure"),
        ("/.env", 200, "dotenv_exposure"),
        ("/server-status", 200, "apache_status"),
        ("/actuator", 200, "spring_actuator"),
        ("/actuator/env", 200, "spring_actuator_env"),
        ("/actuator/health", 200, "spring_health"),
        ("/debug/pprof/", 200, "go_pprof"),
        ("/swagger.json", 200, "swagger"),
        ("/openapi.json", 200, "openapi"),
        ("/api-docs", 200, "api_docs"),
        ("/_profiler", 200, "symfony_profiler"),
        ("/phpinfo.php", 200, "phpinfo"),
        ("/info.php", 200, "phpinfo"),
        ("/config.php.bak", 200, "backup_file"),
        ("/wp-config.php.bak", 200, "backup_file"),
    ]

    high_value = {".git", "actuator/env", ".env", "phpinfo", "backup_file", "spring_actuator_env"}

    for path, expected_status, vuln_type in probes:
        url = base + path
        try:
            r = session.get(url, timeout=8, allow_redirects=False)
            if r.status_code == expected_status:
                severity = "high" if vuln_type in high_value else "info"
                fid = "INFO-" + uuid.uuid4().hex[:6].upper()
                ev = save_evidence(url, fid, "hunt",
                    {"method": "GET", "url": url, "headers": {}}, r,
                    f"{vuln_type} at {path} — HTTP {r.status_code}")
                findings.append(finding(
                    fid, host_data["url"], "information_disclosure",
                    severity,
                    f"Info disclosure: {path} returns {r.status_code} ({vuln_type})",
                    ev,
                    f"Content: {r.text[:200]}",
                    request_info={"method": "GET", "url": url},
                ))
        except Exception:
            pass
        time.sleep(0.15)


# Registry of all hunt modules
HUNT_MODULES = [
    ("cors", hunt_cors),
    ("clickjacking", hunt_clickjacking),
    ("hsts", hunt_hsts),
    ("host_header_injection", hunt_host_header_injection),
    ("env_endpoints", hunt_env_endpoints),
    ("sentry_dsn", hunt_sentry_dsn),
    ("open_redirect", hunt_open_redirect),
    ("subdomain_takeover", hunt_subdomain_takeover),
    ("waf_bypass", hunt_waf_bypass),
    ("graphql", hunt_graphql),
    ("information_disclosure", hunt_information_disclosure),
]


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--surface", required=True, help="surface.json from Phase 3")
    parser.add_argument("--scope", default="config/scope.yaml")
    parser.add_argument("--output", required=True, help="Output findings.json path")
    parser.add_argument("--resume", action="store_true", help="Skip hosts already in output file")
    parser.add_argument("--proxy", default=None, help="HTTP proxy (Burp): http://127.0.0.1:8080")
    parser.add_argument("--module", default=None, help="Run only this module (e.g. env_endpoints)")
    args = parser.parse_args()

    scope = load_scope(args.scope)
    session = build_session(scope, proxy=args.proxy)

    with open(args.surface) as f:
        surface = json.load(f)

    # Load existing findings if resuming
    findings = []
    if args.resume and os.path.exists(args.output):
        with open(args.output) as f:
            findings = json.load(f)
        done_hosts = {fn["host"] for fn in findings}
        print(f"[*] Resuming — {len(done_hosts)} hosts already hunted")
    else:
        done_hosts = set()

    modules = HUNT_MODULES
    if args.module:
        modules = [(n, fn) for n, fn in HUNT_MODULES if n == args.module]
        if not modules:
            print(f"[!] Unknown module: {args.module}. Available: {[n for n,_ in HUNT_MODULES]}")
            sys.exit(1)

    hosts = list(surface.values())
    print(f"[*] Hunting {len(hosts)} hosts with {len(modules)} modules...")
    print(f"[*] Modules: {[n for n,_ in modules]}\n")

    out_of_scope = scope.get("out_of_scope", [])

    for i, host_data in enumerate(hosts, 1):
        url = host_data.get("url", "")
        if not url:
            continue

        # Skip out-of-scope
        if any(oos.lstrip("*").lstrip(".") in url or oos in url for oos in out_of_scope):
            continue

        if url in done_hosts and args.resume:
            continue

        print(f"  [{i}/{len(hosts)}] {url}")

        host_findings_before = len(findings)

        for mod_name, mod_fn in modules:
            try:
                mod_fn(session, host_data, findings, scope)
            except Exception as e:
                print(f"    [!] Module {mod_name} error: {e}")
            time.sleep(0.1)

        new = len(findings) - host_findings_before
        if new > 0:
            print(f"    [+] {new} finding(s)")

        # Write incrementally
        with open(args.output, "w") as f:
            json.dump(findings, f, indent=2)

    print(f"\n[✓] Hunt complete — {len(findings)} total findings → {args.output}")

    # Severity summary
    sev_count = {}
    for fn in findings:
        s = fn.get("severity", "unknown")
        sev_count[s] = sev_count.get(s, 0) + 1
    for sev in ("critical", "high", "medium", "low", "info"):
        if sev in sev_count:
            print(f"    {sev.upper():8s}: {sev_count[sev]}")

    print(f"\n[→] Next: python3 scripts/05_validate.py --findings {args.output} --scope config/scope.yaml --output recon/.../findings-validated.json")


if __name__ == "__main__":
    main()
