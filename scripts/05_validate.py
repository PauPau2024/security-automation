#!/usr/bin/env python3
"""
Phase 5: Finding Validation
Re-reproduces each finding, scores CVSS 3.1, assesses impact, confirms scope.
Outputs findings-validated.json — input to Phase 6 report generation.

Usage:
    python3 scripts/05_validate.py \
        --findings recon/example.com/findings.json \
        --scope config/scope.yaml \
        --output recon/example.com/findings-validated.json
"""

import argparse
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import yaml

requests.packages.urllib3.disable_warnings()

# ─── CVSS 3.1 Base Score Reference ────────────────────────────────────────────
# Not computing full score here — providing guidance for manual entry.
# Automated scoring is unreliable without full context. Use this as a checklist.

CVSS_GUIDANCE = {
    "cors_misconfiguration": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "score": 6.5,
        "severity": "medium",
    },
    "clickjacking": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "score": 4.6,
        "severity": "medium",
    },
    "host_header_injection": {
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "score": 5.4,
        "severity": "medium",
    },
    "env_var_leak": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "score": 7.5,
        "severity": "high",
    },
    "sentry_unauth_write": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "score": 6.5,
        "severity": "medium",
    },
    "open_redirect": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "score": 6.1,
        "severity": "medium",
    },
    "subdomain_takeover": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "score": 6.1,
        "severity": "medium",
    },
    "waf_bypass": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
        "score": 7.2,
        "severity": "high",
    },
    "graphql_introspection": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "score": 5.3,
        "severity": "medium",
    },
    "information_disclosure": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "score": 7.5,
        "severity": "high",
    },
    "missing_hsts": {
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "score": 6.8,
        "severity": "medium",
    },
}

# ─── Reproducers ──────────────────────────────────────────────────────────────

def reproduce_finding(finding, session, headers):
    """Attempt to reproduce a finding. Returns (reproduced: bool, new_evidence: str)."""
    vector = finding.get("vector", "")
    req = finding.get("request") or {}
    url = req.get("url") or finding.get("host", "")

    if not url:
        return False, "No URL to reproduce"

    try:
        method = req.get("method", "GET").upper()
        req_headers = dict(headers)
        req_headers.update(req.get("headers") or {})
        body = req.get("body")

        if method == "GET":
            r = session.get(url, headers=req_headers, timeout=15)
        elif method == "POST":
            if isinstance(body, dict):
                r = session.post(url, json=body, headers=req_headers, timeout=15)
            else:
                r = session.post(url, data=body or "", headers=req_headers, timeout=15)
        else:
            return False, f"Unhandled method: {method}"

        # Reproduce checks per vector type
        if vector == "cors_misconfiguration":
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            return "evil.com" in acao or acao == "*", f"ACAO={acao}"

        elif vector == "env_var_leak":
            return r.status_code == 200 and len(r.text) > 50, f"HTTP {r.status_code}, {len(r.text)} bytes"

        elif vector == "sentry_unauth_write":
            return r.status_code == 200 and '"id"' in r.text, f"HTTP {r.status_code}: {r.text[:100]}"

        elif vector == "open_redirect":
            loc = r.headers.get("Location", "")
            return "evil.com" in loc, f"Location: {loc}"

        elif vector == "subdomain_takeover":
            return r.status_code in (200, 404) and any(
                sig in r.text.lower() for sig in [
                    "site not found", "there isn't a github pages",
                    "no such app", "not found - request id",
                ]
            ), f"HTTP {r.status_code}"

        elif vector == "waf_bypass":
            return r.status_code not in (403, 406, 429), f"HTTP {r.status_code} (not blocked)"

        elif vector == "graphql_introspection":
            return r.status_code == 200 and "__schema" in r.text, f"HTTP {r.status_code}"

        elif vector == "information_disclosure":
            return r.status_code == 200, f"HTTP {r.status_code}, {len(r.text)} bytes"

        elif vector == "missing_hsts":
            return r.status_code < 400, f"HTTP {r.status_code} on plain HTTP"

        elif vector == "host_header_injection":
            return "evil.com" in r.text or "evil.com" in r.headers.get("Location", ""), \
                   f"HTTP {r.status_code}: evil.com in response={('evil.com' in r.text)}"

        else:
            # Generic: if it returned non-error on first try, assume reproducible
            return r.status_code < 500, f"HTTP {r.status_code}"

    except Exception as e:
        return False, f"Exception: {e}"


def assess_impact(finding):
    """Produce plain-English impact statement from finding type + context."""
    vector = finding.get("vector", "")
    host = finding.get("host", "")
    detail = finding.get("detail", "")

    impact_map = {
        "cors_misconfiguration": (
            "Attacker hosts malicious page that makes credentialed cross-origin requests to the target. "
            "Reads authenticated API responses — account data, session tokens, PII."
        ),
        "clickjacking": (
            "Attacker overlays transparent iframe over victim's browser. "
            "Victim unknowingly clicks target UI — credential submission, form completion, account action."
        ),
        "host_header_injection": (
            "If password reset or email verification endpoint uses Host header to build link URLs, "
            "attacker poisons reset links delivered to real users — captures reset tokens at attacker-controlled domain."
        ),
        "env_var_leak": (
            "API keys, service credentials, and internal URLs exposed without authentication. "
            "Each leaked key enables a separate attack: Sentry → error injection, Maps → quota abuse/billing, "
            "internal URLs → direct service access bypassing perimeter."
        ),
        "sentry_unauth_write": (
            "Attacker injects arbitrary error events into Sentry project. "
            "Manipulates error dashboards, triggers false alerts, or leaks environment data visible in Sentry UI."
        ),
        "open_redirect": (
            "Phishing: attacker crafts redirect URL on legitimate domain — bypasses email filters. "
            "Chain with OAuth: redirect_uri=<open-redirect> to steal auth codes."
        ),
        "subdomain_takeover": (
            "Attacker claims unclaimed third-party service account matching dangling CNAME. "
            "Serves malicious content (phishing, malware) under legitimate subdomain with valid TLS. "
            "Victims trust domain as belonging to organization."
        ),
        "waf_bypass": (
            "WAF body inspection bypassed. RCE, LFI, SQLi, Log4Shell payloads reach origin server unfiltered. "
            "Exploitability depends on origin application vulnerabilities."
        ),
        "graphql_introspection": (
            "Full schema exposed. Attacker enumerates all types, queries, mutations. "
            "Enables targeted IDOR via obscure mutation fields, batch query DoS."
        ),
        "information_disclosure": (
            "Sensitive internal information exposed without authentication. "
            "Impact depends on file: .git → source code exfiltration; actuator/env → credentials; phpinfo → server config."
        ),
        "missing_hsts": (
            "HTTPS site also serves plain HTTP without HSTS. "
            "MitM on same network intercepts/modifies requests, steals session cookies, injects content."
        ),
    }

    return impact_map.get(vector, f"Security impact of {vector} at {host}. Detail: {detail[:200]}")


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--findings", required=True)
    parser.add_argument("--scope", default="config/scope.yaml")
    parser.add_argument("--output", required=True)
    parser.add_argument("--proxy", default=None)
    args = parser.parse_args()

    with open(args.scope) as f:
        scope = yaml.safe_load(f)

    with open(args.findings) as f:
        findings = json.load(f)

    headers = {"User-Agent": "Mozilla/5.0 (Security Research)"}
    headers.update(scope.get("required_headers", {}))

    session = requests.Session()
    session.verify = False
    session.headers.update(headers)
    if args.proxy:
        session.proxies = {"http": args.proxy, "https": args.proxy}

    out_of_scope = scope.get("out_of_scope", [])
    in_scope = scope.get("in_scope", [])

    validated = []
    skipped = 0

    print(f"[*] Validating {len(findings)} findings...")

    for i, fn in enumerate(findings, 1):
        fid = fn.get("id", f"F{i:04d}")
        host = fn.get("host", "")
        vector = fn.get("vector", "")

        print(f"  [{i}/{len(findings)}] {fid} — {vector} @ {host}")

        # Scope check
        in_scope_flag = any(
            oos.lstrip("*").lstrip(".") not in host
            for oos in out_of_scope
        ) if out_of_scope else True

        oos_flag = any(
            oos.lstrip("*").lstrip(".") in host or oos in host
            for oos in out_of_scope
        )

        if oos_flag:
            print(f"    [SKIP] Out of scope")
            skipped += 1
            continue

        # Skip self-XSS, missing-header-only
        auto_skip_vectors = {"self_xss", "missing_header_only"}
        if vector in auto_skip_vectors:
            print(f"    [SKIP] Not reportable ({vector})")
            skipped += 1
            continue

        # Reproduce
        reproduced, repro_note = reproduce_finding(fn, session, headers)
        print(f"    {'[✓]' if reproduced else '[✗]'} Reproduced: {repro_note}")

        if not reproduced:
            print(f"    [SKIP] Cannot reproduce — dropping")
            skipped += 1
            continue

        # CVSS
        cvss_info = CVSS_GUIDANCE.get(vector, {})
        cvss_vector = cvss_info.get("vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
        cvss_score = cvss_info.get("score", 0.0)
        severity = cvss_info.get("severity", fn.get("severity", "low"))

        # Impact
        impact = assess_impact(fn)

        validated_finding = {
            **fn,
            "validated": True,
            "reproduced": reproduced,
            "reproduce_note": repro_note,
            "cvss_vector": cvss_vector,
            "cvss_score": cvss_score,
            "severity": severity,
            "impact": impact,
            "validated_at": datetime.now(timezone.utc).isoformat(),
        }
        validated.append(validated_finding)
        time.sleep(0.3)

    os.makedirs(os.path.dirname(args.output) if os.path.dirname(args.output) else ".", exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(validated, f, indent=2)

    print(f"\n[✓] Validation complete")
    print(f"    Total    : {len(findings)}")
    print(f"    Validated: {len(validated)}")
    print(f"    Skipped  : {skipped}")

    sev_count = {}
    for fn in validated:
        s = fn.get("severity", "unknown")
        sev_count[s] = sev_count.get(s, 0) + 1
    for sev in ("critical", "high", "medium", "low", "info"):
        if sev in sev_count:
            print(f"    {sev.upper():8s}: {sev_count[sev]}")

    print(f"\n[→] Next: python3 scripts/06_report.py --findings {args.output} --output reports/example.com/")


if __name__ == "__main__":
    main()
