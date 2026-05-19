#!/usr/bin/env python3
"""
Phase 3: Attack Surface Mapper
Maps each live host → proxy chain, tech stack, auth surface, attack vectors.
Output: surface.json — input to Phase 4 hunt.

Usage:
    python3 scripts/03_surface_map.py \
        --hosts recon/example.com/live-hosts.txt \
        --js-dir recon/example.com/js-analysis \
        --scope config/scope.yaml \
        --output recon/example.com/surface.json
"""

import argparse
import json
import os
import re
import sys
import time
from urllib.parse import urlparse

import requests
import yaml

requests.packages.urllib3.disable_warnings()

# ─── Fingerprints ─────────────────────────────────────────────────────────────

CDN_SIGNATURES = {
    "cloudflare": ["cf-ray", "cloudflare", "cf-cache-status", "__cfduid"],
    "fastly": ["x-fastly-request-id", "fastly"],
    "akamai": ["x-akamai", "akamai"],
    "ddos-guard": ["ddos-guard", "__ddg"],
    "incapsula": ["x-iinfo", "incapsula"],
}

PROXY_SIGNATURES = {
    "envoy": ["x-envoy-upstream-service-time", "server: envoy"],
    "nginx": ["server: nginx"],
    "apache": ["server: apache"],
    "caddy": ["server: caddy"],
    "haproxy": ["x-haproxy", "server: haproxy"],
    "istio": ["x-envoy-peer-metadata", "istio"],
    "traefik": ["server: traefik"],
}

FRAMEWORK_SIGNATURES = {
    "nextjs": ["x-nextjs", "__next", "_next/static", "next-action"],
    "react": ["react", "__REACT", "react-dom"],
    "django": ["csrftoken", "django", "x-frame-options: sameorigin"],
    "rails": ["x-request-id", "_rails_", "x-powered-by: phusion passenger"],
    "laravel": ["laravel_session", "x-powered-by: php"],
    "spring": ["x-application-context", "spring"],
    "express": ["x-powered-by: express"],
    "fastapi": ["fastapi", "x-process-time"],
}

AUTH_SURFACE_PATTERNS = {
    "oauth2_par": ["/auth-flow/par", "/oauth/par", "/par"],
    "oauth2_authorize": ["/oauth/authorize", "/auth/authorize", "/auth-flow/authorize"],
    "oauth2_token": ["/oauth/token", "/auth-flow/token", "/token"],
    "login": ["/login", "/signin", "/auth", "/authenticate"],
    "logout": ["/logout", "/signout"],
    "register": ["/register", "/signup", "/create-account"],
    "password_reset": ["/forgot-password", "/reset-password", "/password/reset"],
    "otp": ["/otp", "/verify-otp", "/send-otp", "/run-challenge", "/verify-challenge"],
    "api_key_auth": ["/api-key", "/apikey"],
    "saml": ["/saml", "/sso", "/saml/acs", "/saml/metadata"],
    "webauthn": ["/webauthn", "/passkey", "/fido"],
}

ATTACK_VECTORS = {
    "host_header_injection": {
        "applies_when": ["proxy_chain_length > 1", "has_email_endpoints", "cloudflare"],
        "targets": ["password_reset", "email_verification", "webhook"],
        "technique": "X-Forwarded-Host injection → password reset poisoning / cache poisoning",
    },
    "oauth_pkce_bypass": {
        "applies_when": ["oauth2_par", "oauth2_authorize"],
        "targets": ["par_endpoint", "authorize_endpoint", "token_endpoint"],
        "technique": "code_challenge format not validated at PAR — test code_verifier bypass at token exchange",
    },
    "otp_rate_limit": {
        "applies_when": ["otp"],
        "targets": ["otp_endpoint", "challenge_endpoint"],
        "technique": "Rate limit keyed on session/flow ID (attacker-rotatable) not phone/IP — brute force",
    },
    "idor": {
        "applies_when": ["always"],
        "targets": ["all_authenticated_endpoints"],
        "technique": "Replace numeric/UUID IDs with other users' IDs — horizontal privilege escalation",
    },
    "ssrf": {
        "applies_when": ["always"],
        "targets": ["url_params", "webhook_endpoints", "import_endpoints", "pdf_generation"],
        "technique": "Internal service enumeration — target cloud metadata, cluster DNS, admin APIs",
    },
    "waf_bypass": {
        "applies_when": ["cloudflare", "waf"],
        "targets": ["all_endpoints"],
        "technique": "Multipart junk prefix >7KB bypasses body inspection — reach origin with payloads",
    },
    "subdomain_takeover": {
        "applies_when": ["cname_to_third_party"],
        "targets": ["unclaimed_cname"],
        "technique": "Claim unclaimed third-party service account to serve content under target domain",
    },
    "env_var_leak": {
        "applies_when": ["nextjs", "react"],
        "targets": ["/env.json", "script#environment-variables", "/_next/static/chunks/*.js"],
        "technique": "Parse embedded env blocks — extract API keys, DSNs, internal URLs",
    },
    "graphql_introspection": {
        "applies_when": ["graphql_endpoint"],
        "targets": ["/graphql", "/api/graphql", "/query"],
        "technique": "Introspection → full schema → IDOR via query field, batch DoS, auth bypass",
    },
    "jwt_attacks": {
        "applies_when": ["jwt_auth"],
        "targets": ["all_authenticated_endpoints"],
        "technique": "alg:none, weak secret brute, kid path traversal, jwks confusion",
    },
    "sentry_unauth_write": {
        "applies_when": ["sentry_dsn_found"],
        "targets": ["sentry_dsn_endpoint"],
        "technique": "POST to /api/<project>/store/ with valid DSN — inject fake errors, exfil config",
    },
}


# ─── Core ─────────────────────────────────────────────────────────────────────

def load_scope(path):
    with open(path) as f:
        return yaml.safe_load(f)


def get_headers(scope):
    headers = {
        "User-Agent": "Mozilla/5.0 (Security Research)",
        "Accept": "*/*",
    }
    headers.update(scope.get("required_headers", {}))
    return headers


def probe_host(url, headers, timeout=15):
    try:
        r = requests.get(url, headers=headers, timeout=timeout, verify=False, allow_redirects=True)
        return {
            "status": r.status_code,
            "headers": dict(r.headers),
            "body_excerpt": r.text[:2000],
            "final_url": r.url,
        }
    except Exception as e:
        return {"error": str(e)}


def detect_cdn(response_headers):
    found = []
    header_str = " ".join(f"{k.lower()}: {v.lower()}" for k, v in response_headers.items())
    for cdn, sigs in CDN_SIGNATURES.items():
        if any(s in header_str for s in sigs):
            found.append(cdn)
    return found


def detect_proxy(response_headers):
    found = []
    header_str = " ".join(f"{k.lower()}: {v.lower()}" for k, v in response_headers.items())
    for proxy, sigs in PROXY_SIGNATURES.items():
        if any(s in header_str for s in sigs):
            found.append(proxy)
    return found


def detect_framework(response_headers, body_excerpt):
    found = []
    header_str = " ".join(f"{k.lower()}: {v.lower()}" for k, v in response_headers.items())
    combined = header_str + " " + body_excerpt.lower()
    for fw, sigs in FRAMEWORK_SIGNATURES.items():
        if any(s.lower() in combined for s in sigs):
            found.append(fw)
    return found


def detect_auth_surface(urls, endpoints_file=None):
    """Find auth-related endpoints from known URL list + JS-extracted endpoints."""
    surface = {}
    all_urls = list(urls)

    if endpoints_file and os.path.exists(endpoints_file):
        with open(endpoints_file) as f:
            for line in f:
                # Format: [source_url] /api/path
                parts = line.strip().split("] ", 1)
                if len(parts) == 2:
                    all_urls.append(parts[1])

    for url in all_urls:
        url_lower = url.lower()
        for auth_type, patterns in AUTH_SURFACE_PATTERNS.items():
            for pat in patterns:
                if pat.lower() in url_lower:
                    surface.setdefault(auth_type, [])
                    if url not in surface[auth_type]:
                        surface[auth_type].append(url)
    return surface


def map_attack_vectors(cdn, proxy, framework, auth_surface, js_analysis_dir):
    """Determine which attack vectors apply given discovered surface."""
    applicable = {}

    flags = set()
    flags.update(cdn)
    flags.update(proxy)
    flags.update(framework)
    flags.update(auth_surface.keys())

    # Check JS analysis for additional flags
    if js_analysis_dir and os.path.isdir(js_analysis_dir):
        api_keys_path = os.path.join(js_analysis_dir, "api-keys.txt")
        if os.path.exists(api_keys_path):
            content = open(api_keys_path).read().lower()
            if "sentry" in content:
                flags.add("sentry_dsn_found")
            if "aiza" in content or "google_maps" in content:
                flags.add("google_maps_key_found")

    # Check proxy chain length
    proxy_chain_length = len(cdn) + len(proxy)
    if proxy_chain_length > 1:
        flags.add("proxy_chain_length > 1")

    for vector, config in ATTACK_VECTORS.items():
        cond = config["applies_when"]
        if "always" in cond or any(c in flags or c in str(flags) for c in cond):
            applicable[vector] = {
                "targets": config["targets"],
                "technique": config["technique"],
                "priority": "high" if vector in ("otp_rate_limit", "oauth_pkce_bypass", "idor", "ssrf") else "medium",
            }

    return applicable


def parse_live_hosts_file(path):
    """Parse httpx output: 'https://host.com [200] [Title] [Tech]'"""
    entries = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if not parts:
                continue
            url = parts[0]
            if not url.startswith("http"):
                continue
            entries.append({
                "url": url,
                "raw": line,
            })
    return entries


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hosts", required=True, help="live-hosts.txt from Phase 1")
    parser.add_argument("--js-dir", default=None, help="JS analysis directory from Phase 2")
    parser.add_argument("--scope", default="config/scope.yaml", help="scope.yaml")
    parser.add_argument("--output", required=True, help="Output surface.json path")
    args = parser.parse_args()

    scope = load_scope(args.scope)
    headers = get_headers(scope)
    out_of_scope = scope.get("out_of_scope", [])

    hosts = parse_live_hosts_file(args.hosts)
    print(f"[*] Mapping attack surface for {len(hosts)} live hosts...")

    surface_map = {}

    for i, entry in enumerate(hosts, 1):
        url = entry["url"]
        parsed = urlparse(url)
        host = parsed.netloc

        # Skip out-of-scope
        skip = False
        for oos in out_of_scope:
            if oos.lstrip("*").lstrip(".") in host or oos in url:
                print(f"  [SKIP] {url} — out of scope ({oos})")
                skip = True
                break
        if skip:
            continue

        print(f"  [{i}/{len(hosts)}] {url}")

        probe = probe_host(url, headers)
        if "error" in probe:
            print(f"    [!] Error: {probe['error']}")
            surface_map[url] = {"url": url, "error": probe["error"]}
            continue

        resp_headers = probe.get("headers", {})
        body = probe.get("body_excerpt", "")

        cdn = detect_cdn(resp_headers)
        proxy = detect_proxy(resp_headers)
        framework = detect_framework(resp_headers, body)

        # Interesting header flags
        interesting_headers = {}
        for hk, hv in resp_headers.items():
            if hk.lower() in ("server", "x-powered-by", "via", "x-forwarded-for",
                              "x-envoy-upstream-service-time", "cf-ray", "x-request-id",
                              "access-control-allow-origin", "x-frame-options",
                              "content-security-policy", "strict-transport-security"):
                interesting_headers[hk] = hv

        # CORS check
        cors_open = resp_headers.get("Access-Control-Allow-Origin", "") in ("*", "null")

        # Framing protection
        has_frame_protection = (
            "x-frame-options" in {k.lower() for k in resp_headers}
            or "frame-ancestors" in resp_headers.get("Content-Security-Policy", "").lower()
        )

        # HSTS
        has_hsts = "strict-transport-security" in {k.lower() for k in resp_headers}

        # Auth surface (using raw URL + JS endpoints)
        endpoints_file = os.path.join(args.js_dir, "endpoints.txt") if args.js_dir else None
        auth_surface = detect_auth_surface([url], endpoints_file)

        # Attack vectors
        attack_vectors = map_attack_vectors(cdn, proxy, framework, auth_surface, args.js_dir)

        surface_map[url] = {
            "url": url,
            "status": probe["status"],
            "final_url": probe.get("final_url", url),
            "cdn": cdn,
            "proxy_chain": proxy,
            "framework": framework,
            "interesting_headers": interesting_headers,
            "cors_open": cors_open,
            "has_frame_protection": has_frame_protection,
            "has_hsts": has_hsts,
            "auth_surface": auth_surface,
            "attack_vectors": attack_vectors,
            "body_excerpt": body[:500],
        }

        # Quick win checks inline
        quick_wins = []
        if cors_open:
            quick_wins.append("CORS wildcard — test with credentialed request")
        if not has_frame_protection:
            quick_wins.append("No clickjacking protection — check for sensitive forms")
        if not has_hsts and parsed.scheme == "https":
            quick_wins.append("No HSTS — downgrade possible if HTTP also serves content")
        if "x-powered-by" in {k.lower() for k in resp_headers}:
            quick_wins.append(f"X-Powered-By exposed: {resp_headers.get('X-Powered-By', resp_headers.get('x-powered-by', ''))}")

        if quick_wins:
            surface_map[url]["quick_wins"] = quick_wins

        time.sleep(0.2)  # polite pacing

    # Write output
    os.makedirs(os.path.dirname(args.output) if os.path.dirname(args.output) else ".", exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(surface_map, f, indent=2)

    print(f"\n[✓] Surface map written → {args.output}")
    print(f"    Hosts mapped: {len(surface_map)}")

    # Summary of top attack vectors across all hosts
    vector_counts = {}
    for _, data in surface_map.items():
        for v in data.get("attack_vectors", {}):
            vector_counts[v] = vector_counts.get(v, 0) + 1

    if vector_counts:
        print("\n  Top attack vectors across all hosts:")
        for v, count in sorted(vector_counts.items(), key=lambda x: -x[1]):
            print(f"    {count:3d}x  {v}")

    print(f"\n[→] Next: python3 scripts/04_hunt.py --surface {args.output} --scope config/scope.yaml --output recon/.../findings.json")


if __name__ == "__main__":
    main()
