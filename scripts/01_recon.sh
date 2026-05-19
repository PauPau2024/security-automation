#!/usr/bin/env bash
# Phase 1: Recon — subdomain enum, live host probe, URL crawl, JS file collection
# Usage: bash scripts/01_recon.sh config/scope.yaml

set -euo pipefail

SCOPE_FILE="${1:-config/scope.yaml}"

if [[ ! -f "$SCOPE_FILE" ]]; then
  echo "[ERROR] scope.yaml not found: $SCOPE_FILE"
  echo "Copy config/scope.yaml.example to config/scope.yaml and fill in your target."
  exit 1
fi

# Parse scope.yaml (requires python3 + pyyaml)
DOMAIN=$(python3 -c "import yaml; d=yaml.safe_load(open('$SCOPE_FILE')); print(d['target']['domain'])")
OUTPUT_BASE=$(python3 -c "import yaml; d=yaml.safe_load(open('$SCOPE_FILE')); print(d['output']['recon'].replace('{target}', d['target']['domain']))")
WORDLIST_SUBS=$(python3 -c "import yaml; d=yaml.safe_load(open('$SCOPE_FILE')); print(d['wordlists']['subdomains'])")
WORDLIST_DIRS=$(python3 -c "import yaml; d=yaml.safe_load(open('$SCOPE_FILE')); print(d['wordlists']['directories'])")

mkdir -p "$OUTPUT_BASE"

echo "[*] Target: $DOMAIN"
echo "[*] Output: $OUTPUT_BASE"
echo ""

# ─── Subdomain Enumeration ────────────────────────────────────────────────────
echo "[Phase 1.1] Subdomain enumeration..."

SUBS_FILE="$OUTPUT_BASE/subdomains.txt"
> "$SUBS_FILE"

if command -v subfinder &>/dev/null; then
  echo "  [+] subfinder..."
  subfinder -d "$DOMAIN" -silent 2>/dev/null >> "$SUBS_FILE" || true
else
  echo "  [!] subfinder not found — install: go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
fi

if command -v amass &>/dev/null; then
  echo "  [+] amass (passive)..."
  amass enum -passive -d "$DOMAIN" 2>/dev/null >> "$SUBS_FILE" || true
else
  echo "  [!] amass not found — install: go install -v github.com/owasp-amass/amass/v4/...@master"
fi

# Always add the root domain itself
echo "$DOMAIN" >> "$SUBS_FILE"

# Deduplicate
sort -u "$SUBS_FILE" -o "$SUBS_FILE"
SUBS_COUNT=$(wc -l < "$SUBS_FILE")
echo "  [✓] $SUBS_COUNT unique subdomains"

# ─── Live Host Probing ────────────────────────────────────────────────────────
echo ""
echo "[Phase 1.2] Live host probing with httpx..."

LIVE_FILE="$OUTPUT_BASE/live-hosts.txt"

if command -v httpx &>/dev/null; then
  httpx \
    -l "$SUBS_FILE" \
    -title \
    -tech-detect \
    -status-code \
    -server \
    -follow-redirects \
    -timeout 10 \
    -threads 50 \
    -silent \
    -o "$LIVE_FILE" 2>/dev/null || true
  LIVE_COUNT=$(wc -l < "$LIVE_FILE")
  echo "  [✓] $LIVE_COUNT live hosts"
else
  echo "  [!] httpx not found — install: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
  # Fallback: basic curl check
  while IFS= read -r sub; do
    if curl -sk --max-time 5 "https://$sub" -o /dev/null -w "%{http_code}" | grep -qv "^000$"; then
      echo "https://$sub" >> "$LIVE_FILE"
    fi
  done < "$SUBS_FILE"
fi

# ─── URL Crawling ─────────────────────────────────────────────────────────────
echo ""
echo "[Phase 1.3] URL crawling..."

URLS_FILE="$OUTPUT_BASE/urls.txt"
> "$URLS_FILE"

if command -v katana &>/dev/null; then
  echo "  [+] katana..."
  katana -list "$LIVE_FILE" -silent -depth 3 -js-crawl 2>/dev/null >> "$URLS_FILE" || true
else
  echo "  [!] katana not found — install: go install github.com/projectdiscovery/katana/cmd/katana@latest"
fi

if command -v waybackurls &>/dev/null; then
  echo "  [+] waybackurls..."
  cat "$SUBS_FILE" | waybackurls 2>/dev/null >> "$URLS_FILE" || true
else
  echo "  [!] waybackurls not found — install: go install github.com/tomnomnom/waybackurls@latest"
fi

if command -v gau &>/dev/null; then
  echo "  [+] gau..."
  gau "$DOMAIN" --subs 2>/dev/null >> "$URLS_FILE" || true
else
  echo "  [!] gau not found — install: go install github.com/lc/gau/v2/cmd/gau@latest"
fi

sort -u "$URLS_FILE" -o "$URLS_FILE"
URLS_COUNT=$(wc -l < "$URLS_FILE")
echo "  [✓] $URLS_COUNT unique URLs"

# ─── JS File Collection ───────────────────────────────────────────────────────
echo ""
echo "[Phase 1.4] Collecting JS file URLs..."

JS_FILE="$OUTPUT_BASE/js-files.txt"
grep -iE '\.js(\?|$)' "$URLS_FILE" | sort -u > "$JS_FILE" || true
JS_COUNT=$(wc -l < "$JS_FILE")
echo "  [✓] $JS_COUNT JS files found"

# Also extract JS from live host page sources
echo "  [+] Crawling page source for inline/additional JS refs..."
while IFS= read -r url; do
  curl -sk --max-time 10 "$url" 2>/dev/null \
    | grep -oE 'src="[^"]*\.js[^"]*"' \
    | grep -oE '"[^"]*"' \
    | tr -d '"' \
    | while IFS= read -r jsref; do
        if [[ "$jsref" == http* ]]; then
          echo "$jsref"
        else
          base=$(echo "$url" | grep -oE 'https?://[^/]+')
          echo "${base}${jsref}"
        fi
      done
done < "$LIVE_FILE" >> "$JS_FILE" 2>/dev/null || true

sort -u "$JS_FILE" -o "$JS_FILE"
JS_COUNT=$(wc -l < "$JS_FILE")
echo "  [✓] $JS_COUNT JS files (after page source crawl)"

# ─── Directory Fuzzing ────────────────────────────────────────────────────────
echo ""
echo "[Phase 1.5] Directory fuzzing on top live hosts..."

DIR_FILE="$OUTPUT_BASE/directories.txt"
> "$DIR_FILE"

# Fuzz top 10 most interesting hosts (auth, api, pay, admin, app prefixes first)
INTERESTING_HOSTS=$(grep -iE 'auth|api|pay|admin|app|dashboard|internal|portal|manage' "$LIVE_FILE" | head -5 || head -5 "$LIVE_FILE")

if command -v ffuf &>/dev/null; then
  while IFS= read -r host_line; do
    HOST_URL=$(echo "$host_line" | awk '{print $1}')
    echo "  [+] Fuzzing: $HOST_URL"
    ffuf \
      -w "$WORDLIST_DIRS" \
      -u "${HOST_URL}/FUZZ" \
      -mc 200,201,204,301,302,307,401,403 \
      -t 20 \
      -rate 10 \
      -timeout 10 \
      -o "${DIR_FILE}.tmp" \
      -of json \
      -s 2>/dev/null || true
    if [[ -f "${DIR_FILE}.tmp" ]]; then
      python3 -c "
import json, sys
try:
  d = json.load(open('${DIR_FILE}.tmp'))
  for r in d.get('results', []):
    print(f\"{r['status']} {r['url']}\")
except: pass
" >> "$DIR_FILE" || true
      rm -f "${DIR_FILE}.tmp"
    fi
  done <<< "$INTERESTING_HOSTS"
else
  echo "  [!] ffuf not found — install: go install github.com/ffuf/ffuf/v2@latest"
fi

echo ""
echo "═══════════════════════════════════════════════════════"
echo "[✓] Phase 1 Complete"
echo "    Subdomains : $SUBS_COUNT"
echo "    Live hosts : $LIVE_COUNT"
echo "    URLs       : $URLS_COUNT"
echo "    JS files   : $JS_COUNT"
echo "    Output dir : $OUTPUT_BASE"
echo "═══════════════════════════════════════════════════════"
echo ""
echo "[→] Next: go run scripts/02_js_extract.go -input $JS_FILE -output $OUTPUT_BASE/js-analysis/"
