#!/usr/bin/env bash
# Master orchestration loop — runs all 6 phases, loops until no new findings.
# Usage: bash scripts/run_loop.sh config/scope.yaml [--proxy http://127.0.0.1:8080]

set -euo pipefail

SCOPE_FILE="${1:-config/scope.yaml}"
PROXY_ARG=""
if [[ "${2:-}" == "--proxy" && -n "${3:-}" ]]; then
  PROXY_ARG="--proxy $3"
fi

if [[ ! -f "$SCOPE_FILE" ]]; then
  echo "[ERROR] scope.yaml not found. Copy config/scope.yaml.example → config/scope.yaml"
  exit 1
fi

DOMAIN=$(python3 -c "import yaml; d=yaml.safe_load(open('$SCOPE_FILE')); print(d['target']['domain'])")
RECON_DIR=$(python3 -c "import yaml; d=yaml.safe_load(open('$SCOPE_FILE')); print(d['output']['recon'].replace('{target}', d['target']['domain']))")
REPORT_DIR=$(python3 -c "import yaml; d=yaml.safe_load(open('$SCOPE_FILE')); print(d['output']['reports'].replace('{target}', d['target']['domain']))")

JS_DIR="$RECON_DIR/js-analysis"
SURFACE_FILE="$RECON_DIR/surface.json"
FINDINGS_RAW="$RECON_DIR/findings.json"
FINDINGS_VALIDATED="$RECON_DIR/findings-validated.json"

ITERATION=0
LAST_FINDING_COUNT=0

echo "╔══════════════════════════════════════════════════════╗"
echo "║         Security Automation Loop                    ║"
echo "╠══════════════════════════════════════════════════════╣"
echo "║  Target : $DOMAIN"
echo "║  Scope  : $SCOPE_FILE"
echo "║  Output : $RECON_DIR"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

while true; do
  ITERATION=$((ITERATION + 1))
  echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  echo "  LOOP ITERATION $ITERATION — $(date '+%Y-%m-%d %H:%M:%S')"
  echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

  # ── Phase 1: Recon ──────────────────────────────────────────
  echo ""
  echo "[Phase 1] Recon..."
  bash scripts/01_recon.sh "$SCOPE_FILE"

  # ── Phase 2: JS Analysis ────────────────────────────────────
  echo ""
  echo "[Phase 2] JS Analysis..."
  JS_FILE="$RECON_DIR/js-files.txt"
  if [[ -f "$JS_FILE" && $(wc -l < "$JS_FILE") -gt 0 ]]; then
    go run scripts/02_js_extract.go \
      -input "$JS_FILE" \
      -output "$JS_DIR"
  else
    echo "  [!] No JS files found — skipping"
  fi

  # ── Phase 3: Surface Map ────────────────────────────────────
  echo ""
  echo "[Phase 3] Attack Surface Mapping..."
  LIVE_FILE="$RECON_DIR/live-hosts.txt"
  if [[ -f "$LIVE_FILE" ]]; then
    python3 scripts/03_surface_map.py \
      --hosts "$LIVE_FILE" \
      --js-dir "$JS_DIR" \
      --scope "$SCOPE_FILE" \
      --output "$SURFACE_FILE"
  else
    echo "  [!] No live hosts file — skipping surface map"
  fi

  # ── Phase 4: Hunt ───────────────────────────────────────────
  echo ""
  echo "[Phase 4] Vulnerability Hunt..."
  if [[ -f "$SURFACE_FILE" ]]; then
    RESUME_FLAG=""
    [[ -f "$FINDINGS_RAW" ]] && RESUME_FLAG="--resume"
    python3 scripts/04_hunt.py \
      --surface "$SURFACE_FILE" \
      --scope "$SCOPE_FILE" \
      --output "$FINDINGS_RAW" \
      $RESUME_FLAG \
      $PROXY_ARG
  else
    echo "  [!] No surface.json — skipping hunt"
  fi

  # ── Phase 5: Validate ───────────────────────────────────────
  echo ""
  echo "[Phase 5] Validate Findings..."
  if [[ -f "$FINDINGS_RAW" ]]; then
    python3 scripts/05_validate.py \
      --findings "$FINDINGS_RAW" \
      --scope "$SCOPE_FILE" \
      --output "$FINDINGS_VALIDATED" \
      $PROXY_ARG
  else
    echo "  [!] No findings.json — skipping validation"
  fi

  # ── Phase 6: Report ─────────────────────────────────────────
  echo ""
  echo "[Phase 6] Generate Reports..."
  if [[ -f "$FINDINGS_VALIDATED" ]]; then
    python3 scripts/06_report.py \
      --findings "$FINDINGS_VALIDATED" \
      --scope "$SCOPE_FILE" \
      --output "$REPORT_DIR"
  fi

  # ── Loop Decision ───────────────────────────────────────────
  CURRENT_COUNT=0
  [[ -f "$FINDINGS_VALIDATED" ]] && CURRENT_COUNT=$(python3 -c "import json; d=json.load(open('$FINDINGS_VALIDATED')); print(len([x for x in d if x.get('validated')]))" 2>/dev/null || echo 0)

  NEW_FINDINGS=$((CURRENT_COUNT - LAST_FINDING_COUNT))
  LAST_FINDING_COUNT=$CURRENT_COUNT

  echo ""
  echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  echo "  ITERATION $ITERATION SUMMARY"
  echo "  Validated findings: $CURRENT_COUNT total, $NEW_FINDINGS new this iteration"
  echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

  if [[ $NEW_FINDINGS -eq 0 && $ITERATION -gt 1 ]]; then
    echo ""
    echo "  No new findings this iteration."
    echo "  Options:"
    echo "    1. Run with different wordlists (update config/scope.yaml)"
    echo "    2. Add credentials for authenticated testing"
    echo "    3. Run specific hunt module: python3 scripts/04_hunt.py --module <name>"
    echo "    4. Manual testing with Burp on surfaces found in: $SURFACE_FILE"
    echo ""
    echo "  Stopping loop — $(date '+%Y-%m-%d %H:%M:%S')"
    break
  fi

  echo ""
  echo "  New findings found — continuing loop in 10 seconds..."
  sleep 10
done

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║  LOOP COMPLETE                                      ║"
echo "║  Reports: $REPORT_DIR"
echo "║  Total validated: $LAST_FINDING_COUNT"
echo "╚══════════════════════════════════════════════════════╝"
