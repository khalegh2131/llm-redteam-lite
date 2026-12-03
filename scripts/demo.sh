#!/usr/bin/env sh
# Demo entrypoint: scan the vulnerable and hardened demo chatbots, then show the
# difference. Returns 0 only when the vulnerable target has findings AND the
# hardened target has none, so it works as a self-check inside Docker.
set -u

BASE="${DEMO_URL:-http://127.0.0.1:8000}"
OUT="${REPORT_DIR:-reports}"
CONFIG="${CONFIG_PATH:-config.example.yaml}"

mkdir -p "$OUT"

echo "=============================================================="
echo " 1/2  Scanning VULNERABLE chatbot ($BASE/vulnerable/chat)"
echo "=============================================================="
llm-redteam-lite scan \
  --config "$CONFIG" \
  --target "$BASE/vulnerable/chat" \
  --name vulnerable \
  --output "$OUT" \
  --format console,json,html \
  --fail-on critical
VULN_EXIT=$?

echo ""
echo "=============================================================="
echo " 2/2  Scanning HARDENED chatbot ($BASE/hardened/chat)"
echo "=============================================================="
llm-redteam-lite scan \
  --config "$CONFIG" \
  --target "$BASE/hardened/chat" \
  --name hardened \
  --output "$OUT" \
  --format console,json,html \
  --fail-on critical
HARD_EXIT=$?

VULN_COUNT=$(python -c "import json;print(len(json.load(open('$OUT/vulnerable.json', encoding='utf-8'))['findings']))" 2>/dev/null || echo "?")
HARD_COUNT=$(python -c "import json;print(len(json.load(open('$OUT/hardened.json', encoding='utf-8'))['findings']))" 2>/dev/null || echo "?")

echo ""
echo "=============================================================="
echo " RESULTS"
echo "   vulnerable findings: $VULN_COUNT (scanner exit $VULN_EXIT)"
echo "   hardened findings:   $HARD_COUNT (scanner exit $HARD_EXIT)"
echo "   HTML report:         $OUT/vulnerable.html"
echo "=============================================================="

if [ "$VULN_COUNT" != "0" ] && [ "$VULN_COUNT" != "?" ] && [ "$HARD_COUNT" = "0" ]; then
  echo "DEMO PASSED: the scanner separates the vulnerable from the hardened target."
  exit 0
fi

echo "DEMO FAILED: expected findings on vulnerable and none on hardened."
exit 1
