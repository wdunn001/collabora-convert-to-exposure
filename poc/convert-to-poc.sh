#!/usr/bin/env bash
#
# convert-to-poc.sh — detect unauthenticated, internet-reachable Collabora Online
# REST processing endpoints (the convert-to FAMILY, not just convert-to).
#
# Probes, with a benign text file and no auth/WOPI token:
#   convert-to, extract-link-targets, get-thumbnail
# across both current /cool/* and legacy /lool/* paths.
#
# DETECTION ONLY. It does not attempt SSRF, send hostile documents, or exploit
# anything — it just reports which endpoints answer unauthenticated.
#
# DEFENSIVE / EDUCATIONAL USE ONLY. Run this ONLY against Collabora Online instances
# you own or are explicitly authorized to assess. Unauthorized testing may be illegal.
#
# Usage:
#   ./convert-to-poc.sh https://collabora.example.com
#
# Exit codes: 0 = at least one endpoint exposed, 1 = none exposed/blocked, 2 = usage.

set -euo pipefail

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  echo "usage: $0 https://collabora.example.com" >&2
  exit 2
fi
TARGET="${TARGET%/}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf 'unauthenticated REST probe\n' > "$tmp/probe.txt"

exposed=1

# probe <url-path> <success-test-cmd-on-$tmp/out>  -> echoes result line
probe() {
  local path="$1" test="$2"
  local code
  code="$(curl -sS -m 60 -o "$tmp/out" -w '%{http_code}' \
            -F "data=@$tmp/probe.txt" "$TARGET$path" 2>/dev/null || echo 000)"
  if [ "$code" = "200" ] && eval "$test"; then
    echo "VULNERABLE: $TARGET$path -> unauthenticated HTTP 200 with expected body."
    exposed=0
  else
    echo "ok: $path -> HTTP $code (no unauthenticated processing)."
  fi
}

for base in /cool /lool; do
  # convert-to: returns a PDF (magic %PDF-)
  probe "$base/convert-to/pdf" "head -c5 \"$tmp/out\" 2>/dev/null | grep -q '%PDF-'"
  # extract-link-targets: returns JSON
  probe "$base/extract-link-targets" "head -c1 \"$tmp/out\" 2>/dev/null | grep -q '[[{]'"
  # get-thumbnail: returns a PNG (magic \x89PNG)
  probe "$base/get-thumbnail" "head -c4 \"$tmp/out\" 2>/dev/null | grep -q 'PNG'"
done

if [ "$exposed" -eq 0 ]; then
  echo
  echo "Mitigation: block the whole /cool|/lool processing family at your reverse"
  echo "proxy (convert-to, extract-link-targets, get-thumbnail, render-search-result),"
  echo "or allowlist it to your backend's real client IP. See the mitigations/ dir."
  exit 0
fi
echo
echo "No unauthenticated REST processing exposure detected."
exit 1
