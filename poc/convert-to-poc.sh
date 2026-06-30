#!/usr/bin/env bash
#
# convert-to-poc.sh — detect an unauthenticated, internet-reachable Collabora Online
# `convert-to` REST endpoint.
#
# DEFENSIVE / EDUCATIONAL USE ONLY. Run this ONLY against Collabora Online instances
# you own or are explicitly authorized to assess. Unauthorized testing may be illegal.
#
# Usage:
#   ./convert-to-poc.sh https://collabora.example.com
#
# Exit codes: 0 = endpoint exposed, 1 = not exposed/blocked, 2 = usage error.

set -euo pipefail

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  echo "usage: $0 https://collabora.example.com" >&2
  exit 2
fi
TARGET="${TARGET%/}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf 'unauthenticated convert-to probe\n' > "$tmp/probe.txt"

exposed=1
for path in /cool/convert-to/pdf /lool/convert-to/pdf; do
  code="$(curl -sS -m 60 -o "$tmp/out.pdf" -w '%{http_code}' \
            -F "data=@$tmp/probe.txt" "$TARGET$path" 2>/dev/null || echo 000)"
  if [ "$code" = "200" ] && head -c5 "$tmp/out.pdf" 2>/dev/null | grep -q '%PDF-'; then
    echo "VULNERABLE: $TARGET$path returned an unauthenticated PDF (HTTP 200)."
    echo "            Anyone on the internet can use this host for document conversion."
    exposed=0
  else
    echo "ok: $path -> HTTP $code (no unauthenticated PDF returned)."
  fi
done

if [ "$exposed" -eq 0 ]; then
  echo
  echo "Mitigation: block /cool/convert-to and /lool/convert-to at your reverse proxy."
  echo "See the mitigations/ directory in this repo."
  exit 0
fi
echo
echo "No unauthenticated convert-to exposure detected."
exit 1
