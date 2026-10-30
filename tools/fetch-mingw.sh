#!/usr/bin/env bash
# Fetch the mingw-w64 bottle for Windows cross-compilation, working around a
# network that closes large ghcr.io transfers at ~60 MB.
#
# ghcr.io cut every attempt at the same byte offset regardless of HTTP version,
# so this resumes with Range requests until the whole blob is present.
#
# Usage:  ./tools/fetch-mingw.sh
# Then:   rustup target add x86_64-pc-windows-gnu && brew install mingw-w64
#
# NOTE: a manually extracted bottle is NOT usable — Homebrew's install step
# performs relocation that the raw tarball needs. Prefer `brew install`.
set -uo pipefail

SHA="4ac74ed7c4d37c25b292788ea7d98094149c744b2121a143596ce084b6e104bd"
URL="https://ghcr.io/v2/homebrew/core/mingw-w64/blobs/sha256:${SHA}"
TARGET="${1:-/tmp/mingw-w64-bottle.tar.gz}"

for i in $(seq 1 20); do
  SIZE=$(stat -f%z "$TARGET" 2>/dev/null || stat -c%s "$TARGET" 2>/dev/null || echo 0)
  if [ "$SIZE" -ge 358000000 ]; then echo "done: $SIZE bytes"; exit 0; fi
  TOKEN=$(curl -s "https://ghcr.io/token?scope=repository:homebrew/core/mingw-w64:pull&service=ghcr.io" \
          | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
  [ -z "$TOKEN" ] && { sleep 5; continue; }
  echo "attempt $i: have=$SIZE"
  curl -sL --http1.1 -C - --max-time 1200 -H "Authorization: Bearer $TOKEN" -o "$TARGET" "$URL" 2>/dev/null
  sleep 3
done
echo "incomplete: $(stat -f%z "$TARGET" 2>/dev/null || echo 0) bytes" >&2
exit 1
