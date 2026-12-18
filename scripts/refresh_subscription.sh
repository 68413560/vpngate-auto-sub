#!/bin/sh
# Generate, merge if configured, validate, then atomically replace the served file.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST=${DEST:?Set DEST to the private hosted subscription path}
TMP=$(mktemp "${DEST}.new.XXXXXX")
trap 'rm -f "$TMP"' EXIT HUP INT TERM
POOL=$(mktemp "${DEST}.pool.XXXXXX")
trap 'rm -f "$TMP" "$POOL"' EXIT HUP INT TERM
python3 "$ROOT/scripts/build_clash.py" --out "$POOL" ${SCENARIO:+--scenario "$SCENARIO"}
if [ -n "${FRONTS_FILE:-}" ]; then
  python3 "$ROOT/scripts/build_mobile.py" --pool "$POOL" --fronts "$FRONTS_FILE" --out "$TMP"
else
  cp "$POOL" "$TMP"
fi
"${MIHOMO:-mihomo}" -t -f "$TMP"
chmod 600 "$TMP"
mv -f "$TMP" "$DEST"
trap - EXIT HUP INT TERM
rm -f "$POOL"
