#!/bin/sh
# The same assertion must reject a deliberately broken stdout grant.
set -eu
out=build/formal
mkdir -p "$out/negative"
python3 - "$out" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
source = (root / "generated.h").read_text()
needle = " = grants_g.stdout_g;"
if source.count(needle) != 1:
    raise SystemExit("stdout grant mutation site missing or ambiguous")
(root / "negative/generated.h").write_text(source.replace(needle, " = 1;"))
PY
log="$out/negative.log"
status=0
"${CBMC:-cbmc}" tests/formal/contracts.c -I "$out/negative" --function streams \
    --drop-unused-functions --trace > "$log" 2>&1 || status=$?
if [ "$status" != 10 ] || ! grep -q 'exact descriptor grant: FAILURE' "$log"; then
    tail -30 "$log"
    exit 1
fi
echo 'counterexample found for unconditional stdout grant'
