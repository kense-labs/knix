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

# Planted mutant #2: skip sandbox_locked check in snapshot restore order -> CBMC must reject.
mkdir -p "$out/negative_snap"
python3 - "$out" <<'PY'
from pathlib import Path
import re, sys

root = Path(sys.argv[1])
source = (root / "generated.h").read_text()
m = re.search(r"if \(sandbox_locked_g\) goto L0;", source)
if not m:
    raise SystemExit("snapshot restore order mutation site missing")
(root / "negative_snap/generated.h").write_text(source.replace(m.group(0), "if (1) goto L0;", 1))
PY
log_snap="$out/negative_snap.log"
status=0
"${CBMC:-cbmc}" tests/formal/contracts.c -I "$out/negative_snap" --function snapshot \
    --drop-unused-functions --sat-solver cadical --trace > "$log_snap" 2>&1 || status=$?
if [ "$status" != 10 ] || ! grep -q 'policy and sandbox lock required before restore: FAILURE' "$log_snap"; then
    tail -30 "$log_snap"
    exit 1
fi
echo 'counterexample found for unlocked snapshot restore mutant'
