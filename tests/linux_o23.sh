#!/bin/sh
# Run the O23 regression fixtures on native Linux and under Knix.
set -eu
cd "$(dirname "$0")/.."
case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) machine='Advanced Micro Devices X86-64' ;;
    Linux/aarch64) machine='AArch64' ;;
    *) echo 'O23 requires a matching x86-64 or AArch64 Linux host' >&2; exit 1 ;;
esac
[ "$(getconf PAGESIZE)" -eq 4096 ] || { echo 'O23 requires 4 KiB pages' >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || { echo 'Run O23 as non-root to verify native RLIMIT_NPROC' >&2; exit 1; }
export LC_ALL=C
K=${K:-$(sh scripts/toolchain.sh)}
CC=${CC:-musl-gcc}
export K CC

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
knix="$PWD/build/knix"
locks="$scratch/file-locks.elf"
syscalls="$scratch/syscalls-o20.elf"
lifecycle="$scratch/o23-lifecycle.elf"
python3 tests/fixtures/build.py tests/fixtures/file_locks.k "$locks" static
python3 tests/fixtures/build.py tests/fixtures/syscalls_o20.k "$syscalls" static
python3 tests/fixtures/build.py tests/fixtures/o23_lifecycle.k "$lifecycle" static
for image in "$locks" "$syscalls" "$lifecycle"; do
    actual=$(readelf -h "$image" | sed -n 's/^[[:space:]]*Machine:[[:space:]]*//p')
    [ "$actual" = "$machine" ] || { echo "Unexpected ELF machine: $actual" >&2; exit 1; }
done
mkdir "$scratch/native" "$scratch/guest"
cp "$syscalls" "$scratch/native/o20-self"

run() {
    name=$1
    shift
    printf '%s\n' "$name"
    if "$@"; then return 0; else rc=$?; fi
    printf '%s: failed (exit %s)\n' "$name" "$rc" >&2
    return "$rc"
}

# x86-64 and AArch64 both exercise blocked waiters repeatedly without retrying failures.
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    run "O19 native ($attempt/10)" timeout -k 2s 10s "$locks" "$scratch/native/locks"
    run "O19 Knix ($attempt/10)" timeout -k 2s 15s "$knix" run --rw "$scratch/guest" -- "$locks"
    [ ! -e "$scratch/native/locks" ] && [ ! -e "$scratch/guest/o19-locks.bin" ] || {
        echo 'O19 left a lock test file behind' >&2; exit 1;
    }
done
(
    cd "$scratch/native"
    run 'O20 native' timeout -k 2s 15s ./o20-self native
)
run 'O20 Knix' timeout -k 2s 15s "$knix" run --rw "$scratch/guest" \
    --ro /tools/o20-self "$syscalls" -- "$syscalls"
[ -z "$(find "$scratch/native" -mindepth 1 ! -name o20-self -print)" ] &&
[ -z "$(find "$scratch/guest" -mindepth 1 -print)" ] || {
    echo 'O20 left test files behind' >&2; exit 1;
}
python3 tests/o23_lifecycle.py "$lifecycle" --knix "$knix"
printf 'O23 Linux regressions passed on %s\n' "$(uname -m)"
