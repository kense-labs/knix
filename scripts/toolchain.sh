#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ -n "${KNIX_K:-}" ]; then
    "$KNIX_K" version >&2
    printf '%s\n' "$KNIX_K"
    exit 0
fi
if [ -z "${KNIX_USE_PINNED_TOOLCHAIN:-}" ] && [ -x "$root/../klang/build-release/k" ]; then
    local_k=$(CDPATH= cd -- "$root/../klang/build-release" && pwd)/k
    "$local_k" version >&2
    printf '%s\n' "$local_k"
    exit 0
fi

version=0.4.1
case "$(uname -s)/$(uname -m)" in
    Darwin/arm64)
        target=macos-arm64-core
        compiler_digest=2aa36de1d86c9ae1ae27162b6ac8a3b771fa72479c861506f1db8b538bef1908
        digest=47abdbf65219fc5cdc23292f3de55f39d75601bce702fbfa889bf7d168e5b6e1
        ;;
    Linux/x86_64)
        target=linux-x64
        compiler_digest=ac8facff758ec0d9c80c762849d390cb67646b31a9ac7ddcd789c6cbf268bd53
        digest=2240ab8656f4f47071ea20b92b47c6f55124d18a22d8dbaaafc5f7d1d8dc97ab
        ;;
    Linux/aarch64)
        target=linux-arm64-cloud
        compiler_digest=6a0dfa480db5d87dba9100871d149eb78d0167e328c7b12cd74d7ba0e4e9ceb0
        digest=91d36bef5b5ec45f979dfa13d8ec55d57d0d9c30b185dd346a6ee3216598e683
        ;;
    *)
        printf 'No pinned K bundle for %s/%s\n' "$(uname -s)" "$(uname -m)" >&2
        exit 1
        ;;
esac

cache=${KNIX_TOOLCHAIN_CACHE:-"$root/.cache"}
name=klang-v$version-$target
archive="$cache/$name.tar.gz"
mkdir -p "$cache"

verify_digest() {
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum < "$1")
    else
        actual=$(shasum -a 256 < "$1")
    fi
    if [ "${actual%% *}" != "$2" ]; then
        printf 'K %s digest mismatch: %s\n' "$3" "$1" >&2
        exit 1
    fi
}

if [ ! -x "$cache/$name/k" ]; then
    if [ -n "${KNIX_K_ARCHIVE:-}" ]; then
        archive=$KNIX_K_ARCHIVE
    elif [ ! -f "$archive" ]; then
        curl -fLsS --retry 3 "https://github.com/kense-labs/klang/releases/download/v$version/$name.tar.gz" -o "$archive.download"
        mv "$archive.download" "$archive"
    fi
    verify_digest "$archive" "$digest" archive
    tar -xzf "$archive" -C "$cache"
fi
verify_digest "$cache/$name/k" "$compiler_digest" compiler
"$cache/$name/k" version >&2
printf '%s\n' "$cache/$name/k"
