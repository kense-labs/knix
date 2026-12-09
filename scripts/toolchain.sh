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
        digest=47abdbf65219fc5cdc23292f3de55f39d75601bce702fbfa889bf7d168e5b6e1
        ;;
    Linux/x86_64)
        target=linux-x64
        digest=2240ab8656f4f47071ea20b92b47c6f55124d18a22d8dbaaafc5f7d1d8dc97ab
        ;;
    Linux/aarch64)
        target=linux-arm64-cloud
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

if [ ! -x "$cache/$name/k" ]; then
    if [ -n "${KNIX_K_ARCHIVE:-}" ]; then
        archive=$KNIX_K_ARCHIVE
    elif [ ! -f "$archive" ]; then
        curl -fLsS --retry 3 "https://github.com/kense-labs/klang/releases/download/v$version/$name.tar.gz" -o "$archive.download"
        mv "$archive.download" "$archive"
    fi
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum < "$archive")
    else
        actual=$(shasum -a 256 < "$archive")
    fi
    if [ "${actual%% *}" != "$digest" ]; then
        printf 'K archive digest mismatch: %s\n' "$archive" >&2
        exit 1
    fi
    tar -xzf "$archive" -C "$cache"
fi
"$cache/$name/k" version >&2
printf '%s\n' "$cache/$name/k"
