#!/bin/sh
set -eu

version=0.2.2
case "$(uname -s)/$(uname -m)" in
    Darwin/arm64)
        target=macos-arm64-core
        digest=579eb2c8ac3d0a633ad35a98fbcbe609e9d3b7a084c429e123a91bd7f8fdd0eb
        ;;
    Linux/x86_64)
        target=linux-x64
        digest=6874295230169da47a1fbc89c8732473632229b35b23630b8aecf7e2817461a4
        ;;
    Linux/aarch64)
        target=linux-arm64-cloud
        digest=320a00bc9538391ffd5c172a93d6a0b31e44a53dc9fc7e62c165b9579205fd52
        ;;
    *)
        printf 'No pinned K bundle for %s/%s\n' "$(uname -s)" "$(uname -m)" >&2
        exit 1
        ;;
esac

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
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
