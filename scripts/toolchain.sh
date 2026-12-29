#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ -n "${KNIX_K:-}" ]; then
    "$KNIX_K" version >&2
    printf '%s\n' "$KNIX_K"
    exit 0
fi
version=0.9.3
case "$(uname -s)/$(uname -m)" in
    Darwin/arm64)
        target=macos-arm64-core
        compiler_digest=c70f0a82525b1261c842d4f8a9dc2d38d457d4502e54b0aecd73ff571b87660d
        digest=a5f6520a0a7b632710cbf24269aa861618ad2ee3dd96ff7da4af0e20e16a1ded
        ;;
    Darwin/x86_64)
        target=macos-x64
        compiler_digest=cdeed6fa7e9743408803a1b1ba9fe3e13cd4a833d42aefa68198071fb50de5d8
        digest=00fead41106d7e7e1239ae71e0fff054a2dbbe0d5c6e51e532a5de50615aaf80
        ;;
    Linux/x86_64)
        target=linux-x64
        compiler_digest=bccc82cf3c6a7f0b529ac9bca78a0863b3a47e58daf1786881d9de8e216909fc
        digest=24896a7236b79b36f4057c403b727989a39152d675a0a26289f5a1866cb8e264
        ;;
    Linux/aarch64)
        target=linux-arm64-cloud
        compiler_digest=85648f22e44b9bd1fc3d3c97cc243266942bed2b1bac50db8b61caa55d844238
        digest=b22d88987ba652363268f08ac37eca05b755223fa61106c260dd3b473ee80fd1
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
