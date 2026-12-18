#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ -n "${KNIX_K:-}" ]; then
    "$KNIX_K" version >&2
    printf '%s\n' "$KNIX_K"
    exit 0
fi
version=0.8.3
case "$(uname -s)/$(uname -m)" in
    Darwin/arm64)
        target=macos-arm64-core
        compiler_digest=b1aab89eae083523efe3b0a2ac04912fd1b786e3c7c22d42a8c516bfa0f0f7c5
        digest=006050e44d5a1a729a3da52ae12bd4560f5e88c4573c25bb13040137d58b088e
        ;;
    Linux/x86_64)
        target=linux-x64
        compiler_digest=5d2d0a6025e41c30c262a932ba0029d1fca8e977b5e386fea7bc41473b16331e
        digest=e14d868ac432f4f6ad74ab97cee197c2bb3ca20fbca2fe8409323cc31e270bec
        ;;
    Linux/aarch64)
        target=linux-arm64-cloud
        compiler_digest=69982bde9679d8cea9328ad58c03fbb4f6b5ce9b5f87731a586e3e31653d7234
        digest=38e0f7b5dd0f8082669fb24554feb8126c6d2d0b2c710ee6ce81057417db9c0c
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
