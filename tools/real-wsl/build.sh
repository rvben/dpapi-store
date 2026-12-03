#!/usr/bin/env bash
# Builds the real-WSL driver's binaries as static musl executables, so they
# run in the throwaway Alpine distros: the test helper (with `selftest`) and
# the real_wsl test suite. Copies them and inside.sh to <out>.
#
# Runs in an existing distro with rustup and a C linker. The target folder
# stays in the distro (CARGO_TARGET_DIR, default
# ~/.cache/dpapi-store-selftest/target), off the slow Windows mount.
set -euo pipefail

out=${1:?usage: build.sh <out dir>}
repo=$(cd "$(dirname "$0")/../.." && pwd)
target=x86_64-unknown-linux-musl

if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck source=/dev/null
    . "$HOME/.cargo/env"
fi
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.cache/dpapi-store-selftest/target}

# The throwaway distros are x86-64 Alpine, and WSL runs distros in the
# machine's own architecture, so the build distro is x86-64 too.
arch=$(uname -m)
if [ "$arch" != x86_64 ]; then
    echo "build.sh: the selftest needs x64 Windows and an x86-64 build distro; this one is $arch" >&2
    exit 1
fi

cd "$repo"
rustup target add "$target"
cargo build --all-features --target "$target" --bin dpapi-store-test-helper
suite=$(cargo test --all-features --target "$target" --test real_wsl --no-run \
    --message-format=json |
    grep -o '"executable":"[^"]*real_wsl[^"]*"' | tail -n 1 | cut -d'"' -f4)
if [ -z "$suite" ]; then
    echo "build.sh: cargo reported no real_wsl executable" >&2
    exit 1
fi

mkdir -p "$out"
cp "$CARGO_TARGET_DIR/$target/debug/dpapi-store-test-helper" "$out/"
cp "$suite" "$out/real_wsl"
cp "$repo/tools/real-wsl/inside.sh" "$out/"
echo "built into $out"
