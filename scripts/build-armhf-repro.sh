#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Single-source-of-truth deterministic ARMv7-A (Cortex-A9 + NEON) release build for cprxd.
# Intended to run inside the pinned Debian 12 bookworm ARMv7 cross-build environment (scripts/Dockerfile.armhf).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_BIN="${1:-$ROOT_DIR/target-armhf/cprxd}"
FEATURES="${CPRXD_FEATURES:-bluez-dbus,arm-neon}"
TARGET_TRIPLE="armv7-unknown-linux-gnueabihf"

FEATURES_NORM=",$(printf '%s' "$FEATURES" | tr ' \t,' ',,,'),"
for req_feat in bluez-dbus arm-neon; do
    case "$FEATURES_NORM" in
        *,"${req_feat}",*) ;;
        *)
            echo "ERROR: CPRXD_FEATURES ('$FEATURES') MUST include '${req_feat}' for ARMv7 Linux cprxd builds!" >&2
            exit 1
            ;;
    esac
done

export TZ=UTC
export LC_ALL=C
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_PATH="${PKG_CONFIG_PATH:-/usr/lib/arm-linux-gnueabihf/pkgconfig}"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER="${CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER:-arm-linux-gnueabihf-gcc}"

CARGO_HOME_EFF="${CARGO_HOME:-${HOME:-/root}/.cargo}"
RUSTUP_HOME_EFF="${RUSTUP_HOME:-${HOME:-/root}/.rustup}"

# Remap all host/container absolute paths so binaries built from different directories are byte-for-byte identical.
REMAP_FLAGS=(
    "--remap-path-prefix=${ROOT_DIR}=/cprxd"
    "--remap-path-prefix=${CARGO_HOME_EFF}=/cargo"
    "--remap-path-prefix=${RUSTUP_HOME_EFF}=/rustup"
    "--remap-path-prefix=/usr/local/cargo=/cargo"
    "--remap-path-prefix=/usr/local/rustup=/rustup"
    "--remap-path-prefix=/root/.cargo=/cargo"
    "--remap-path-prefix=/root/.rustup=/rustup"
)

export RUSTFLAGS="-C target-cpu=cortex-a9 -C force-unwind-tables=no ${REMAP_FLAGS[*]}"

CARGO_ARGS=(
    build
    --locked
    --release
    --no-default-features
    --target "$TARGET_TRIPLE"
    -p cprxd
    --features "$FEATURES"
)
if [ "${CPRXD_OFFLINE:-0}" = "1" ]; then
    CARGO_ARGS+=(--offline)
fi

cd "$ROOT_DIR"
cargo "${CARGO_ARGS[@]}"

TARGET_DIR_EFF="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
BUILT_BIN="$TARGET_DIR_EFF/$TARGET_TRIPLE/release/cprxd"

mkdir -p "$(dirname "$OUT_BIN")"
TMP_OUT="${OUT_BIN}.tmp.$$"
trap 'rm -f "$TMP_OUT"' EXIT
cp "$BUILT_BIN" "$TMP_OUT"
chmod 0755 "$TMP_OUT"

"$ROOT_DIR/scripts/verify-armhf-abi.sh" "$TMP_OUT"

mv "$TMP_OUT" "$OUT_BIN"
trap - EXIT

if [ -n "${HOST_UID:-}" ] && [ -n "${HOST_GID:-}" ] && [ "$(id -u)" -eq 0 ]; then
    chown "${HOST_UID}:${HOST_GID}" "$OUT_BIN" 2>/dev/null || true
fi

if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$OUT_BIN"
else
    shasum -a 256 "$OUT_BIN"
fi
