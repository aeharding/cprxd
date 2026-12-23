#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Developer wrapper to cross-compile a reproducible stripped ARMv7 cprxd binary via Docker.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
IMAGE="${CPRXD_DOCKER_IMAGE:-cprxd-rust-armhf:1.100.1-bookworm}"
OUT_BIN="${1:-$ROOT_DIR/target-armhf/cprxd}"
FEATURES="${CPRXD_FEATURES:-bluez-dbus,arm-neon}"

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

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "Building pinned ARMv7 cross-compile image $IMAGE from scripts/Dockerfile.armhf..."
    docker build -f "$ROOT_DIR/scripts/Dockerfile.armhf" -t "$IMAGE" "$ROOT_DIR/scripts"
fi

mkdir -p "$(dirname "$OUT_BIN")"
OUT_ABS="$(cd "$(dirname "$OUT_BIN")" && pwd -P)/$(basename "$OUT_BIN")"
OUT_DIR="$(dirname "$OUT_ABS")"
OUT_NAME="$(basename "$OUT_ABS")"

docker run --rm \
    -v "$ROOT_DIR:/work:ro" \
    -v "$OUT_DIR:/out" \
    -v cprxd-cargo-target:/target \
    -v cprxd-cargo-registry:/usr/local/cargo/registry \
    -w /work \
    -e CARGO_TARGET_DIR=/target \
    -e CPRXD_FEATURES="$FEATURES" \
    -e CPRXD_OFFLINE="${CPRXD_OFFLINE:-0}" \
    -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}" \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    "$IMAGE" \
    /work/scripts/build-armhf-repro.sh "/out/$OUT_NAME"
