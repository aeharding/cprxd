#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${CPRXD_DOCKER_IMAGE:-greenlight-rust-armhf:latest}"
OUT_BIN="${1:-$ROOT_DIR/target-armhf/cprxd}"
FEATURES="${CPRXD_FEATURES:-bluez-dbus,arm-neon}"

mkdir -p "$(dirname "$OUT_BIN")"

docker run --rm \
  -v "$ROOT_DIR:/work" \
  -v cprxd-cargo-target:/target \
  -v greenlight-cargo-reg:/root/.cargo/registry \
  -w /work \
  -e CARGO_TARGET_DIR=/target \
  -e RUSTFLAGS="-C target-cpu=cortex-a9 -C force-unwind-tables=no" \
  "$IMAGE" \
  sh -eu -c "
    cargo build --release --target armv7-unknown-linux-gnueabihf -p cprxd --features '$FEATURES'
    cp /target/armv7-unknown-linux-gnueabihf/release/cprxd /work/.cprxd-armhf.tmp
    chmod 0755 /work/.cprxd-armhf.tmp
    echo '=== Binary Size ==='
    ls -lh /work/.cprxd-armhf.tmp
    SIZE=\$(stat -c %s /work/.cprxd-armhf.tmp)
    echo \"Bytes: \$SIZE\"
    if [ \"\$SIZE\" -ge 2097152 ]; then
      echo 'ERROR: stripped binary exceeds 2 MiB target!' >&2
      exit 1
    fi
    echo '=== DT_NEEDED ==='
    arm-linux-gnueabihf-readelf -d /work/.cprxd-armhf.tmp | grep NEEDED || true
    if arm-linux-gnueabihf-readelf -d /work/.cprxd-armhf.tmp | grep -qE 'libatomic|libssl|libcrypto'; then
      echo 'ERROR: disallowed shared library dependency detected!' >&2
      exit 1
    fi
    echo '=== GLIBC Version Ceiling ==='
    arm-linux-gnueabihf-readelf -V /work/.cprxd-armhf.tmp | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -n 10
    BAD_GLIBC=\$(arm-linux-gnueabihf-readelf -V /work/.cprxd-armhf.tmp | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | awk -F_ '{split(\$2,a,\".\"); if (a[1]>2 || (a[1]==2 && a[2]>34)) print \$0}' | sort -u)
    if [ -n \"\$BAD_GLIBC\" ]; then
      echo \"ERROR: GLIBC version exceeds 2.34: \$BAD_GLIBC\" >&2
      exit 1
    fi
    echo '=== Undefined 64-bit atomic symbols ==='
    if arm-linux-gnueabihf-nm -D -u /work/.cprxd-armhf.tmp | grep -q '__atomic_.*_8'; then
      echo 'ERROR: 64-bit libatomic symbol imported!' >&2
      exit 1
    fi
    echo 'No 64-bit libatomic symbols found.'
    echo 'ABI GATE: PASS'
  "

mv "$ROOT_DIR/.cprxd-armhf.tmp" "$OUT_BIN"
shasum -a 256 "$OUT_BIN"
