#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Fail-closed ARMv7-A hard-float dynamic ELF & ABI gate for cprxd.
# Enforces: ARMv7 LE hard-float ELF, stripped size < 2.0 MiB, GLIBC <= 2.34, 0 libatomic/OpenSSL/X11.
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage: verify-armhf-abi.sh <cprxd-armhf-binary> [--max-bytes <bytes>] [--max-glibc <major.minor>]
EOF
    exit 2
}

[ $# -ge 1 ] || usage
BIN="$1"
shift

MAX_BYTES=2097152
MAX_GLIBC="2.34"

while [ $# -gt 0 ]; do
    case "$1" in
        --max-bytes)
            [ $# -ge 2 ] || usage
            MAX_BYTES="$2"
            shift 2
            ;;
        --max-glibc)
            [ $# -ge 2 ] || usage
            MAX_GLIBC="$2"
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

if [ ! -f "$BIN" ] || [ -L "$BIN" ]; then
    echo "ERROR: target binary must be a regular non-symlink file: $BIN" >&2
    exit 1
fi

READELF=""
for cand in arm-linux-gnueabihf-readelf readelf; do
    if command -v "$cand" >/dev/null 2>&1; then
        READELF="$cand"
        break
    fi
done
[ -n "$READELF" ] || { echo "ERROR: readelf not found in PATH" >&2; exit 1; }

NM=""
for cand in arm-linux-gnueabihf-nm nm; do
    if command -v "$cand" >/dev/null 2>&1; then
        NM="$cand"
        break
    fi
done
[ -n "$NM" ] || { echo "ERROR: nm not found in PATH" >&2; exit 1; }

echo "=== ELF Header ($BIN) ==="
ELF_HDR="$("$READELF" -h "$BIN")"
printf '%s\n' "$ELF_HDR" | grep -E 'Class:|Data:|Machine:|Flags:'

if ! printf '%s\n' "$ELF_HDR" | grep -q 'Class:[[:space:]]*ELF32'; then
    echo "ERROR: binary is not ELF32" >&2
    exit 1
fi
if ! printf '%s\n' "$ELF_HDR" | grep -q 'Data:[[:space:]]*2'"'"'s complement, little endian'; then
    echo "ERROR: binary is not little-endian" >&2
    exit 1
fi
if ! printf '%s\n' "$ELF_HDR" | grep -q 'Machine:[[:space:]]*ARM'; then
    echo "ERROR: binary is not ARM" >&2
    exit 1
fi
if ! printf '%s\n' "$ELF_HDR" | grep -q 'hard-float ABI'; then
    echo "ERROR: binary does not carry ARM hard-float ABI flag" >&2
    exit 1
fi

echo "=== Binary Size ==="
SIZE="$(wc -c < "$BIN" | tr -d '[:space:]')"
echo "Bytes: $SIZE (limit: < $MAX_BYTES)"
if [ "$SIZE" -le 0 ] || [ "$SIZE" -ge "$MAX_BYTES" ]; then
    echo "ERROR: stripped binary size ($SIZE bytes) is empty or exceeds $MAX_BYTES byte ceiling!" >&2
    exit 1
fi

echo "=== DT_NEEDED ==="
NEEDED="$("$READELF" -d "$BIN" | grep '(NEEDED)' || true)"
printf '%s\n' "$NEEDED"
if printf '%s\n' "$NEEDED" | grep -qE 'libatomic|libssl|libcrypto|libfdk-aac|libX11|libxcb'; then
    echo "ERROR: disallowed shared library dependency detected!" >&2
    exit 1
fi

echo "=== GLIBC Version Ceiling (<= $MAX_GLIBC) ==="
GLIBC_VERS="$("$READELF" -V "$BIN" | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu || true)"
printf '%s\n' "$GLIBC_VERS" | tail -n 10
MAX_MAJ="${MAX_GLIBC%%.*}"
MAX_MIN="${MAX_GLIBC#*.}"
BAD_GLIBC="$(
    printf '%s\n' "$GLIBC_VERS" \
    | awk -v max_maj="$MAX_MAJ" -v max_min="$MAX_MIN" -F_ '
        NF == 2 {
            split($2, a, ".");
            if ((a[1] + 0) > (max_maj + 0) || ((a[1] + 0) == (max_maj + 0) && (a[2] + 0) > (max_min + 0))) {
                print $0;
            }
        }'
)"
if [ -n "$BAD_GLIBC" ]; then
    echo "ERROR: GLIBC symbol version exceeds $MAX_GLIBC: $BAD_GLIBC" >&2
    exit 1
fi

echo "=== Undefined 64-bit Atomic Symbols ==="
BAD_ATOMICS="$("$NM" -D -u "$BIN" | grep '__atomic_.*_8' || true)"
if [ -n "$BAD_ATOMICS" ]; then
    echo "ERROR: 64-bit libatomic symbol imported:" >&2
    printf '%s\n' "$BAD_ATOMICS" >&2
    exit 1
fi
echo "No 64-bit libatomic symbols found."
echo "ABI GATE: PASS"
