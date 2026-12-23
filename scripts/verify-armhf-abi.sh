#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Fail-closed ARMv7-A hard-float dynamic ELF & ABI gate for cprxd.
# Enforces: ARMv7 LE hard-float ELF, stripped size < 3.0 MiB (soft bloat-regression
# guardrail — not a hardware flash ceiling), GLIBC <= 2.34,
# required libdbus-1.so.3 + BlueZ iAP2/CarPlay EIR markers, 0 libatomic/OpenSSL/X11.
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

# Soft bloat-regression guardrail (3.0 MiB); not a hardware flash limit. When legitimate
# functionality approaches this ceiling, inspect for unintended bloat or performance
# regressions, justify the delta, and raise the soft cap cleanly rather than code-golfing.
MAX_BYTES=3145728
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
READELF_D="$("$READELF" -d "$BIN")"
NEEDED="$(printf '%s\n' "$READELF_D" | grep '(NEEDED)' || true)"
if [ -z "$NEEDED" ]; then
    echo "ERROR: no DT_NEEDED entries found (unexpected static or corrupt ELF)" >&2
    exit 1
fi
printf '%s\n' "$NEEDED"
if printf '%s\n' "$NEEDED" | grep -qE 'libatomic|libssl|libcrypto|libfdk-aac|libX11|libxcb'; then
    echo "ERROR: disallowed shared library dependency detected!" >&2
    exit 1
fi
if ! printf '%s\n' "$NEEDED" | grep -Fq 'libdbus-1.so.3'; then
    echo "ERROR: required BlueZ D-Bus library (libdbus-1.so.3) missing from DT_NEEDED! Rebuild with --features bluez-dbus,arm-neon." >&2
    exit 1
fi

echo "=== GLIBC Version Ceiling (<= $MAX_GLIBC) ==="
READELF_V="$("$READELF" -V "$BIN")"
GLIBC_VERS="$(printf '%s\n' "$READELF_V" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu || true)"
if [ -z "$GLIBC_VERS" ]; then
    echo "ERROR: no GLIBC_* version symbols found in dynamic symbol version table" >&2
    exit 1
fi
printf '%s\n' "$GLIBC_VERS" | tail -n 10
IFS='.' read -r MAX_MAJ MAX_MIN MAX_PATCH <<< "${MAX_GLIBC}.0"
MAX_PATCH="${MAX_PATCH%%.*}"
BAD_GLIBC="$(
    printf '%s\n' "$GLIBC_VERS" \
    | awk -v max_maj="$MAX_MAJ" -v max_min="$MAX_MIN" -v max_patch="${MAX_PATCH:-0}" -F_ '
        NF == 2 {
            n = split($2, a, ".");
            maj = a[1] + 0;
            min = (n >= 2 ? a[2] + 0 : 0);
            pat = (n >= 3 ? a[3] + 0 : 0);
            if (maj > (max_maj + 0) ||
                (maj == (max_maj + 0) && min > (max_min + 0)) ||
                (maj == (max_maj + 0) && min == (max_min + 0) && pat > (max_patch + 0))) {
                print $0;
            }
        }'
)"
if [ -n "$BAD_GLIBC" ]; then
    echo "ERROR: GLIBC symbol version exceeds $MAX_GLIBC: $BAD_GLIBC" >&2
    exit 1
fi

echo "=== Undefined 64-bit Atomic Symbols ==="
NM_UNDEF="$("$NM" -D -u "$BIN")"
BAD_ATOMICS="$(printf '%s\n' "$NM_UNDEF" | grep '__atomic_.*_8' || true)"
if [ -n "$BAD_ATOMICS" ]; then
    echo "ERROR: 64-bit libatomic symbol imported:" >&2
    printf '%s\n' "$BAD_ATOMICS" >&2
    exit 1
fi
echo "No 64-bit libatomic symbols found."

echo "=== ARMv7 NEON / EABI Attributes ==="
READELF_A="$("$READELF" -A "$BIN")"
printf '%s\n' "$READELF_A" | grep -E 'Tag_CPU_name:|Tag_FP_arch:|Tag_Advanced_SIMD_arch:' || true
if ! printf '%s\n' "$READELF_A" | grep -q 'Tag_Advanced_SIMD_arch:[[:space:]]*NEON'; then
    echo "ERROR: ARMv7 NEON attribute (Tag_Advanced_SIMD_arch: NEON*) missing from binary ($BIN)! Rebuild with --features bluez-dbus,arm-neon." >&2
    exit 1
fi

echo "=== Required BlueZ iAP2 / CarPlay EIR Markers ==="
for marker in "ec884348-cd41-40a2-9727-575d50bf1fd3" "bluez_profiles_ready"; do
    if ! grep -aFq "$marker" "$BIN"; then
        echo "ERROR: required BlueZ/CarPlay marker '$marker' missing from stripped binary ($BIN)! Rebuild with --features bluez-dbus,arm-neon." >&2
        exit 1
    fi
done
echo "Verified BlueZ markers: ec884348-cd41-40a2-9727-575d50bf1fd3, bluez_profiles_ready"
echo "ABI GATE: PASS"
