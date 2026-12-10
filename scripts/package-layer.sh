#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Deterministic, head-unit-agnostic mzd-pack sidecar layer packager for cprxd.
# Produces a reproducible USTAR + single-threaded zstd (.tar.zst) archive with mtime=@0, uid/gid=0.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

usage() {
    cat >&2 <<'EOF'
Usage: package-layer.sh --bin <cprxd-armhf> --out <cprxd-layer-<ver>.tar.zst> [--extra <dest-rel-path>:<octal-mode>=<src-file>]...

Options:
  --bin <path>     Verified stripped ARMv7 cprxd binary (staged at usr/bin/cprxd mode 0755)
  --out <path>     Output .tar.zst path
  --extra <spec>   Optional extra regular file to stage, format: <rel-path>:<octal-mode>=<src-path>
                   Example: etc/mzd/services.d/cprxd.sh:0755=/path/to/cprxd.sh
  --skip-abi-check Skip verify-armhf-abi.sh (only for local smoke tests; never use in release)
EOF
    exit 2
}

BIN_PATH=""
OUT_PATH=""
SKIP_ABI=0
EXTRAS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --bin)
            [ $# -ge 2 ] || usage
            BIN_PATH="$2"
            shift 2
            ;;
        --out)
            [ $# -ge 2 ] || usage
            OUT_PATH="$2"
            shift 2
            ;;
        --extra)
            [ $# -ge 2 ] || usage
            EXTRAS+=("$2")
            shift 2
            ;;
        --skip-abi-check)
            SKIP_ABI=1
            shift
            ;;
        *)
            usage
            ;;
    esac
done

[ -n "$BIN_PATH" ] && [ -n "$OUT_PATH" ] || usage

if [ ! -f "$BIN_PATH" ] || [ -L "$BIN_PATH" ]; then
    echo "ERROR: --bin must be a regular non-symlink file: $BIN_PATH" >&2
    exit 1
fi

# Locate GNU tar (required for deterministic --format=ustar --sort=name --mtime=@0 --owner=0 --group=0)
GNU_TAR=""
for cand in gtar tar; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" --version 2>/dev/null | grep -Fq "GNU tar"; then
        GNU_TAR="$cand"
        break
    fi
done
if [ -z "$GNU_TAR" ]; then
    echo "ERROR: GNU tar is required for deterministic layer archives (install gnu-tar or run in Linux/Docker)" >&2
    exit 1
fi
command -v zstd >/dev/null 2>&1 || { echo "ERROR: zstd is required" >&2; exit 1; }

validate_rel_dest() {
    local p="$1"
    if [ -z "$p" ]; then
        echo "ERROR: empty --extra destination path" >&2
        exit 1
    fi
    case "$p" in
        *$'\n'*|*$'\r'*)
            echo "ERROR: control newline in --extra destination path rejected fail-closed" >&2
            exit 1
            ;;
    esac
    if ! printf '%s' "$p" | grep -Eq '^[A-Za-z0-9._/@+-]+$'; then
        echo "ERROR: unsupported character in --extra destination path: $p" >&2
        exit 1
    fi
    case "$p" in
        /*|*/|*\\*)
            echo "ERROR: unsafe --extra destination path rejected fail-closed: $p" >&2
            exit 1
            ;;
    esac
    # Reject any empty, ".", or ".." path segment without pathname expansion (globbing)
    local -a segs=()
    local seg
    IFS='/' read -r -a segs <<< "$p"
    for seg in "${segs[@]}"; do
        if [ -z "$seg" ] || [ "$seg" = "." ] || [ "$seg" = ".." ]; then
            echo "ERROR: path traversal segment rejected fail-closed: $p" >&2
            exit 1
        fi
    done
    # Reject duplicate target colliding with primary binary
    if [ "$p" = "usr/bin/cprxd" ]; then
        echo "ERROR: --extra cannot overwrite primary usr/bin/cprxd entry" >&2
        exit 1
    fi
    # Never allow a sidecar layer to overwrite protected Layer-1 core paths
    case "$p" in
        init|bin/busybox|bin/sh|bin/ash|"bin/["|bin/mzdd|bin/mzd-boot|bin/greenlight-boot|bin/option-a2-ffx00|usr/bin/mzd-cam|usr/bin/mzd-vpu|usr/bin/mzd-persist|usr/bin/mzdctl|usr/bin/mzd-check|usr/bin/arecord|usr/sbin/bluetoothd|etc/mzd-sysroot|etc/mzd/atod-calibration.json|etc/mzd/mtd-allowlist.json|etc/mzd/init|etc/mzd/init/*|etc/mzd/guest-start.sh|etc/mzd/guest.toml)
            echo "ERROR: protected base path rejected fail-closed: $p" >&2
            exit 1
            ;;
    esac
}

# Validate all --extra specs fail-closed before touching staging or running ABI checks
SEEN_DESTS="|"
for spec in "${EXTRAS[@]+"${EXTRAS[@]}"}"; do
    case "$spec" in
        *$'\n'*|*$'\r'*)
            echo "ERROR: control newline in --extra spec rejected fail-closed" >&2
            exit 1
            ;;
    esac
    lhs="${spec%%=*}"
    src="${spec#*=}"
    if [ "$lhs" = "$spec" ] || [ -z "$src" ]; then
        echo "ERROR: invalid --extra spec (expected <dest>:<mode>=<src>): $spec" >&2
        exit 1
    fi
    dest="${lhs%%:*}"
    mode="${lhs#*:}"
    if [ "$dest" = "$lhs" ] || ! printf '%s' "$mode" | grep -Eq '^0?[0-7]{3}$'; then
        echo "ERROR: invalid --extra mode in spec: $spec" >&2
        exit 1
    fi
    validate_rel_dest "$dest"
    case "$SEEN_DESTS" in
        *"|${dest}|"*)
            echo "ERROR: duplicate --extra destination rejected fail-closed: $dest" >&2
            exit 1
            ;;
    esac
    SEEN_DESTS="${SEEN_DESTS}${dest}|"
    if [ ! -f "$src" ] || [ -L "$src" ]; then
        echo "ERROR: --extra source must be a regular non-symlink file: $src" >&2
        exit 1
    fi
done

if [ "$SKIP_ABI" -eq 0 ]; then
    "$ROOT_DIR/scripts/verify-armhf-abi.sh" "$BIN_PATH"
fi

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/cprxd-layer-stage.XXXXXX")"
OUT_DIR="$(dirname "$OUT_PATH")"
mkdir -p "$OUT_DIR"
OUT_TMP="${OUT_PATH}.tmp.$$"
trap 'rm -rf "$STAGE" "$OUT_TMP"' EXIT

# Stage usr/bin/cprxd
mkdir -p "$STAGE/usr/bin"
cp "$BIN_PATH" "$STAGE/usr/bin/cprxd"
chmod 0755 "$STAGE/usr/bin/cprxd"

EXPECTED_FILES=("usr/bin/cprxd")

for spec in "${EXTRAS[@]+"${EXTRAS[@]}"}"; do
    lhs="${spec%%=*}"
    src="${spec#*=}"
    dest="${lhs%%:*}"
    mode="${lhs#*:}"
    mkdir -p "$STAGE/$(dirname "$dest")"
    cp "$src" "$STAGE/$dest"
    chmod "$mode" "$STAGE/$dest"
    EXPECTED_FILES+=("$dest")
done

# Normalize all staged directory permissions to 0755 for cross-host umask determinism
find "$STAGE" -type d -exec chmod 0755 {} +

# Gather sorted top-level directories inside $STAGE (no leading "./" prefix)
TOP_DIRS=()
while IFS= read -r entry; do
    [ -n "$entry" ] && TOP_DIRS+=("$entry")
done < <(LC_ALL=C ls -1 "$STAGE" | LC_ALL=C sort)

if [ "${#TOP_DIRS[@]}" -eq 0 ]; then
    echo "ERROR: staging directory is empty" >&2
    exit 1
fi

# Deterministic USTAR tar stream -> single-threaded zstd -19 for byte-for-byte reproducibility
LC_ALL=C TZ=UTC "$GNU_TAR" \
    --format=ustar \
    --sort=name \
    --mtime='@0' \
    --owner=0 \
    --group=0 \
    --numeric-owner \
    -C "$STAGE" \
    -cf - "${TOP_DIRS[@]}" \
    | zstd -19 -T1 -q -f -o "$OUT_TMP"

# Post-pack fail-closed verification of archive contents
LISTING="$(zstd -dc "$OUT_TMP" | "$GNU_TAR" -tvf -)"
printf '=== Layer Archive Contents ===\n%s\n' "$LISTING"

# Reject anything other than regular files (-) and directories (d)
if printf '%s\n' "$LISTING" | grep -qvE '^[-d]'; then
    echo "ERROR: archive contains non-regular/non-directory entry (symlink/hardlink/device)!" >&2
    exit 1
fi

# Verify every expected file is present
FILE_LIST="$(zstd -dc "$OUT_TMP" | "$GNU_TAR" -tf -)"
for exp in "${EXPECTED_FILES[@]}"; do
    if ! printf '%s\n' "$FILE_LIST" | grep -Fxq "$exp"; then
        echo "ERROR: expected entry missing from layer archive: $exp" >&2
        exit 1
    fi
done

mv "$OUT_TMP" "$OUT_PATH"
trap 'rm -rf "$STAGE"' EXIT

echo "=== Layer Archive Verification ==="
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$OUT_PATH"
else
    shasum -a 256 "$OUT_PATH"
fi
echo "LAYER PACKAGE: PASS"
