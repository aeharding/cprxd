#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Clean-room, privacy, licensing, dependency, and ARMv7 static hygiene gate for cprxd.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

FAIL=0
pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; FAIL=1; }

# 1. Shell script syntax validation
shell_ok=1
for f in scripts/*.sh; do
    if [ ! -f "$f" ]; then
        fail "expected script missing: $f"
        shell_ok=0
        continue
    fi
    if ! bash -n "$f"; then
        fail "bash -n failed on $f"
        shell_ok=0
    fi
done
[ "$shell_ok" -eq 1 ] && pass "all scripts/*.sh pass bash -n"

# 2. SPDX license header enforcement across Rust sources, scripts, Dockerfiles, and workflows
spdx_bad=0
while IFS= read -r f; do
    [ -f "$f" ] || continue
    case "$f" in
        crates/*.rs|scripts/*.sh|scripts/Dockerfile*|.github/workflows/*.yml|.github/workflows/*.yaml)
            if ! head -n 5 "$f" | grep -Fq "SPDX-License-Identifier: GPL-3.0-or-later"; then
                fail "missing GPL-3.0-or-later SPDX header in $f"
                spdx_bad=1
            fi
            ;;
    esac
done < <(git ls-files)
[ "$spdx_bad" -eq 0 ] && pass "all Rust sources, scripts, Dockerfiles, and workflows carry GPL-3.0-or-later SPDX headers"

# 3. Cargo.lock must exist and be tracked for --locked and reproducible builds
if [ -f Cargo.lock ] && git ls-files --error-unmatch Cargo.lock >/dev/null 2>&1; then
    pass "Cargo.lock is present and tracked in git"
else
    fail "Cargo.lock must exist and be tracked in git for --locked reproducible builds"
fi

# 4. Zero GPL-incompatible, OpenSSL, or X11/desktop GUI dependencies in Cargo manifests/lockfile
if grep -Eni '^(name = ")?(fdk-aac|fdk-aac-sys|openssl|openssl-sys|x11|x11-dl|x11rb|xcb|libx11|wayland-client|gtk|gtk4|qt)("|[[:space:]]*=)' Cargo.toml crates/*/Cargo.toml Cargo.lock 2>/dev/null; then
    fail "disallowed dependency (fdk-aac/openssl/X11/desktop GUI) found in Cargo manifests or Cargo.lock"
else
    pass "zero GPL-incompatible, OpenSSL, or X11/desktop dependencies in Cargo.toml / Cargo.lock"
fi

# 5. Zero private environment leaks across all git-tracked files
priv_pattern='(^|[^0-9])(10[.][0-9]{1,3}|172[.](1[6-9]|2[0-9]|3[01]))[.][0-9]{1,3}[.][0-9]{1,3}([^0-9]|$)|[.]home[.]arpa|/[U]sers/[A-Za-z0-9._-]+|/[h]ome/[a-z][a-z0-9._-]+/|\b[0-9]{8}-[0-9A-F]{16}\b|[<]hc from=|[h]c send t[0-9a-z]{2}'
priv_hits="$(git ls-files -z | xargs -0 grep -En -- "$priv_pattern" 2>/dev/null || true)"
# Also reject non-AP-example 192.168.x.y private LAN IPs (only 192.168.100.* CarPlay AP doc/test examples allowed)
lan192_hits="$(git ls-files -z | xargs -0 grep -En -- '(^|[^0-9])192[.]168[.][0-9]{1,3}[.][0-9]{1,3}([^0-9]|$)' 2>/dev/null | grep -Ev '192[.]168[.]100[.]' || true)"
if [ -n "$priv_hits" ] || [ -n "$lan192_hits" ]; then
    [ -n "$priv_hits" ] && printf '%s\n' "$priv_hits" >&2
    [ -n "$lan192_hits" ] && printf '%s\n' "$lan192_hits" >&2
    fail "private environment leak detected in tracked files"
else
    pass "zero private RFC1918 LAN/VPN IPs, local domains, UDIDs, personal home paths, or internal agent transcripts"
fi

# 6. Head-unit-agnostic crates/ (zero Mazda, Greenlight, VIP SPI, or legacy GL_* coupling in Rust code)
if git ls-files -z -- crates/ | xargs -0 grep -Eni '\b(mazda|mzdd|greenlight|vip_spi)\b|\bGL_[A-Z0-9_]+' 2>/dev/null; then
    fail "head-unit-specific or legacy GL_* reference found inside crates/"
else
    pass "crates/ stays strictly head-unit-agnostic (zero Mazda/Greenlight/GL_* coupling)"
fi

# 7. ARMv7 embedded code invariants (zero 64-bit atomics -> 0 libatomic; zero Instant::now() - Duration cold-boot panics)
if git ls-files -z -- crates/ | xargs -0 grep -En '\bAtomic(U|I)64\b|Instant::now\(\)[[:space:]]*-' 2>/dev/null; then
    fail "forbidden 64-bit atomic or cold-boot Instant::now() subtraction found in crates/"
else
    pass "zero AtomicU64/AtomicI64 or panicking Instant::now() subtractions in crates/"
fi

# 8. GitHub Actions supply-chain pinning: every uses: must pin a 40-hex commit SHA
pin_bad=0
for wf in .github/workflows/*.yml .github/workflows/*.yaml; do
    [ -f "$wf" ] || continue
    while IFS= read -r line; do
        # Strip inline comments and leading/trailing spaces
        ref="${line#*uses:}"
        ref="${ref%%#*}"
        ref="$(printf '%s' "$ref" | tr -d '[:space:]"'"'"'')"
        case "$ref" in
            ./*|docker://*) continue ;;
        esac
        if ! printf '%s' "$ref" | grep -Eq '@[0-9a-f]{40}$'; then
            fail "unpinned GitHub Action reference in $wf: $ref (must pin 40-char commit SHA)"
            pin_bad=1
        fi
    done < <(grep -E '^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*' "$wf" || true)
done
[ "$pin_bad" -eq 0 ] && pass "all GitHub Actions uses: references are pinned to 40-char commit SHAs"

if [ "$FAIL" -ne 0 ]; then
    echo "HYGIENE GATE: FAIL" >&2
    exit 1
fi
echo "HYGIENE GATE: PASS"
