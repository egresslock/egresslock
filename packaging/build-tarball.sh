#!/usr/bin/env bash
#
# build-tarball.sh — build the manual-install tar.gz (ARC-22-D4).
#
# The tarball is the egresslock/ tree itself (engine, helpers, gateway,
# examples, docs (quickstart/setup/reference/troubleshooting tiers),
# apparmor, install-kit.sh, uninstall-kit.sh, README) plus the systemd/
# unit templates, so the extracted tree is
# SELF-CONTAINED: install-kit.sh prefers the in-kit systemd/ templates
# (ARC-22 implementation decision), which also means the kit can move to
# its own repository without layout changes.
#
#   tar -xzf egresslock_<version>.tar.gz
#   sudo ./egresslock/install-kit.sh --prefix /opt/egresslock
#   ... and on-box uninstall:
#   sudo ./egresslock/uninstall-kit.sh --prefix /opt/egresslock
#
# The tarball carries the static musl multicall engine under
# bin/<arch>/egresslock (EGL-703 D2): install-kit.sh installs it once and
# creates the three relative applet symlinks, so an extracted tarball
# needs no Rust toolchain on the target host.
#
# Environment:
#   EGRESSLOCK_TARBALL_OUT=<path>  output tar.gz path (default:
#                            packaging/egresslock_<version>.tar.gz next
#                            to this script; artifacts are NOT committed)
#   EGRESSLOCK_TARBALL_ARCHS="amd64 arm64"  stage exactly these arches
#                            (default: both when both musl targets are
#                            available, else the host arch)
#   EGRESSLOCK_BIN=<path>          single-arch engine override (its ELF
#                            e_machine selects the staged arch)
#   EGRESSLOCK_UNIT_SRC=<dir>      unit-template dir override (default:
#                            <kit>/systemd — the templates are in-tree
#                            kit assets since ARC-74-D5; there is no
#                            out-of-tree fallback)
#
# Exit codes: 0 ok, 1 build failure, 2 usage/environment error.
set -euo pipefail

pkg_dir="$(cd "$(dirname "$0")" && pwd)"
kit="$(cd "$pkg_dir/.." && pwd)"
# Git checkout root holding the kit (same resolution as build-deb.sh:
# the kit root IS the repo root since the EGL-1 flatten).
repo="$(git -C "$kit" rev-parse --show-toplevel 2>/dev/null || echo "$kit")"

# Runs as ANY user — staging and the output tarball live in mktemp /
# the output path; nothing system-owned is touched (R-022-2 follow-up:
# the install-kit-style root gate was over-conservative for a pure
# build).

# Version scheme (EGL-27-D1, EGL-72-D1/D2, EGL-342-D1, EGL-714-D7): same
# as build-deb.sh — one shared generator, lib-version.sh next to
# VERSION_BASE. A dev-line base (`<X.Y.Z>~dev`, between H and T9) gets
# `+git<YYYYMMDDHHMMSS>.<short12>` (UTC second-resolution stamp = the
# ordering key; 12-char sha = identification only); a stable base
# (`<X.Y.Z>`, T9 drops the marker) ships bare. EGL-72-D1: fail closed
# if VERSION_BASE is missing or empty.
[[ -s "$kit/VERSION_BASE" ]] || {
    echo "build-tarball: FAIL - VERSION_BASE missing or empty at $kit/VERSION_BASE (EGL-72-D1)" >&2
    exit 2
}
base="$(tr -d ' \t\n' < "$kit/VERSION_BASE")"
[[ -n "$base" ]] || {
    echo "build-tarball: FAIL - VERSION_BASE is empty (EGL-72-D1)" >&2
    exit 2
}
commit="$(git -C "$repo" rev-parse --short=12 HEAD 2>/dev/null || true)"
if [[ -z "$commit" ]]; then
    echo "build-tarball: WARNING - not a git checkout; version falls back to 'unknown'" >&2
    commit=unknown
fi
if [[ -n "$(git -C "$repo" status --porcelain 2>/dev/null)" ]]; then
    commit="$commit-dirty"
fi
# EGL-714-F5: the version grammar/validation lives in one sourced
# library, not in each producer.
[[ -f "$kit/lib-version.sh" ]] || {
    echo "build-tarball: FAIL - lib-version.sh missing at $kit/lib-version.sh (EGL-714-F5)" >&2
    exit 2
}
# shellcheck source=lib-version.sh
. "$kit/lib-version.sh"
version="$(make_version "$base" "$(version_stamp)" "$commit")" || {
    echo "build-tarball: FAIL - VERSION_BASE '$base' is not N.N.N or N.N.N~dev (EGL-714-D7)" >&2
    exit 2
}

# Default artifact name carries the version (matches packaging/README.md).
out="${EGRESSLOCK_TARBALL_OUT:-$pkg_dir/egresslock_${version}.tar.gz}"

# Small ELF reader (coreutils `od` only: no binutils needed). Values are
# little-endian, matching both supported targets.
_elf_u8()  { od -An -v -tu1 -j "$2" -N1 -- "$1" 2>/dev/null | tr -d ' \n'; }
_elf_u16() { od -An -v -tu2 -j "$2" -N2 -- "$1" 2>/dev/null | tr -d ' \n'; }
_elf_u32() { od -An -v -tu4 -j "$2" -N4 -- "$1" 2>/dev/null | tr -d ' \n'; }
_elf_u64() { od -An -v -tu8 -j "$2" -N8 -- "$1" 2>/dev/null | tr -d ' \n'; }

_elf_arch_of() { # <path> — prints amd64|arm64, rc 1 when not a static ELF
    local bin="$1" machine phoff phentsize phnum i ptype
    [[ -f "$bin" && -r "$bin" ]] || return 1
    [[ "$(_elf_u8 "$bin" 0)" == 127 && "$(_elf_u8 "$bin" 1)" == 69 \
       && "$(_elf_u8 "$bin" 2)" == 76 && "$(_elf_u8 "$bin" 3)" == 70 ]] || return 1
    [[ "$(_elf_u8 "$bin" 4)" == 2 && "$(_elf_u8 "$bin" 5)" == 1 ]] || return 1
    machine="$(_elf_u16 "$bin" 18)"
    case "$machine" in
        62)  printf 'amd64\n' ;;
        183) printf 'arm64\n' ;;
        *) return 1 ;;
    esac
    phoff="$(_elf_u64 "$bin" 32)"
    phentsize="$(_elf_u16 "$bin" 54)"
    phnum="$(_elf_u16 "$bin" 56)"
    [[ "$phoff" =~ ^[0-9]+$ && "$phentsize" =~ ^[0-9]+$ \
       && "$phnum" =~ ^[0-9]+$ && "$phentsize" -ge 4 && "$phnum" -gt 0 ]] || return 1
    for ((i = 0; i < phnum; i++)); do
        ptype="$(_elf_u32 "$bin" $(( phoff + i * phentsize )) )"
        [[ "$ptype" == 3 ]] && return 1
    done
    return 0
}

_verify_static_elf_arch() { # <path> <arch> <label>
    local bin="$1" want="$2" label="$3" got
    [[ -f "$bin" && -r "$bin" ]] || {
        echo "build-tarball: FAIL - $label is missing or unreadable: $bin" >&2
        return 1
    }
    got="$(_elf_arch_of "$bin")" || {
        echo "build-tarball: FAIL - $label is not a static 64-bit little-endian ELF: $bin" >&2
        return 1
    }
    [[ "$got" == "$want" ]] || {
        echo "build-tarball: FAIL - $label ELF architecture mismatch: $bin is $got, expected $want" >&2
        return 1
    }
    return 0
}

host_arch=""
case "$(uname -m)" in
    x86_64|amd64)  host_arch=amd64 ;;
    aarch64|arm64) host_arch=arm64 ;;
    *)
        echo "build-tarball: FAIL - unsupported machine: $(uname -m) (supported: amd64, arm64)" >&2
        exit 2
        ;;
esac
_rust_target_for() { # <arch>
    case "$1" in
        amd64) printf 'x86_64-unknown-linux-musl\n' ;;
        arm64) printf 'aarch64-unknown-linux-musl\n' ;;
    esac
}
# cargo honours CARGO_TARGET_DIR (the tier-0 job sets it); the build and
# the read-back path must agree (R-EGL-703-2 F2). A relative value is
# relative to the cargo invocation's cwd, which is $repo below.
_cargo_target_dir() {
    local dir="${CARGO_TARGET_DIR:-}"
    if [[ -z "$dir" ]]; then
        dir="$repo/target"
    elif [[ "$dir" != /* ]]; then
        dir="$repo/$dir"
    fi
    while [[ "$dir" == */ && "$dir" != / ]]; do
        dir="${dir%/}"
    done
    printf '%s\n' "$dir"
}
# EGL-786: EGL-759 freshness predicate for packaging resolvers. In a
# Rust source checkout a candidate engine ELF is accepted only when no
# release-build input is newer than it; a failed `find` scan is never
# treated as fresh (fail closed). Inputs are every entry under crates/
# plus root Cargo.toml, Cargo.lock, .cargo/config.toml, and VERSION_BASE
# (stamped into the packaged artifact by this producer).
_bin_is_fresh() { # <bin>
    local bin="$1" input scan_out scan_rc=0
    [[ -f "$bin" ]] || return 1
    for input in "$repo/Cargo.toml" "$repo/Cargo.lock" "$repo/.cargo/config.toml" "$repo/VERSION_BASE"; do
        if [[ -e "$input" && "$input" -nt "$bin" ]]; then
            return 1
        fi
    done
    if [[ -d "$repo/crates" ]]; then
        scan_out="$(find "$repo/crates" -newer "$bin" -print -quit 2>/dev/null)" || scan_rc=$?
        if (( scan_rc != 0 )) || [[ -n "$scan_out" ]]; then
            return 1
        fi
    fi
    return 0
}
_prebuilt_for() { # <arch> — print a fresh prebuilt path in a source checkout
    local arch="$1" target cand
    target="$(_rust_target_for "$arch")"
    for cand in "$(_cargo_target_dir)/$target/release/egresslock" \
                "$kit/bin/$arch/egresslock"; do
        if [[ -f "$cand" ]] && _elf_arch_of "$cand" >/dev/null 2>&1; then
            if [[ ! -f "$repo/Cargo.toml" ]] || _bin_is_fresh "$cand"; then
                printf '%s\n' "$cand"
                return 0
            fi
        fi
    done
    return 1
}
_present_prebuilt_for() { # <arch> — print the first present candidate (stale or not)
    local arch="$1" target cand
    target="$(_rust_target_for "$arch")"
    for cand in "$(_cargo_target_dir)/$target/release/egresslock" \
                "$kit/bin/$arch/egresslock"; do
        if [[ -f "$cand" ]] && _elf_arch_of "$cand" >/dev/null 2>&1; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}
_build_host_binary() { # <arch> — cargo build on the host only
    local arch="$1" target
    local -a cargo_args
    target="$(_rust_target_for "$arch")"
    [[ "$arch" == "$host_arch" ]] || return 1
    [[ -f "$repo/Cargo.toml" ]] && command -v cargo >/dev/null 2>&1 || return 1
    cargo_args=(build --manifest-path "$repo/Cargo.toml" \
        --release --locked --target "$target")
    if [[ -f "$repo/.cargo/config.toml" ]] \
       && grep -Eq '^[[:space:]]*offline[[:space:]]*=[[:space:]]*true([[:space:]]|$)' "$repo/.cargo/config.toml"; then
        cargo_args+=(--offline)
    fi
    echo "build-tarball: building target/$target/release/egresslock" >&2
    ( cd "$repo" && cargo "${cargo_args[@]}" ) || return 1
    printf '%s\n' "$(_cargo_target_dir)/$target/release/egresslock"
}

archs=()
if [[ -n "${EGRESSLOCK_TARBALL_ARCHS:-}" ]]; then
    read -r -a archs <<<"${EGRESSLOCK_TARBALL_ARCHS}"
    for a in "${archs[@]}"; do
        case "$a" in
            amd64|arm64) ;;
            *)
                echo "build-tarball: FAIL - unsupported EGRESSLOCK_TARBALL_ARCHS entry: $a (supported: amd64, arm64)" >&2
                exit 2
                ;;
        esac
    done
elif [[ -n "${EGRESSLOCK_BIN:-}" ]]; then
    bin_arch="$(_elf_arch_of "$EGRESSLOCK_BIN")" || {
        echo "build-tarball: FAIL - EGRESSLOCK_BIN is not a static 64-bit ELF: $EGRESSLOCK_BIN" >&2
        exit 2
    }
    archs=("$bin_arch")
else
    have_amd64=0; have_arm64=0
    _prebuilt_for amd64 >/dev/null 2>&1 && have_amd64=1
    _prebuilt_for arm64 >/dev/null 2>&1 && have_arm64=1
    if (( have_amd64 && have_arm64 )); then
        archs=(amd64 arm64)
    elif [[ "$host_arch" == amd64 ]] && (( have_amd64 )); then
        archs=(amd64)
    elif [[ "$host_arch" == arm64 ]] && (( have_arm64 )); then
        archs=(arm64)
    else
        archs=("$host_arch")   # built from source below
    fi
fi
(( ${#archs[@]} > 0 )) || {
    echo "build-tarball: FAIL - no architectures selected" >&2
    exit 2
}

# EGL-456: a build-time builder input (selects the unit-template source),
# not a runtime test hook — the build runs as any user, so no EGL-491 gate.
unit_src="${EGRESSLOCK_UNIT_SRC:-$kit/systemd}"
[[ -f "$unit_src/egresslock-verify@.service" && -f "$unit_src/egresslock-verify@.timer" ]] || {
    echo "build-tarball: unit templates missing under $unit_src" >&2
    exit 2
}

stage="$(mktemp -d "${TMPDIR:-/tmp}/egresslock-tarball.XXXXXX")"
trap 'rm -rf "$stage"' EXIT

# EGL-786: explicit allowlist payload manifest. Only declared kit files
# are staged (never an exclusion sweep), so stray checkout files
# (.rgignore, untracked scratch, private test trees) and unselected
# bin/<other-arch>/ trees cannot ride into the tarball. Required files
# must be regular files (no symlinks); a missing or wrong-shape payload
# fails closed (rc 2) before any tarball is written.
_manifest_fail() {
    echo "build-tarball: FAIL - $*" >&2
    exit 2
}
_stage_regular() { # <src> <rel> <mode>
    local _src="$1" _rel="$2" _mode="$3" _dir
    [[ -f "$_src" && ! -L "$_src" ]] \
        || _manifest_fail "required payload file is missing or not a regular file: $_src"
    _dir="$(dirname "$_rel")"
    if [[ "$_dir" != "." ]]; then
        install -d -m 0755 "$stage/egresslock/$_dir"
    fi
    install -m "$_mode" "$_src" "$stage/egresslock/$_rel"
}
_stage_tree_regular() { # <src-root> <rel-root> <mode> — all regular files
    local _root="$1" _relroot="$2" _mode="$3" _f _rel _list="$stage/.manifest-files"
    [[ -d "$_root" && ! -L "$_root" ]] \
        || _manifest_fail "required payload directory is missing or not a real directory: $_root"
    find "$_root" -type f -print0 > "$_list" \
        || _manifest_fail "could not enumerate required payload directory: $_root"
    while IFS= read -r -d '' _f; do
        _rel="$_relroot/${_f#"$_root/"}"
        _stage_regular "$_f" "$_rel" "$_mode"
    done < "$_list"
    rm -f "$_list"
}
mkdir -p "$stage/egresslock/systemd"
for _f in README.md SECURITY.md LICENSE CHANGELOG.md VERSION_BASE lib-version.sh; do
    _stage_regular "$kit/$_f" "$_f" 0644
done
_stage_regular "$kit/install-kit.sh" install-kit.sh 0755
_stage_regular "$kit/uninstall-kit.sh" uninstall-kit.sh 0755
_stage_regular "$kit/scripts/migrate-v015-to-v016.sh" scripts/migrate-v015-to-v016.sh 0755
for _f in gateway/Containerfile gateway/entrypoint.sh gateway/security-floor gateway/squid.conf \
          apparmor/README.md apparmor/usr.bin.pasta.local \
          examples/egl-base/Containerfile examples/egl-base/README.md examples/egl-base/security-floor; do
    _stage_regular "$kit/$_f" "$_f" 0644
done
install -d -m 0700 "$stage/egresslock/examples/profiles/main"
for _f in profile.conf proxy.allowlist direct.allowlist; do
    [[ -f "$kit/examples/profiles/main/$_f" && ! -L "$kit/examples/profiles/main/$_f" ]] \
        || _manifest_fail "required payload file is missing or not a regular file: $kit/examples/profiles/main/$_f"
    install -m 0600 "$kit/examples/profiles/main/$_f" "$stage/egresslock/examples/profiles/main/$_f"
done
_stage_regular "$kit/examples/egl-base/build-egl-base" examples/egl-base/build-egl-base 0755
[[ -f "$kit/examples/recipes/agent-container-example/Containerfile" \
   && ! -L "$kit/examples/recipes/agent-container-example/Containerfile" ]] \
    || _manifest_fail "required payload file is missing or not a regular file: $kit/examples/recipes/agent-container-example/Containerfile"
_stage_tree_regular "$kit/examples/recipes" examples/recipes 0644
if [[ ! -d "$kit/docs" || -L "$kit/docs" ]]; then
    _manifest_fail "required payload directory is missing or not a real directory: $kit/docs"
fi
_docs_list="$stage/.manifest-docs"
find "$kit/docs" -type f -name '*.md' \
    ! -path "$kit/docs/tickets/*" \
    ! -path "$kit/docs/BOARD.md" -print0 > "$_docs_list" \
    || _manifest_fail "could not enumerate required payload directory: $kit/docs"
_docs_count=0
while IFS= read -r -d '' _f; do
    _rel="docs/${_f#"$kit/docs/"}"
    _stage_regular "$_f" "$_rel" 0644
    _docs_count=$((_docs_count + 1))
done < "$_docs_list"
rm -f "$_docs_list"
(( _docs_count > 0 )) || _manifest_fail "required payload directory has no .md files: $kit/docs"
unset _f _rel _docs_count _docs_list
# Stage the static engine(s) under bin/<arch>/ (EGL-703 D2). The .deb and
# tarball producers share the same fail-closed static-ELF gate.
for _arch in "${archs[@]}"; do
    if [[ -n "${EGRESSLOCK_BIN:-}" ]]; then
        _bin="$EGRESSLOCK_BIN"
    else
        _bin="$(_prebuilt_for "$_arch" || true)"
        if [[ -z "$_bin" ]]; then
            _stale=""
            if [[ -f "$repo/Cargo.toml" ]]; then
                _stale="$(_present_prebuilt_for "$_arch" || true)"
            fi
            if [[ -n "$_stale" ]]; then
                if [[ "$_arch" == "$host_arch" ]] && command -v cargo >/dev/null 2>&1; then
                    echo "build-tarball: $_stale is older than the tree (a crates/, Cargo.toml, Cargo.lock, VERSION_BASE, or .cargo/config.toml input is newer) — rebuilding" >&2
                    _bin="$(_build_host_binary "$_arch" || true)"
                else
                    echo "build-tarball: FAIL - stale egresslock binary for $_arch: $_stale is older than the tree (a crates/, Cargo.toml, Cargo.lock, VERSION_BASE, or .cargo/config.toml input is newer); refusing to package it" >&2
                    echo "  rebuild target/$(_rust_target_for "$_arch")/release/egresslock where cargo is available, set EGRESSLOCK_BIN to the path of a freshly built ELF, or drop $_arch from EGRESSLOCK_TARBALL_ARCHS; nothing was written." >&2
                    exit 2
                fi
            else
                _bin="$(_build_host_binary "$_arch" || true)"
            fi
        fi
    fi
    [[ -n "$_bin" ]] || {
        echo "build-tarball: FAIL - no egresslock binary for $_arch (set EGRESSLOCK_BIN, build target/$(_rust_target_for "$_arch")/release/egresslock, or drop it from EGRESSLOCK_TARBALL_ARCHS)" >&2
        exit 2
    }
    _verify_static_elf_arch "$_bin" "$_arch" "egresslock ($_arch)" || exit 2
    install -d -m 0755 "$stage/egresslock/bin/$_arch"
    install -m 0755 "$_bin" "$stage/egresslock/bin/$_arch/egresslock"
done
unset _arch _bin _stale
# EGL-550-D9: the private-material tripwires are retired. No private-
# checkout tarball is distributed: this is a public tool, the published
# tree carries none of those paths, and the publisher's source/stage
# gates run where the private tree actually is.
install -m 0644 "$unit_src/egresslock-verify@.service" "$stage/egresslock/systemd/"
install -m 0644 "$unit_src/egresslock-verify@.timer"   "$stage/egresslock/systemd/"

# EGL-72-D3: KIT_VERSION carries the BUILD version string (same string
# as the artifact name) so a tarball install stamps the deployed
# VERSION with the build version instead of re-synthesizing
# <base>+git<install-ts>.unknown. Stage-only: never committed.
printf '%s\n' "$version" > "$stage/egresslock/KIT_VERSION"
chmod 0644 "$stage/egresslock/KIT_VERSION"

# Top-level README fragment (ARC-22-D4).
cat > "$stage/README.txt" <<EOF
egresslock $version — manual install tarball

Quick install (prefix deploy, root):
  tar -xzf $(basename "$out") && cd egresslock
  sudo ./install-kit.sh --prefix /opt/egresslock
  sudo /opt/egresslock/egresslock-setup init ACCOUNT --init-conf --enable
  sudo /opt/egresslock/egresslock-setup apparmor check  # confirm pasta AppArmor compatibility on this host

On-box uninstall (root):
  sudo ./uninstall-kit.sh --prefix /opt/egresslock
  (account teardown first, while the engine exists, as the account:
   egresslock teardown all --yes
   egresslock teardown --orphans)

See egresslock/README.md for the full guide.
EOF

mkdir -p "$(dirname "$out")"
tar -czf "$out" -C "$stage" README.txt egresslock
echo "build-tarball: built $out (version $version)"
