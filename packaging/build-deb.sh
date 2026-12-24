#!/usr/bin/env bash
#
# build-deb.sh — build the egresslock .deb (ARC-22-D1/D2).
#
# The .deb is a thin, OPTIONAL convenience; clone + install-kit.sh stays
# the primary deploy. This script stages an FHS tree and calls
# dpkg-deb --build directly (no debhelper, no debian/ project):
#
#   /usr/bin/egresslock              wrapper -> /usr/lib/egresslock/egresslock
#   /usr/sbin/egresslock-setup       wrapper -> /usr/lib/egresslock/egresslock-setup
#   /usr/lib/egresslock/             static musl engine + relative applet
#                                    symlinks (egresslock-start/-verify/-setup
#                                    -> egresslock), gateway/, VERSION
#   /usr/share/egresslock/README.md, SECURITY.md, LICENSE
#                                    the pages the shipped docs link to
#   /usr/share/egresslock/examples/  starter profile + recipes
#                                    (incl. agent-container-example) + egl-base
#   /usr/share/egresslock/docs/      docs/ tree (EGL-28 structure,
#                                    structure-preserving, checkout depth)
#   /usr/share/egresslock/apparmor/  ARC-27 pasta snippet + README (shipped,
#                                    NOT applied — activation is
#                                    egresslock-setup --apparmor-add, ARC-22-D3)
#   /usr/lib/systemd/system/         egresslock-verify@.{service,timer}
#                                    (ExecStart rewritten to libdir)
#
# Maintainer scripts (ARC-22-D2): preinst/postinst/postrm migrate a
# pre-v0.15 .deb's share-layout `docs -> doc/docs` symlink to the real
# `docs/` directory with `dpkg-maintscript-helper symlink_to_dir`, which
# is what lets dpkg replace the old symlink during unpack and sweep the
# obsolete `doc/` tree with zero warnings (EGL-746-D2). postinst fails
# the install while a live prefix kit still shadows the deb's units via
# /etc, removes the STALE /etc prefix-install templates (EGL-83-D1),
# daemon-reloads and prints the next step — no timer enable, no AppArmor
# apply, no account touch. EGL-103-D3: every unit/systemctl mutate prints
# one matching operator line (one daemon-reload line per run). postrm
# daemon-reloads only; it never tears down Podman state, never deletes
# ~/.config/egresslock (not even on purge — ARC-7-D5), never removes
# the pasta local snippet. Both postinst and postrm honor DPKG_ROOT, so
# a chrootless `dpkg --root` run never reads or mutates the host.
#
# Every input comes from the kit root next to this script (the repo
# root since the EGL-1 flatten), so the packaging works unchanged if
# the kit moves to its own repo. The
# unit templates are in-tree kit assets since ARC-74-D5 — resolved as:
#   1. $EGRESSLOCK_UNIT_SRC (override)
#   2. <kit>/systemd            (the in-tree templates)
#
# Environment:
#   EGRESSLOCK_DEB_OUT=<path>     output .deb path (default:
#                            packaging/egresslock_<version>_<arch>.deb
#                            next to this script; build artifacts are
#                            NOT committed)
#   EGRESSLOCK_DEB_ARCH=amd64|arm64  package architecture (default: mapped
#                            from uname -m; only these two are supported)
#   EGRESSLOCK_BIN=<path>         static musl engine to package (explicit
#                            override; otherwise built/read as described
#                            below)
#   EGRESSLOCK_DEB_KEEP_STAGE=<dir>  copy the staged tree here (tests:
#                            file-set asserts without building)
#   EGRESSLOCK_UNIT_SRC=<dir>     unit-template dir override (see above)
#
# Exit codes: 0 ok, 1 build failure, 2 usage/environment error.
set -euo pipefail

pkg_dir="$(cd "$(dirname "$0")" && pwd)"
kit="$(cd "$pkg_dir/.." && pwd)"
# Git checkout root holding the kit: the kit root IS the repo root since
# the EGL-1 flatten; a kit nested inside a checkout still resolves to
# that checkout's toplevel. No git at all -> the version fallback below
# reports 'unknown'.
repo="$(git -C "$kit" rev-parse --show-toplevel 2>/dev/null || echo "$kit")"

keep_stage="${EGRESSLOCK_DEB_KEEP_STAGE:-}"

# Runs as ANY user — nothing here writes outside the mktemp staging dir
# and the output path. dpkg-deb --root-owner-group records root
# ownership in the archive without fakeroot (R-022-2 follow-up: the
# install-kit-style root gate was over-conservative for a pure build).

# Version (ARC-22-D2, EGL-27-D1, EGL-72-D1/D2, EGL-342-D1, EGL-714-D7):
# one shared generator, lib-version.sh next to VERSION_BASE, derives the
# string from the base + the UTC stamp + the commit. A dev-line base
# (`<X.Y.Z>~dev`, between H and T9) keeps the
# `+git<YYYYMMDDHHMMSS>.<short12>` tail (EGL-27 ordering key: the UTC
# second-resolution stamp is monotonic across rebuilds, the 12-char sha
# is identification only); a stable base (`<X.Y.Z>`, T9 drops the
# marker) ships bare. Never hard-code the base here.
# EGL-72-D1: fail closed if VERSION_BASE is missing or empty.
[[ -s "$kit/VERSION_BASE" ]] || {
    echo "build-deb: FAIL - VERSION_BASE missing or empty at $kit/VERSION_BASE (EGL-72-D1)" >&2
    exit 2
}
base="$(tr -d ' \t\n' < "$kit/VERSION_BASE")"
[[ -n "$base" ]] || {
    echo "build-deb: FAIL - VERSION_BASE is empty (EGL-72-D1)" >&2
    exit 2
}
commit="$(git -C "$repo" rev-parse --short=12 HEAD 2>/dev/null || true)"
if [[ -z "$commit" ]]; then
    echo "build-deb: WARNING - not a git checkout; version falls back to 'unknown'" >&2
    commit=unknown
fi
if [[ -n "$(git -C "$repo" status --porcelain 2>/dev/null)" ]]; then
    commit="$commit-dirty"
fi
# EGL-714-F5: the version grammar/validation lives in one sourced
# library, not in each producer.
[[ -f "$kit/lib-version.sh" ]] || {
    echo "build-deb: FAIL - lib-version.sh missing at $kit/lib-version.sh (EGL-714-F5)" >&2
    exit 2
}
# shellcheck source=lib-version.sh
. "$kit/lib-version.sh"
version="$(make_version "$base" "$(version_stamp)" "$commit")" || {
    echo "build-deb: FAIL - VERSION_BASE '$base' is not N.N.N or N.N.N~dev (EGL-714-D7)" >&2
    exit 2
}

# EGL-27-D2: operator signal when rebuilding on a host that already has
# an installed egresslock whose dpkg version is not older than this
# build (dpkg would keep the installed files). Warn only — builds must
# succeed without dpkg-query (tarball hosts / non-Debian containers).
echo "build-deb: version $version"
if installed="$(dpkg-query -W -f='${Version}' egresslock 2>/dev/null)" && [[ -n "$installed" ]]; then
    if dpkg --compare-versions "$installed" ge "$version" 2>/dev/null; then
        echo "build-deb: WARNING - installed egresslock $installed is not older than $version; dpkg would treat this build as a downgrade" >&2
    fi
fi

# Package architecture (EGL-703 D1): explicit override, else the host's.
# The two supported Debian arches map to the two static musl rust targets.
deb_arch="${EGRESSLOCK_DEB_ARCH:-}"
if [[ -z "$deb_arch" ]]; then
    case "$(uname -m)" in
        x86_64|amd64)  deb_arch=amd64 ;;
        aarch64|arm64) deb_arch=arm64 ;;
        *)
            echo "build-deb: FAIL - unsupported machine: $(uname -m) (supported: amd64, arm64)" >&2
            exit 2
            ;;
    esac
else
    case "$deb_arch" in
        amd64|arm64) ;;
        *)
            echo "build-deb: FAIL - unsupported EGRESSLOCK_DEB_ARCH: $deb_arch (supported: amd64, arm64)" >&2
            exit 2
            ;;
    esac
fi
case "$deb_arch" in
    amd64) rust_target=x86_64-unknown-linux-musl; e_machine=62  ;;
    arm64) rust_target=aarch64-unknown-linux-musl; e_machine=183 ;;
esac

# Small ELF reader (coreutils `od` only: a dpkg-deb host needs no
# binutils). Values are little-endian, matching both supported targets.
_elf_u8()  { od -An -v -tu1 -j "$2" -N1 -- "$1" 2>/dev/null | tr -d ' \n'; }
_elf_u16() { od -An -v -tu2 -j "$2" -N2 -- "$1" 2>/dev/null | tr -d ' \n'; }
_elf_u32() { od -An -v -tu4 -j "$2" -N4 -- "$1" 2>/dev/null | tr -d ' \n'; }
_elf_u64() { od -An -v -tu8 -j "$2" -N8 -- "$1" 2>/dev/null | tr -d ' \n'; }

# Fail-closed static-ELF gate (EGL-703 D1/R1): ELF magic, 64-bit
# little-endian, the expected e_machine, and no PT_INTERP segment. A
# wrong-arch or dynamically linked binary must never be packaged.
_verify_static_elf() { # <path> <label>
    local bin="$1" label="$2" magic0 magic1 magic2 magic3 class data machine
    local phoff phentsize phnum i ptype
    [[ -f "$bin" && -r "$bin" ]] || {
        echo "build-deb: FAIL - $label is missing or unreadable: $bin" >&2
        return 2
    }
    magic0="$(_elf_u8 "$bin" 0)"; magic1="$(_elf_u8 "$bin" 1)"
    magic2="$(_elf_u8 "$bin" 2)"; magic3="$(_elf_u8 "$bin" 3)"
    if [[ "$magic0" != 127 || "$magic1" != 69 || "$magic2" != 76 || "$magic3" != 70 ]]; then
        echo "build-deb: FAIL - $label is not an ELF file: $bin" >&2
        return 2
    fi
    class="$(_elf_u8 "$bin" 4)"; data="$(_elf_u8 "$bin" 5)"
    if [[ "$class" != 2 || "$data" != 1 ]]; then
        echo "build-deb: FAIL - $label is not a 64-bit little-endian ELF: $bin" >&2
        return 2
    fi
    machine="$(_elf_u16 "$bin" 18)"
    if [[ "$machine" != "$e_machine" ]]; then
        echo "build-deb: FAIL - $label ELF architecture mismatch: $bin has e_machine=$machine, expected $deb_arch (e_machine=$e_machine)" >&2
        return 2
    fi
    phoff="$(_elf_u64 "$bin" 32)"
    phentsize="$(_elf_u16 "$bin" 54)"
    phnum="$(_elf_u16 "$bin" 56)"
    if [[ ! "$phoff" =~ ^[0-9]+$ || ! "$phentsize" =~ ^[0-9]+$ \
          || ! "$phnum" =~ ^[0-9]+$ || "$phentsize" -lt 4 || "$phnum" -eq 0 ]]; then
        echo "build-deb: FAIL - $label has no readable ELF program headers: $bin" >&2
        return 2
    fi
    for ((i = 0; i < phnum; i++)); do
        ptype="$(_elf_u32 "$bin" $(( phoff + i * phentsize )) )"
        if [[ "$ptype" == 3 ]]; then
            echo "build-deb: FAIL - $label is dynamically linked (PT_INTERP present): $bin; build the static musl target instead" >&2
            return 2
        fi
    done
    return 0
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

# Resolve the engine to package (EGL-703 D1):
#   1. EGRESSLOCK_BIN (explicit override)
#   2. cargo build --target <triple> when Cargo.toml + cargo are present
#   3. prebuilt target/<triple>/release/egresslock, bin/<arch>/egresslock,
#      or a kit-root egresslock that is an ELF (guest VM / tarball)
egl_bin="${EGRESSLOCK_BIN:-}"
if [[ -n "$egl_bin" ]]; then
    _verify_static_elf "$egl_bin" "EGRESSLOCK_BIN" || exit 2
else
    cargo_target_dir="$(_cargo_target_dir)"
    if [[ -f "$repo/Cargo.toml" ]] && command -v cargo >/dev/null 2>&1; then
        cargo_args=(build --manifest-path "$repo/Cargo.toml" --release --locked --target "$rust_target")
        if [[ -f "$repo/.cargo/config.toml" ]] \
           && grep -Eq '^[[:space:]]*offline[[:space:]]*=[[:space:]]*true([[:space:]]|$)' "$repo/.cargo/config.toml"; then
            cargo_args+=(--offline)
        fi
        if ! ( cd "$repo" && cargo "${cargo_args[@]}" ); then
            echo "build-deb: FAIL - cargo build failed for $rust_target" >&2
            exit 1
        fi
        egl_bin="$cargo_target_dir/$rust_target/release/egresslock"
    else
        for cand in "$cargo_target_dir/$rust_target/release/egresslock" \
                    "$kit/bin/$deb_arch/egresslock" \
                    "$kit/egresslock"; do
            if [[ -f "$cand" ]]; then
                egl_bin="$cand"
                break
            fi
        done
    fi
    if [[ -z "$egl_bin" ]]; then
        echo "build-deb: FAIL - no egresslock binary for $deb_arch (set EGRESSLOCK_BIN or build $cargo_target_dir/$rust_target/release/egresslock)" >&2
        exit 2
    fi
    _verify_static_elf "$egl_bin" "egresslock binary" || exit 2
fi

# Default artifact name carries the version and package arch (matches
# packaging/README.md and the maintainer's apt install sketch:
# apt install ./<name>.deb).
out="${EGRESSLOCK_DEB_OUT:-$pkg_dir/egresslock_${version}_${deb_arch}.deb}"

# Unit templates: in-tree (see header); no out-of-tree fallback.
# EGL-456: a build-time builder input (selects the unit-template source),
# not a runtime test hook — the build runs as any user, so no EGL-491 gate.
unit_src="${EGRESSLOCK_UNIT_SRC:-$kit/systemd}"
for f in egresslock-verify@.service egresslock-verify@.timer; do
    [[ -f "$unit_src/$f" ]] || {
        echo "build-deb: unit template missing: $unit_src/$f" >&2
        exit 2
    }
done

[[ -f "$kit/gateway/Containerfile" ]] || { echo "build-deb: gateway context missing: $kit/gateway" >&2; exit 2; }
for _f in profile.conf proxy.allowlist direct.allowlist; do
    [[ -f "$kit/examples/profiles/main/$_f" && ! -L "$kit/examples/profiles/main/$_f" ]] || {
        echo "build-deb: examples missing under $kit/examples/profiles/main" >&2
        exit 2
    }
done
[[ -f "$kit/apparmor/usr.bin.pasta.local" ]] || { echo "build-deb: apparmor snippet missing" >&2; exit 2; }
[[ -f "$kit/scripts/migrate-v015-to-v016.sh" && ! -L "$kit/scripts/migrate-v015-to-v016.sh" && -x "$kit/scripts/migrate-v015-to-v016.sh" ]] || {
    echo "build-deb: migration script missing or not executable: $kit/scripts/migrate-v015-to-v016.sh" >&2
    exit 2
}
# EGL-232: the shared example base image ships in the deb (D4);
# EGL-240: the build helper ships executable beside it.
[[ -f "$kit/examples/egl-base/Containerfile" && -f "$kit/examples/egl-base/README.md" && -x "$kit/examples/egl-base/build-egl-base" ]] || {
    echo "build-deb: egl-base context missing: $kit/examples/egl-base" >&2
    exit 2
}

stage="$(mktemp -d /tmp/egresslock-deb.XXXXXX)"
trap 'rm -rf "$stage"' EXIT
root="$stage/egresslock"
libdir="$root/usr/lib/egresslock"
share="$root/usr/share/egresslock"

install -d -m 0755 "$root/DEBIAN" \
    "$root/usr/bin" "$root/usr/sbin" "$libdir" \
    "$root/usr/lib/systemd/system" \
    "$share/examples" "$share/apparmor" "$share/scripts"

# Wrappers (staged tree ONLY — /opt/egresslock/egresslock stays a real
# script; the wrapper exists so $0/VERSION/gateway resolve next to the
# real scripts via BASH_SOURCE in libdir, ARC-22-D1).
cat > "$root/usr/bin/egresslock" <<'EOF'
#!/bin/sh
exec /usr/lib/egresslock/egresslock "$@"
EOF
cat > "$root/usr/sbin/egresslock-setup" <<'EOF'
#!/bin/sh
exec /usr/lib/egresslock/egresslock-setup "$@"
EOF
chmod 0755 "$root/usr/bin/egresslock" "$root/usr/sbin/egresslock-setup"

# Libdir kit (EGL-703 D1): one static multicall ELF plus relative applet
# symlinks. The links keep argv[0] (`Applet::from_arg0`) and systemd's
# ExecStart=<libdir>/egresslock-verify working unchanged, and the
# uninstall/uninstall-kit marker fence (`-f egresslock-verify`) follows
# the valid relative link.
install -m 0755 "$egl_bin" "$libdir/egresslock"
ln -s egresslock "$libdir/egresslock-start"
ln -s egresslock "$libdir/egresslock-verify"
ln -s egresslock "$libdir/egresslock-setup"
cp -R "$kit/gateway" "$libdir/gateway"
chmod -R go-w "$libdir/gateway"

# VERSION stamp (same shape install-kit.sh writes; libdir copy so the
# deployed binary and dpkg metadata agree, ARC-22-D2). EGL-72-D3: the
# stamp gains the full version string first.
{
    printf 'version: %s\n' "$version"
    printf 'commit: %s\n' "$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)"
    printf 'deployed: '
    date -u '+%Y-%m-%dT%H:%M:%SZ'
} > "$libdir/VERSION"
chmod 0644 "$libdir/VERSION"

# Share data.
install -m 0755 "$kit/scripts/migrate-v015-to-v016.sh" "$share/scripts/migrate-v015-to-v016.sh"
install -d -m 0700 "$share/examples/profiles/main"
for _f in profile.conf proxy.allowlist direct.allowlist; do
    install -m 0600 "$kit/examples/profiles/main/$_f" "$share/examples/profiles/main/$_f"
done
install -d -m 0755 "$share/examples/recipes"
# EGL-420: only regular recipe files ship, and the recipe input must be
# real paths. [[ -f ]] follows a symlink and install(1) dereferences it,
# so a linked entry OR a linked examples/ or examples/recipes directory
# (whose glob children then look like regular files) could copy private
# bytes from outside the kit into the package. Skip the whole recipes
# input when it is linked, naming the link and never dereferencing it.
recipes_dir="$kit/examples/recipes"
recipes_linked=0
for d in "$kit/examples" "$recipes_dir"; do
    if [[ -L "$d" ]]; then
        echo "build-deb: skipping recipe symlink: ${d#"$kit"/}" >&2
        recipes_linked=1
    fi
done
if [[ "$recipes_linked" == 0 ]]; then
    for f in "$recipes_dir"/*; do
        # A linked entry is never read (see the input guard above).
        if [[ -L "$f" ]]; then
            echo "build-deb: skipping recipe symlink: ${f#"$kit"/}" >&2
            continue
        fi
        [[ -f "$f" ]] || continue
        # Site-name screen (see the doc loop below/above): a recipe that
        # carries fleet facts stays repo-only.
        if grep -q 'home\.arpa' "$f" 2>/dev/null; then
            echo "build-deb: skipping recipe with site names: $(basename "$f")" >&2
            continue
        fi
        install -m 0644 "$f" "$share/examples/recipes/$(basename "$f")"
    done
fi
chmod -R go-w "$share/examples/recipes"
# EGL-232: the shared example base image (egl-base) — staged as its own
# directory (the recipes loop above is file-only and would skip it).
install -d -m 0755 "$share/examples/egl-base"
install -m 0644 "$kit/examples/egl-base/Containerfile" "$share/examples/egl-base/Containerfile"
install -m 0644 "$kit/examples/egl-base/README.md"     "$share/examples/egl-base/README.md"
install -m 0644 "$kit/examples/egl-base/security-floor" "$share/examples/egl-base/security-floor"
install -m 0755 "$kit/examples/egl-base/build-egl-base" "$share/examples/egl-base/build-egl-base"
chmod -R go-w "$share/examples/egl-base"
# EGL-746-D4: the agent-container-example recipe directory ships beside
# egl-base (the recipes loop above is file-only and would skip it), so
# the shipped recipe names a directory the .deb actually carries.
install -d -m 0755 "$share/examples/recipes/agent-container-example"
install -m 0644 "$kit/examples/recipes/agent-container-example/Containerfile" \
    "$share/examples/recipes/agent-container-example/Containerfile"
chmod -R go-w "$share/examples/recipes/agent-container-example"
# EGL-28 / EGL-550-D9: the docs/ tree ships structure-preserving
# (quickstart/setup/reference/troubleshooting tiers + the index);
# site-named docs never ship. EGL-746-D2: the tree sits at
# $share/docs/ (checkout/prefix depth) so its relative links resolve;
# the old ticket/board process guard is retired: the ticket flow and
# board live outside the shipped tree, which this docs loop never reads.
#
# EGL-399: classify every docs entry before any read. `find` matches a
# link's own name and both grep and install(1) dereference it, so a
# symlink named *.md (resolving or dangling) would copy private bytes
# from outside the kit into the package; a directory/FIFO/socket/device
# named *.md would block or fail the read. Skip-and-warn, matching the
# EGL-420 recipes guard: name the entry on stderr and never read or
# install it. A linked docs/ tree is named and the whole walk skipped
# (`find` at its default -P never traverses it anyway; the share-root
# README/SECURITY/LICENSE are separate installs and still ship). Only
# regular files reach the site-name screen and the install.
if [[ -L "$kit/docs" ]]; then
    echo "build-deb: skipping doc symlink: docs" >&2
else
    while IFS= read -r f; do
        rel="${f#"$kit"/}"
        if [[ -L "$f" ]]; then
            echo "build-deb: skipping doc symlink: $rel" >&2
            continue
        fi
        if [[ ! -f "$f" ]]; then
            echo "build-deb: skipping non-regular doc: $rel" >&2
            continue
        fi
        # ARC-22 verification: no site names in the package. A doc that
        # carries fleet facts is skipped (named on stderr) rather than
        # redacted here; the prefix deploy keeps shipping everything.
        if grep -q 'home\.arpa' "$f" 2>/dev/null; then
            echo "build-deb: skipping doc with site names: $rel" >&2
            continue
        fi
        # rel is docs/<page>; stage at the checkout/prefix depth.
        drel="${rel#docs/}"
        mkdir -p "$share/docs/$(dirname "$drel")"
        install -m 0644 "$f" "$share/docs/$drel"
    done < <(find "$kit/docs" -name '*.md' | sort)
fi
# EGL-746-D1: the share root carries the pages the shipped docs link to.
install -m 0644 "$kit/README.md" "$share/README.md"
install -m 0644 "$kit/SECURITY.md" "$share/SECURITY.md"
install -m 0644 "$kit/LICENSE" "$share/LICENSE"
install -m 0644 "$kit/apparmor/usr.bin.pasta.local" "$share/apparmor/usr.bin.pasta.local"
install -m 0644 "$kit/apparmor/README.md" "$share/apparmor/README.md"

# Unit templates with the LIBDIR ExecStart (ARC-22-D1): the .deb has no
# configurable prefix, so the placeholder is substituted at build time.
sed "s|__EGRESSLOCK_PREFIX__|/usr/lib/egresslock|g" \
    "$unit_src/egresslock-verify@.service" \
    > "$root/usr/lib/systemd/system/egresslock-verify@.service"
chmod 0644 "$root/usr/lib/systemd/system/egresslock-verify@.service"
install -m 0644 "$unit_src/egresslock-verify@.timer" \
    "$root/usr/lib/systemd/system/egresslock-verify@.timer"

# Package control + maintainer scripts (ARC-22-D2).
cat > "$root/DEBIAN/control" <<EOF
Package: egresslock
Version: $version
Section: net
Priority: optional
Architecture: $deb_arch
Depends: podman, netavark, nftables, conntrack
Recommends: apparmor
Maintainer: egresslock maintainers <onyxcoyote@users.noreply.github.com>
Description: restricted egress for untrusted workloads (rootless podman + nftables + squid)
 Per-profile bridge networks with a fail-closed nftables policy in the
 shared rootless netns, a squid gateway, and a periodic drift-check
 timer. Thin packaging convenience; the checkout + install-kit.sh
 prefix deploy remains the primary path.
EOF

cat > "$root/DEBIAN/preinst" <<'EOF'
#!/bin/sh
# EGL-746-D2: migrate a pre-v0.15 share-layout `docs -> doc/docs`
# symlink to the real `docs/` directory before unpack. dpkg never
# replaces a directory-symlink on unpack by itself; without this the
# new doc pages land through the old link and obsolete-fixture cleanup
# warns. dpkg-maintscript-helper honors DPKG_ROOT, so a chrootless
# `dpkg --root` run stays inside the scratch root.
set -e
if command -v dpkg-maintscript-helper >/dev/null 2>&1 \
   && dpkg-maintscript-helper supports symlink_to_dir 2>/dev/null; then
    dpkg-maintscript-helper symlink_to_dir /usr/share/egresslock/docs doc/docs 0.15.0~ egresslock -- "$@"
fi
exit 0
EOF

cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
# ARC-22-D2: reload, retire the pre-ARC-16 global unit names (same as
# install-kit.sh, so an apt upgrade retires them too), print the next
# step. NO timer enable, NO AppArmor apply, NO account touch.
# EGL-83-D1 (on-host 203/EXEC finding): a leftover prefix-install
# instanced template in /etc shadows the deb's /usr/lib unit (systemd
# load precedence: /etc/systemd/system > /usr/lib/systemd/system) and
# 203/EXECs every verify instance once the prefix is gone. While the
# prefix kit is live, FAIL the install (warning-only is what failed
# on-host); when the prefix is gone, stale PRODUCT templates are
# removed.
# EGL-102-D6-R5 (modification awareness, classified): an /etc template
# is removed only when it is recognizable as THIS product's — the
# service ExecStart targets the deb libdir (stale deb copy) or a
# product-shaped kit path (…/egresslock/egresslock-verify; live markers
# there mean a LIVE prefix kit, default /opt or a custom --prefix —
# FAIL either way), or the timer is byte-identical to the package's.
# Anything else is possibly-user: it is KEPT with a disclosure naming
# the consequence and the manual next action — never silently removed,
# never dropped on the floor silently either.
set -e
# EGL-746-D2: finish the `docs -> doc/docs` migration (drop the
# .dpkg-backup) or restore it on abort-upgrade. The helper honors
# DPKG_ROOT, so a chrootless `dpkg --root` run stays in the scratch root.
if command -v dpkg-maintscript-helper >/dev/null 2>&1 \
   && dpkg-maintscript-helper supports symlink_to_dir 2>/dev/null; then
    dpkg-maintscript-helper symlink_to_dir /usr/share/egresslock/docs doc/docs 0.15.0~ egresslock -- "$@"
fi
# EGL-746-D2: DPKG_ROOT-safe host probes. On a normal `/` install
# DPKG_ROOT is empty and every path below is byte-identical to before;
# under a chrootless `dpkg --root` run the probes and
# removals stay inside the scratch root (printed remediation still names
# the real host paths).
dpkg_root="${DPKG_ROOT:-}"
etc_svc=/etc/systemd/system/egresslock-verify@.service
etc_tmr=/etc/systemd/system/egresslock-verify@.timer
svc_state=absent
if [ -f "$dpkg_root$etc_svc" ]; then
    if grep -q '/usr/lib/egresslock/egresslock-verify' "$dpkg_root$etc_svc"; then
        svc_state=deb-copy
    else
        es_dir="$(sed -n 's/^ExecStart=//p' "$dpkg_root$etc_svc" | head -n 1 | awk '{print $1}')"
        es_dir="${es_dir%/*}"
        if [ -n "$es_dir" ] && { [ -e "$dpkg_root$es_dir/egresslock" ] || [ -e "$dpkg_root$es_dir/VERSION" ]; }; then
            svc_state=prefix-live
        elif printf '%s\n' "$es_dir" | grep -q '/egresslock$'; then
            svc_state=stale-product
        else
            svc_state=unknown
        fi
    fi
fi
tmr_state=absent
if [ -f "$dpkg_root$etc_tmr" ]; then
    if cmp -s "$dpkg_root$etc_tmr" "$dpkg_root/usr/lib/systemd/system/egresslock-verify@.timer"; then
        tmr_state=deb-copy
    else
        tmr_state=unknown
    fi
fi
live_prefix=""
if [ -e "$dpkg_root/opt/egresslock/egresslock" ] || [ -e "$dpkg_root/opt/egresslock/VERSION" ]; then
    live_prefix=/opt/egresslock
elif [ "$svc_state" = prefix-live ]; then
    live_prefix="$es_dir"
fi
if [ "$svc_state" != absent ] || [ "$tmr_state" != absent ]; then
    if [ -n "$live_prefix" ]; then
        echo "FAIL: a prefix kit is still installed at $live_prefix AND its /etc" >&2
        echo "  systemd templates shadow this package's egresslock-verify@.* units" >&2
        echo "  (systemd load precedence: /etc/systemd/system > /usr/lib/systemd/system;" >&2
        echo "  every verify instance would fail with 203/EXEC). The two install" >&2
        echo "  channels must never co-exist. Remediation: remove the prefix kit" >&2
        echo "  with uninstall-kit.sh --prefix $live_prefix (from the checkout/" >&2
        echo "  tarball that installed it; it also removes the stale /etc" >&2
        echo "  templates), then finish this install with" >&2
        echo "  'sudo dpkg --configure egresslock'; or remove $etc_svc and $etc_tmr" >&2
        echo "  by hand, then 'sudo dpkg --configure egresslock'." >&2
        exit 1
    fi
    removed=""
    if [ "$svc_state" = deb-copy ] || [ "$svc_state" = stale-product ]; then
        rm -f "$dpkg_root$etc_svc"
        removed=1
    fi
    if [ "$tmr_state" = deb-copy ]; then
        rm -f "$dpkg_root$etc_tmr"
        removed=1
    fi
    if [ -n "$removed" ]; then
        [ -n "$dpkg_root" ] || systemctl daemon-reload || true
        [ -n "$dpkg_root" ] || systemctl reset-failed 'egresslock-verify@*' >/dev/null 2>&1 || true
        echo "removed stale prefix-install unit shadowing the deb's egresslock-verify@.service/.timer templates"
    fi
    if [ "$svc_state" = unknown ]; then
        echo "kept $etc_svc — not recognizable as an egresslock product template" >&2
        echo "  (ExecStart outside a kit directory); it may be yours. Inspect it: if it" >&2
        echo "  is not yours, remove it by hand and run 'systemctl daemon-reload'; while" >&2
        echo "  it shadows this package's unit, the package's ExecStart is not in effect." >&2
    fi
    if [ "$tmr_state" = unknown ]; then
        echo "kept $etc_tmr — its content matches neither this package's timer" >&2
        echo "  template nor a prefix-install copy; it may be yours (a custom OnCalendar," >&2
        echo "  for example). Inspect it: if it is not yours, remove it by hand and run" >&2
        echo "  'systemctl daemon-reload'; while it shadows the package's timer, the" >&2
        echo "  package's schedule is not in effect." >&2
    fi
fi
if [ -e "$dpkg_root/opt/egresslock/egresslock" ]; then
    # ARC-22-D1 / EGL-531-D2: never run both installs at once on a host.
    # This is the one co-install shape that used to complete warn-only:
    # a live prefix engine at /opt with no /etc template to shadow the
    # package's units is still a second install channel, so refuse it
    # with the same policy and remediation as the shadow branch above.
    # No unit or AppArmor state is touched on this path.
    echo "FAIL: a prefix kit is still installed at /opt/egresslock AND the" >&2
    echo "  .deb is being installed. The two install channels must never" >&2
    echo "  co-exist. Remediation: remove the prefix kit with" >&2
    echo "  uninstall-kit.sh --prefix /opt/egresslock (from the checkout/" >&2
    echo "  tarball that installed it), then finish this install with" >&2
    echo "  'sudo dpkg --configure egresslock'." >&2
    exit 1
fi
# EGL-103-D3 (R2 disclosure, bounded to unit mutates): every
# unit-file / systemctl mutate in these scripts prints one matching
# operator line in the same run; a no-op disable of a missing unit
# stays quiet, and at most one daemon-reload line prints per run.
# Already-printed (keep): classified /etc shadow-rm ("removed stale
# prefix-install unit…"), unknown-kept disclosures, the closing
# next-step lines.
[ -n "$dpkg_root" ] || systemctl daemon-reload || true
echo "postinst: systemd daemon-reload"
echo "egresslock installed. next step:"
echo "  sudo egresslock-setup init ACCOUNT --init-conf --enable"
echo "  sudo egresslock-setup apparmor check  # confirm pasta AppArmor compatibility on this host"
if [ "$1" = configure ] && [ -n "${2:-}" ] \
   && dpkg --compare-versions "$2" lt "0.16.0~" 2>/dev/null; then
    echo ""
    echo "NOTE: upgraded egresslock from $2 to v0.16+ (breaking profile layout change)."
    echo "  Existing accounts must migrate before running egresslock (unmigrated accounts fail closed rc 2):"
    echo "    sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh"
    echo "  See: /usr/share/egresslock/docs/setup/migrate-v015-to-v016.md"
fi
exit 0
EOF

cat > "$root/DEBIAN/postrm" <<'EOF'
#!/bin/sh
# ARC-22-D2: dpkg removes the package files; we only reload systemd.
# Deliberately NOT done here (ARC-7-D5): teardown, podman rm, deleting
# ~/.config/egresslock (not even on purge), removing the pasta local
# snippet (host policy; see /usr/share/egresslock/apparmor/README.md).
# EGL-746-D2: finish/restore the `docs -> doc/docs` migration via
# dpkg-maintscript-helper, and honor DPKG_ROOT so a chrootless
# `dpkg --root` run never reloads the host's systemd.
set -e
if command -v dpkg-maintscript-helper >/dev/null 2>&1 \
   && dpkg-maintscript-helper supports symlink_to_dir 2>/dev/null; then
    dpkg-maintscript-helper symlink_to_dir /usr/share/egresslock/docs doc/docs 0.15.0~ egresslock -- "$@"
fi
[ -n "${DPKG_ROOT:-}" ] || systemctl daemon-reload || true
echo "postrm: systemd daemon-reload"
exit 0
EOF
chmod 0755 "$root/DEBIAN/preinst" "$root/DEBIAN/postinst" "$root/DEBIAN/postrm"

# Guard: no site names in the package (ARC-22 verification).
if grep -RIl 'home\.arpa' "$root/usr" "$root/DEBIAN" >/dev/null 2>&1; then
    echo "build-deb: FAIL - site names leaked into the staged tree:" >&2
    grep -RIl 'home\.arpa' "$root/usr" "$root/DEBIAN" >&2 || true
    exit 1
fi

if [[ -n "$keep_stage" ]]; then
    # EGL-433-D4/D7: classify the LEXICAL destination, not the literal
    # spelling. A literal `missing/../protected` is false for -e until
    # `mkdir -p` creates `missing`; classifying the lexical path first
    # closes that alias. Only an already-empty, real directory may be
    # replaced (with rmdir — never a recursive delete), and only a leaf
    # this run creates may receive the copy. A symlink at the literal
    # path or at the lexical destination is refused; the literal spelling
    # is never operated on. Every emitted path is shell-quoted.
    _keep_stage_refuse_not_empty() { # <q:path> [<q:lexical>]
        local qpath="$1" qlex="${2:-}"
        echo "build-deb: refusing: EGRESSLOCK_DEB_KEEP_STAGE must be absent or an empty real directory: $qpath" >&2
        if [[ -n "$qlex" ]]; then
            echo "  the value resolves to $qlex; move that path aside or name an empty directory, then re-run; nothing was written to $qpath:" >&2
        else
            echo "  move that path aside or name an empty directory, then re-run; nothing was written to $qpath:" >&2
        fi
        echo "    EGRESSLOCK_DEB_KEEP_STAGE=<new-empty-dir> packaging/build-deb.sh" >&2
        exit 2
    }
    # EGL-555-D1: the leaf mkdir below pins creation; the copy must not
    # resolve the name again. One cause line for a leaf that no longer
    # matches the identity this run created, or that cannot be entered.
    _keep_stage_refuse_changed() { # <q:path> [<q:lexical>]
        local qpath="$1" qlex="${2:-}"
        echo "build-deb: refusing: EGRESSLOCK_DEB_KEEP_STAGE changed while the staged tree was checked: $qpath" >&2
        if [[ -n "$qlex" ]]; then
            echo "  the value resolves to $qlex; nothing was copied to $qpath. Name an empty directory you control and re-run:" >&2
        else
            echo "  nothing was copied to $qpath. Name an empty directory you control and re-run:" >&2
        fi
        echo "    EGRESSLOCK_DEB_KEEP_STAGE=<new-empty-dir> packaging/build-deb.sh" >&2
        exit 2
    }
    # EGL-433-D8/F1: capture one complete NUL path record from a producer
    # that exited 0. Command substitution strips trailing newlines (naming a
    # sibling) and `<(…)` hides the producer's status; run to a private file,
    # keep the real `$?`, and refuse a complete record from a failed producer.
    # The file is removed on every path.
    _egl433_capture_path() { # <var> <command...> — 1 = unresolvable
        local _out="$1" _tmp _rc=0 _val="" _n _sz
        shift
        _tmp="$(mktemp "${TMPDIR:-/tmp}/egl433-path.XXXXXX")" || return 1
        "$@" >"$_tmp" 2>/dev/null || _rc=$?
        if (( _rc == 0 )) && IFS= read -r -d '' _val <"$_tmp"; then
            _n="$(printf '%s' "$_val" | wc -c)"
            _sz="$(wc -c <"$_tmp")"
            rm -f -- "$_tmp"
            if (( _sz == _n + 1 )); then
                printf -v "$_out" '%s' "$_val"
                return 0
            fi
            return 1
        fi
        rm -f -- "$_tmp"
        return 1
    }
    keep_path="$keep_stage"
    [[ "$keep_path" == */ ]] && keep_path="${keep_path%/}"
    printf -v keep_q '%q' "$keep_path"
    if [[ -L "$keep_path" ]]; then
        echo "build-deb: refusing: EGRESSLOCK_DEB_KEEP_STAGE is a symbolic link: $keep_q" >&2
        keep_resolved=""
        if [[ -d "$keep_path" ]]; then
            _egl433_capture_path keep_resolved \
                readlink -z -f -- "$keep_path" || keep_resolved=""
        fi
        if [[ -n "$keep_resolved" ]]; then
            printf -v keep_qres '%q' "$keep_resolved"
            echo "  the link points to $keep_qres; nothing was written to $keep_q." >&2
        fi
        echo "  name an empty real directory instead, for example:" >&2
        echo "    EGRESSLOCK_DEB_KEEP_STAGE=<empty-dir> packaging/build-deb.sh" >&2
        exit 2
    fi
    # EGL-433-D8: capture the lexical path byte-for-byte (GNU -z plus an
    # IFS= NUL read). Command substitution strips a trailing newline, so
    # `stage<newline>` would classify (and be written) as the sibling
    # `stage`; the same applies to the parent below. A failed producer or an
    # incomplete record is unresolvable: refuse without writing.
    keep_lexical=""
    _egl433_capture_path keep_lexical \
        realpath -z -s -m -- "$keep_path" || keep_lexical=""
    [[ -n "$keep_lexical" ]] \
        || _keep_stage_refuse_not_empty "$keep_q" ""
    keep_parent=""
    _egl433_capture_path keep_parent \
        dirname -z -- "$keep_lexical" || keep_parent=""
    [[ -n "$keep_parent" ]] \
        || _keep_stage_refuse_not_empty "$keep_q" ""
    keep_qlex=""
    [[ "$keep_lexical" != "$keep_path" ]] && printf -v keep_qlex '%q' "$keep_lexical"
    [[ ! -L "$keep_lexical" ]] \
        || _keep_stage_refuse_not_empty "$keep_q" "$keep_qlex"
    if [[ -e "$keep_lexical" ]]; then
        [[ -d "$keep_lexical" ]] \
            || _keep_stage_refuse_not_empty "$keep_q" "$keep_qlex"
        [[ -z "$(find "$keep_lexical" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]] \
            || _keep_stage_refuse_not_empty "$keep_q" "$keep_qlex"
        rmdir -- "$keep_lexical" \
            || _keep_stage_refuse_not_empty "$keep_q" "$keep_qlex"
    fi
    mkdir -p -- "$keep_parent" || {
        echo "build-deb: FAIL - could not create the staging parent for $keep_q" >&2
        echo "  inspect the path and re-run; nothing was written to $keep_q." >&2
        exit 2
    }
    # A no-clobber leaf mkdir: EEXIST means a writer appeared after the
    # classification (including a fresh non-empty directory).
    mkdir -- "$keep_lexical" \
        || _keep_stage_refuse_not_empty "$keep_q" "$keep_qlex"
    # EGL-555-D1: bind the copy to the directory this run created. Capture
    # its no-follow identity, enter it, and require `stat .` to match; a
    # symlink substituted before the anchor mismatches and refuses, and a
    # swap after it cannot redirect the relative copy.
    keep_id="$(stat -c '%d:%i' -- "$keep_lexical" 2>/dev/null)" || keep_id=""
    [[ -n "$keep_id" ]] \
        || _keep_stage_refuse_changed "$keep_q" "$keep_qlex"
    (
    cd -- "$keep_lexical" || _keep_stage_refuse_changed "$keep_q" "$keep_qlex"
    _keep_id_now="$(stat -c '%d:%i' . 2>/dev/null)" \
        || _keep_stage_refuse_changed "$keep_q" "$keep_qlex"
    [[ "$_keep_id_now" == "$keep_id" ]] \
        || _keep_stage_refuse_changed "$keep_q" "$keep_qlex"
    cp -R -- "$root"/. .
    )
    # EGL-433-F5: report the lexical destination this run populated, never
    # the input spelling (`link/../stage` can traverse elsewhere).
    printf -v keep_qdest '%q' "$keep_lexical"
    echo "build-deb: staged tree copied to $keep_qdest (not built)"
    exit 0
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "build-deb: dpkg-deb not found; staged tree at $stage (kept)" >&2
    trap - EXIT
    exit 2
fi

mkdir -p "$(dirname "$out")"
# --root-owner-group: correct root ownership without a real fakeroot.
dpkg-deb --root-owner-group --build "$root" "$out" >/dev/null
# EGL-49-D1: dpkg-deb writes with the build host's umask; a
# non-other-readable .deb makes `apt install ./file.deb` fall back to
# "Download is performed unsandboxed as root" (the _apt sandbox user
# cannot read it) — noisy on every install. The deb is a distributable
# artifact with no secrets (ARC-22 site-name screen guards content), so
# a+r is safe. a+r keeps owner bits (not 644) and is idempotent under
# umask 022.
chmod a+r "$out"
echo "build-deb: built $out (version $version)"
