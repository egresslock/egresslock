# How to: build and install the packaged kit

The packaging is a thin, optional convenience: clone +
`install-kit.sh --prefix /opt/egresslock` stays the primary deploy and
is what the harnesses test. Both channels below are built from a
checkout; build artifacts are **not** committed.

Do **not** install the .deb and the prefix deploy on the same host —
never run both at once. Cutover from the prefix deploy to the .deb:
`uninstall-kit.sh` first, then `dpkg -i`.

## .deb (apt)

Build (no root needed — `dpkg-deb --root-owner-group` records root
ownership in the archive):

```sh
./packaging/build-deb.sh
# -> packaging/egresslock_<VERSION>_<arch>.deb  (amd64|arm64)
#    (redirect with EGRESSLOCK_DEB_OUT=<path>)
```

Requires `dpkg-deb` (any Debian with dpkg ≥ 1.19); no debhelper, no
`debian/` project — the script stages an FHS tree and runs
`dpkg-deb --root-owner-group --build`. When the script compiles the
engine it also needs Rust 1.85+ with the matching `musl` target;
[install requirements](../docs/setup/install.md#requirements) has the
toolchain bootstrap.

Package facts: name `egresslock`, `Architecture: amd64` or `arm64`,
version `<VERSION_BASE>` — a dev-line build carries
`<X.Y.Z>~dev+git<YYYYMMDDHHMMSS>.<12-char-sha>` (`-dirty` on a dirty
tree; the UTC second-resolution timestamp is the dpkg ordering key so
dev rebuilds never compare as a downgrade), and a stable cut ships the
bare `<X.Y.Z>` (package metadata is authoritative; a file rename is
cosmetic),
`Depends: podman, netavark, nftables, conntrack`, `Recommends: apparmor`.
`EGRESSLOCK_DEB_ARCH=amd64|arm64` overrides the host-derived arch; the
engine comes from `EGRESSLOCK_BIN`, else a cargo build of the matching
static `musl` target, else an existing `target/<triple>/release` (or
`bin/<arch>/`) binary. The build refuses `rc 2` for a missing,
non-ELF, dynamically linked, or wrong-architecture engine.
Layout: `/usr/bin/egresslock` and `/usr/sbin/egresslock-setup` are
wrappers around `/usr/lib/egresslock/` (one static multicall `egresslock`
ELF plus relative symlinks `egresslock-start`/`-verify`/`-setup` ->
`egresslock`, `gateway/`, `VERSION`); data under
`/usr/share/egresslock/` — `README.md`, `SECURITY.md`, `LICENSE`,
`examples/`, `docs/` (the real tree, checkout depth), and `apparmor/`;
unit templates in `/usr/lib/systemd/system/`. A site-name screen keeps
fleet-fact docs/recipes out of the package.

Install + first run on the target host:

```sh
sudo dpkg -i ./packaging/egresslock_<VERSION>_<arch>.deb
sudo egresslock-setup init <acct> --init-conf --enable
sudo egresslock-setup apparmor check   # confirm pasta AppArmor compatibility on this host
```

`apparmor check` is read-only. On an affected host, run
`apparmor add` before the first `ensure` — the amendment is a setup
prerequisite, and `ensure` fails closed without it.

The account setup needs no repo and no `--prefix` on a .deb-only host
(the prefix is derived from the installed unit template).

## Version stamp

One release base lives in `VERSION_BASE` at the repo root (a single
line, e.g. `0.1.0`; no quotes, trailing newline is fine). From the
release open (H) until the metadata cut (T9) it carries the cycle
marker `<X.Y.Z>~dev` (e.g. `0.2.0~dev`; `~` is Debian's pre-release
separator, so the bare marker already sorts below the release); T9
drops the marker, so released artifacts use the bare `<X.Y.Z>`. Branch
names keep the `-dev` spelling because `~` is illegal in git refnames —
the one documented separator mismatch. `build-deb.sh`,
`build-tarball.sh`, and `install-kit.sh` all call the shared generator
`lib-version.sh` (also at the repo root) and **fail closed** if
`VERSION_BASE` is missing, empty, or not `N.N.N`/`N.N.N~dev` — the
version edit is that one line. A dev-line artifact carries the
`+git<YYYYMMDDHHMMSS>.<short12>[-dirty]` ordering tail; a stable cut
ships the bare base.

Every `VERSION` stamp written by `install-kit.sh` or the .deb build
starts with the full version string:

```text
version: <VERSION_BASE>[+git<YYYYMMDDHHMMSS>.<commit>]   # tail on a dev line only
commit:  <full sha or unknown>
deployed: <UTC ISO>
```

`egresslock --version` prints that file (or `dev` when no stamp is
deployed). The tarball additionally ships a stage-only `KIT_VERSION`
containing the build version string; `install-kit.sh` uses it as the
`version:` value when present, so a tarball install does not re-stamp
as `+git<install-time>.unknown`. `KIT_VERSION` is never committed.

Uninstall, per account: stop that account's verify timer (stopping the
timer also stops a verify run it already started), tear down its
runtime, then remove the package:

    sudo systemctl disable --now egresslock-verify@<account>.timer
    sudo -iu <account> -- egresslock teardown all --yes
    sudo -iu <account> -- egresslock teardown --orphans
    sudo apt remove egresslock

Repeat the timer line for each account you enabled. Before teardown,
per account: stop and remove every workload attached to a kit network —
teardown deletes the kit's nft enforcement but does not remove
non-kit-named workloads. `all` selects every configured profile by conf
file name; `--orphans` then sweeps kit objects whose conf is already
gone and never touches a live profile. Do this for EVERY account with
kit runtime — including accounts without an enabled verify timer —
before the host-global steps
(`egresslock-setup apparmor remove` if you applied the pasta
amendment, then package removal). Podman state,
account data (`~/.config/egresslock`), and the pasta local snippet are
never touched by dpkg; then see the full order, the safety
prerequisites, and the post-remove verification checklist in
[Uninstall](../docs/setup/uninstall.md) → Verify it's
fully gone.

## tar.gz (manual, self-contained)

```sh
./packaging/build-tarball.sh
# -> packaging/egresslock_<VERSION>.tar.gz
#    (redirect with EGRESSLOCK_TARBALL_OUT=<path>)

tar -xzf egresslock_<VERSION>.tar.gz && cd egresslock
sudo ./install-kit.sh --prefix /opt/egresslock
sudo /opt/egresslock/egresslock-setup init <acct> --init-conf --enable
```

The tarball is the kit tree (gateway, examples, docs, apparmor,
`install-kit.sh` **and** `uninstall-kit.sh`, the `systemd/` unit
templates) plus the prebuilt static engine under
`bin/amd64/egresslock` and/or `bin/arm64/egresslock`, so an extracted
tarball needs no Rust toolchain and an on-box uninstall needs no repo
clone. `EGRESSLOCK_TARBALL_ARCHS="amd64 arm64"` pins the staged arch set
(default: each arch whose static target is available and fresh, else
the host arch); `EGRESSLOCK_BIN=<path>` stages that one binary's arch
without the freshness check. In a source checkout an arch whose
existing ELF is older than `crates/`, `Cargo.toml`, `Cargo.lock`,
`.cargo/config.toml`, or `VERSION_BASE` is rebuilt when `cargo` is
available (host arch only); otherwise `build-tarball.sh` refuses
(rc 2, nothing written), naming the stale ELF and the remedies:
rebuild `target/<triple>/release/egresslock`, set `EGRESSLOCK_BIN` to
a freshly built ELF, or drop that arch from `EGRESSLOCK_TARBALL_ARCHS`.
Before the uninstaller runs, per account: stop that account's verify
timer (stopping the timer also stops a verify run it already started)
and tear down its runtime (`egresslock teardown all --yes` then
`egresslock teardown --orphans`, while the engine still exists):

```sh
sudo systemctl disable --now egresslock-verify@<account>.timer
sudo ./uninstall-kit.sh --prefix /opt/egresslock
```

## Test hooks

| Variable | Purpose |
|---|---|
| `EGRESSLOCK_DEB_OUT` / `EGRESSLOCK_TARBALL_OUT` | redirect the artifact path |
| `EGRESSLOCK_DEB_ARCH=amd64\|arm64` | package architecture override (default: mapped from `uname -m`; unsupported values are refused rc 2) |
| `EGRESSLOCK_TARBALL_ARCHS="amd64 arm64"` | tarball engine arches to stage (default: each available and fresh arch, else the host arch; a stale other-arch ELF without `cargo` refuses rc 2) |
| `EGRESSLOCK_BIN=<path>` | explicit static engine override for the .deb/tarball producers and `install-kit.sh`; a relative path resolves from the caller's cwd. The ELF class/arch is verified (the .deb/tarball producers also require static, no `PT_INTERP`) |
| `EGRESSLOCK_DEB_KEEP_STAGE=<dir>` | keep the staged .deb tree instead of building (file-set asserts without dpkg); the value is classified at its lexical path (`.`/`..` resolved without following symlinks) and must be absent or an empty real directory — a symlink, a non-empty directory, a regular file, or any other shape is refused rc 2 before anything is written; a failed `readlink`/`realpath`/`dirname` is refused rather than trusted (even if it printed a complete record); only an empty real directory is replaced (with `rmdir`, never a recursive delete), a leaf this run creates is copied into, and the success line names that lexical destination (shell-quoted), not the input spelling |
| `EGRESSLOCK_UNIT_SRC=<dir>` | build-time builder input (not a runtime test hook): selects the unit-template source at build time. The packaging builds run as any user, so there is no `EGRESSLOCK_KIT_ALLOW_NON_ROOT` test-mode gate here; `install-kit.sh` keeps its own gated runtime hook. |

(The root-gated kit scripts are `install-kit.sh`/`uninstall-kit.sh`
and `egresslock-setup`; the packaging builds themselves run as any
user.)

Both scripts are exercised by the kit harness
(`tests/test-kit.sh`; run all egresslock
tests with `tests/run.sh` — the default full battery; `--track fast` is
the local iteration shortcut and `--track lite` is the per-push CI
track; both skip/defer sections and neither is the full battery).
