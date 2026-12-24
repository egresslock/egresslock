# Changelog

All notable changes between egresslock releases. The public repository
ships without history (each release is a fresh snapshot tree), so this
file is the record of what changed since the previous release.

## 0.16.0 - 2026-12-23

> **Operator-important changes:**
>
> **Action required:**
>
> 1. **Required: any existing account installed on `v0.15.0` or earlier must run the one-shot profile migration after upgrading the kit; fresh `v0.16` installs need no action.** Profiles now live in per-profile directories, so until you migrate, every profile-reading command refuses with exit 2. For each account:
>    ```sh
>    sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh
>    ```
>    Prefix installs use `$PREFIX/scripts/migrate-v015-to-v016.sh`. See [Migrating from v0.15 to v0.16](docs/setup/migrate-v015-to-v016.md) for the full procedure, verification, and rollback. Downgrading is safe before migrating; after migrating, run the script's `--rollback` (preview with `--dry-run`) before downgrading — it refuses over post-migration policy or revocation changes until you reconcile them.
> 2. **Rebuild the gateway image from the new base pin to pick up Debian security fixes for zstd (DSA-6657-1), shadow (DSA-6661-1), openssl (DSA-6682-1) and glibc (DSA-6693-1).** The gateway image is built from a digest-pinned Debian base, and a rebuild does not update a package frozen in that base; a same-pin `--force` rebuild before this release does not carry the fixes. This release moves the pin to the 2026-12-18 image carrying `libzstd1 1.5.7+dfsg-1+deb13u1` (`CVE-2026-124851`), `login.defs`/`passwd 1:4.17.5-0+deb13u1` (`CVE-2026-135901`), `libssl3t64`/`openssl-provider-legacy 3.5.10-1~deb13u1` and `libc6`/`libc-bin 2.41-12+deb13u6`; a plain rebuild takes them. None of the four is on the gateway's request path, so this is not an emergency. As each workload account (not root; the image is per-account), rebuild once and replace every gateway profile in it:
>    ```sh
>    egresslock build-gateway && egresslock ensure --replace-gateway <profile>
>    ```
>    If `build-gateway` reports `already built from deployed pin …`, the image already carries the fixes; no rebuild is needed. Each replace drops that profile's proxied sessions while the new gateway starts; until then running gateways keep the image they were built from, and `egresslock doctor` shows `stale: base pin moved` for that profile. Steps and pitfalls: [The gateway image](docs/reference/gateway-image.md#rebuild-and-replace-the-gateway).
> 3. **If you use the `egl-base` example image, rebuild it to pick up the same four Debian security fixes.** It shares the gateway's base pin, so a plain rebuild takes them:
>    ```sh
>    /usr/share/egresslock/examples/egl-base/build-egl-base
>    ```
>    If it reports `already built from deployed pin …`, the image already carries the fixes. Background: [the egl-base example image](examples/egl-base/README.md).
>
> **Important but no action required:**
> 1. **Allowlist entries now accept optional same-line `key=value` metadata attributes — `added`, `review_by=YYYY-MM-DD`, `project`, `why` — and unknown attributes are refused fail-closed.** The closed metadata schema is validated on both `proxy.allowlist` and `direct.allowlist`; attributes never expire an entry or change compiled policy, and reserved future-enforcement keys (`until`, `trust`, `methods`, `upload`) are refused. The schema compatibility and downgrade contract is in [Policy reference](docs/reference/policy-reference.md#schema-compatibility-and-downgrades).
> 2. **`verify` now validates `proxy.allowlist` on disk.** `verify PROFILE`, `verify all`, and `verify --ensured` (`egresslock-verify`) exit 1 fail-closed when a profile's `proxy.allowlist` is missing, unreadable, or invalid (including unknown attributes such as `until=`/`trust=`) instead of reporting the profile healthy until the next `ensure`.
> 3. **Recreating a profile refuses surviving runtime state, and purge discloses `revoke-pending` destruction.** `init`, fresh `import` (with or without `--force`), and fresh `--init-conf` refuse exit 1 when stale `pins` or an unfinished `revoke-pending` remains for that name under `~/.local/state/egresslock/profiles/<name>/` (or the state path is a symlink, non-directory, or unreadable), naming the paths and remediation. `import --force` over an existing profile still preserves `pins` and `revoke-pending` and prints a `note:` when a preserved `revoke-pending` is non-empty or non-regular; `uninstall-kit.sh --purge-account-data` warns on stderr before deleting each such record.
> 4. **`--init-conf` names every retained allowlist, and prefix upgrades remove obsolete flat examples.** `egresslock-setup init ACCOUNT --init-conf` discloses retained `proxy.allowlist`/`direct.allowlist` files in its success output and names a retained `direct.allowlist` on partial `profile.conf` failure; `install-kit.sh` prefix upgrades remove obsolete regular `examples/main.conf` and `examples/main-allowlist` files (symlinks and directories untouched).

### Security

- **Gateway and egl-base base refreshed for zstd (DSA-6657-1, CVE-2026-124851), shadow (DSA-6661-1, CVE-2026-135901), openssl (DSA-6682-1) and glibc (DSA-6693-1).** The pinned `debian:13-slim` digest now carries `libzstd1 1.5.7+dfsg-1+deb13u1`, `login.defs`/`passwd 1:4.17.5-0+deb13u1`, `libssl3t64`/`openssl-provider-legacy 3.5.10-1~deb13u1` and `libc6`/`libc-bin 2.41-12+deb13u6`. None of the four is on the gateway's request path, so the exposure was hygiene rather than a fail-closed gap; the fixes arrive with the image rebuild from the new pin — see action-required item 2. The `egl-base` example shares the pin (item 3).

### Changed
- **Profiles now live in per-profile directories.**
  - The flat `~/.config/egresslock/<profile>.conf` plus
    `<profile>-allowlist` pair is replaced by
    `~/.config/egresslock/profiles/<name>/{profile.conf,
    proxy.allowlist, direct.allowlist}` (`0700` profile directories,
    `0600` files).
  - `profile.conf` is the v1 INI format (`schema = 1`,
    `[network]`/`[gateway]`/`[policy]` sections); the profile name comes
    from the directory name.
  - `proxy.allowlist` is required; `direct.allowlist` is optional on
    read (absent means zero direct rules), is materialized empty
    (`0600`) by `init`, `--init-conf`, `import`, and the migration
    script, and is created on demand by `allow --direct` if absent.
    Direct lanes edit `direct.allowlist` — `profile.conf` is never
    rewritten.
- **Unmigrated legacy `*.conf` files fail closed.**
  - Every profile-reading command (`teardown all`/`--orphans`,
    `ensure`, `list`, `init`, `import`, `doctor`, and the rest) refuses
    with an exit 2 naming any top-level `~/.config/egresslock/*.conf`
    and pointing at the migration script.
  - Run `scripts/migrate-v015-to-v016.sh` (see
    [Migrating from v0.15 to v0.16](docs/setup/migrate-v015-to-v016.md))
    after upgrading the kit on an existing account. Explicit single-profile
    `egresslock teardown <name>` remains available as an escape hatch.
- **The standalone v0.15 → v0.16 migration script ships with the kit.**
  - `scripts/migrate-v015-to-v016.sh` (prefix install, `.deb` share
    tree, and tarball; run as the account, never root) validates and
    stages all profiles before committing, preserves
    `pins`/`revoke-pending`/`gateway-build.log` under
    `~/.local/state/egresslock/`, archives the old flat files in
    `~/.config/egresslock/.bak-v0.15/`, and validates the migrated
    account with `egresslock list`/`allowlist`.
  - It accepts and drops v0.15's retired `rule gateway-only` line,
    normalizes v0.15-stripped proxy-allowlist whitespace/CRLF, archives
    orphan flat artifacts with no profile conf, probes the engine
    version before committing, and prints recovery steps for an
    interrupted commit.
  - It prints step-by-step `migrate:` progress lines, and `--dry-run`
    runs the same preflight and staging pass with zero writes to the
    account home and prints the planned layout.
  - Before touching live files it checks account/confdir permissions,
    refuses UTF-8 BOMs and invalid proxy entries (including IPv4
    literals), writes a durable manifest, commits with
    `.migrate-in-progress` and `.migrate-validating` phase markers,
    archives non-`.conf` flat files before `*.conf` last, verifies backup
    completeness, and copies state atomically with explicit sync.
  - `--rollback [--dry-run] [--allow-post-migration-changes]` restores
    only the manifest-listed v0.15 flat files, preserves migrated v0.16
    profiles/state and any post-migration changes aside under
    `.rollback-v0.16-<stamp>/` (never deletes them), leaves unrelated
    v0.16 profiles/state untouched, and resumes an interrupted rollback
    from `.rollback-in-progress`. It refuses when post-migration policy
    edits or a newer/modified `revoke-pending` record exists (unless
    `--allow-post-migration-changes` preserves them aside).
- **`egresslock-setup --init-conf` discloses retained allowlists, and
  prefix upgrades remove obsolete flat examples.**
  - `egresslock-setup init ACCOUNT --init-conf` names every pre-existing
    `proxy.allowlist`/`direct.allowlist` it retains in its success
    output, and on a partial `profile.conf` failure prints a note when a
    `direct.allowlist` is left in place for inspection.
  - `install-kit.sh` prefix upgrades remove obsolete regular files
    `examples/main.conf` and `examples/main-allowlist`; symlinks and
    directories at those names are left untouched.
- **Allowlist entries now accept optional same-line `key=value`
  metadata attributes, and unknown attributes are refused
  fail-closed.**
  - Both `proxy.allowlist` and `direct.allowlist` accept the closed
    metadata schema `added`, `review_by`, `project`, and `why` on the
    entry line, each validated (`added` and `review_by` as strict
    `YYYY-MM-DD` calendar dates). Metadata never auto-expires an
    entry, never affects enforcement, and never enters compiled
    policy: only the entry target does.
  - Unknown attributes are refused fail-closed on both lanes,
    including reserved future-enforcement keys such as `until`,
    `trust`, `methods`, and `upload`; `until` (automatic expiration)
    stays refused until a release that enforces it ships. The
    collective 3-file schema compatibility and downgrade contract is
    documented in [Schema compatibility and downgrades](docs/reference/policy-reference.md#schema-compatibility-and-downgrades).
- **`egresslock-setup import` now takes a profile directory.**
  - `egresslock-setup import ACCOUNT --from <PROFILE_DIR>` (with
    `--profile NAME`, `--allowlist PATH`, and `--force`) imports a
    `profiles/<name>` directory tree instead of a flat conf/allowlist
    pair.
- **Engine state records now live under `~/.local/state/egresslock/`.**
  - The per-profile pin record and pending-revocation record moved from
    `~/.config/egresslock/<profile>.{pins,revoke-pending}` to
    `~/.local/state/egresslock/profiles/<profile>/{pins,revoke-pending}`,
    and `gateway-build.log` moved to
    `~/.local/state/egresslock/gateway-build.log`; `~/.config/egresslock/`
    now holds only the operator-owned policy tree
    (`profiles/<name>/{profile.conf,proxy.allowlist,direct.allowlist}`).
  - Writers create the `0700` per-profile state directory through
    symlink-refusing components; read-only `verify` never creates it
    and fails closed on unreadable or corrupt records.
  - Existing accounts migrate with the v0.16 migration script (or
    re-run `egresslock ensure` to regenerate `pins`). An unmigrated
    pre-v0.16 pending-revocation record left in the old confdir
    location is never silently ignored: `verify` and `ensure` fail
    closed with a migration hint until it is moved to the new path or
    finished.
- **`teardown` and `uninstall-kit.sh --purge-account-data` clean up the
  moved state.**
  - A clean `teardown <profile>` removes the profile's `pins` record and
    its state directory when empty, while keeping and naming any
    unfinished `revoke-pending` record.
  - `--purge-account-data` now deletes both `~/.config/egresslock` and
    `~/.local/state/egresslock` using the same symlink-safe guard
    (symlink targets are never touched; symlinked parent components are
    refused), warns on stderr before deleting each non-empty, symlink,
    or non-regular `profiles/*/revoke-pending` record (losing a recovery
    obligation can leave previously authorized connections alive until
    torn down or rebooted), names any purge failure while continuing the
    remaining accounts, and exits 1 if a purge failed; without
    `--purge-account-data` both directories remain.
- **Profile recreation refuses surviving runtime state.**
  - `egresslock init`, fresh `egresslock-setup import` (with or without
    `--force`), and fresh `egresslock-setup init ACCOUNT --init-conf`
    now refuse exit 1 when `revoke-pending` or stale `pins` exists under
    `~/.local/state/egresslock/profiles/<name>/`, or when that state
    path is a symlink, non-directory, or unreadable, naming the exact
    path(s) and remediation without creating profile files.
  - `import --force` over an existing profile still preserves `pins`
    and `revoke-pending` byte-for-byte and prints a `note:` when a
    preserved `revoke-pending` is non-empty or non-regular; an
    idempotent `egresslock-setup init ACCOUNT --init-conf` re-run with
    `profile.conf` and `proxy.allowlist` already present still exits 0
    untouched even with existing `pins`.
  - The 4-category state taxonomy, lifecycle ownership matrix, and
    same-name recreation rule are in [Policy and runtime state
    ownership](docs/reference/policy-reference.md#policy-and-runtime-state-ownership).
- **`verify` validates on-disk `proxy.allowlist`.**
  - `egresslock verify PROFILE`, `verify all`, and `verify --ensured`
    (`egresslock-verify`) now validate `proxy.allowlist` from disk before
    probing the runtime and exit 1 fail-closed when it is missing,
    unreadable, or invalid (including unknown attributes such as
    `until=`/`trust=`), matching `ensure` and the allowlist-reading
    commands.
- **Profile names are capped at 63 characters.**
  - Every creation/load boundary (`init`, `ensure`/`verify`/named
    commands, the config loader, `egresslock-setup --profile`, `import`,
    `doctor`, and `scripts/migrate-v015-to-v016.sh`) now enforces
    `[a-z0-9][a-z0-9-]*` with 1–63 bytes and refuses longer names with
    exit 2 (migration script: exit 1) using the canonical invalid-name
    wording. The cap keeps every derived folder, env-file, container,
    and nft chain/set name well under Linux `NAME_MAX`.
  - The migration script fails closed (real run and `--dry-run`) on a
    valid-charset pre-v0.16 name longer than 63 characters and prints
    the teardown + rename recipe; explicit `egresslock teardown <name>`
    keeps a 1–255-byte cleanup escape hatch so pre-cap profiles can
    still be removed.

## 0.15.0 - 2026-12-15

> **Operator-important changes:**
>
> **Action required:**
>
> **Likely no action is needed. Only if…**
> 1. **`/usr/local/bin/egresslock` or `/usr/local/sbin/egresslock-setup`
>    is a symbolic link:** `install-kit.sh` refuses the run (rc 1) and
>    leaves the link and its target untouched; `uninstall-kit.sh` names
>    the link and keeps it while the rest of the uninstall proceeds.
>    Remove the link to use that PATH slot, then re-run. See
>    [Install the kit](docs/setup/install.md) and
>    [Uninstall](docs/setup/uninstall.md).
> 2. **The `.deb` or another prefix's PATH wrapper is already
>    installed:** the prefix installer refuses (rc 1) and writes no kit
>    files; remove the conflicting channel and re-run. See
>    [Install the kit](docs/setup/install.md).
> 3. **`uninstall-kit.sh --prefix` names a nonexistent or non-kit
>    directory while the host verify service template
>    (`/etc/systemd/system/egresslock-verify@.service`, or
>    `/usr/lib/systemd/system/egresslock-verify@.service` on a
>    `.deb`-only host) points at another live installation (or cannot be
>    read):** the uninstall refuses (rc 1) before stopping any timer or
>    removing either template, naming the real prefix (or
>    `apt remove egresslock` for a `.deb`) or the unreadable path; with
>    no live target the templates are kept and named (stale templates
>    whose kit is gone are still cleaned up). See
>    [Uninstall](docs/setup/uninstall.md) for the fix and any timer to
>    re-enable.
>
> **Important but no action required:**
> 1. **`egresslock network PROFILE ""` is rejected** (rc 2, with the
>    usage line) before any config is read, matching `verify`/`rules`/
>    `list`/`teardown`.
> 2. **`ensure` says more when a run is interrupted, and unwinds on more
>    signals.** A `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGQUIT` during `ensure`
>    names the containers the run started or replaced and, after the
>    nft swap, its uncommitted pin-state window; `ensure`, `allow`, and
>    `disallow` install the cleanup handler for the catchable-fatal
>    signals the frozen engine covered, never taking over a wrapper's
>    own handler. The next plain `ensure` converges over the interrupted
>    state.
> 3. **`verify` names an unreadable firewall-chain read instead of
>    reporting a policy diff**, and the residual runtime failure-path
>    hints print their recovery command as `as <account>: egresslock …`
>    so a hint copied from a journal or an admin shell runs as printed.
> 4. **Installing or upgrading is a source build**, as in `v0.14.0`:
>    build the `.deb` in the checkout (its name is globbed, never a
>    pinned version) and install the Rust toolchain (`curl`,
>    `build-essential`, `git`, `musl-tools`, the `rustup` installer, and
>    the one-time `rustup target add …`).
> 5. **The shipped docs are the files that are actually deployed.** The
>    kit and the `.deb` carry `README.md`, `SECURITY.md`, and `LICENSE`;
>    the `.deb` docs tree is `/usr/share/egresslock/docs/` (earlier
>    `.deb` installs migrate automatically) and it ships the
>    `agent-container-example` recipe. Installer and packaging next-step
>    hints now spell the account placeholder `ACCOUNT`; the lines are
>    paste-inert templates.
> 6. **The enforced surface is forwarded workload traffic on a profile
>    bridge:** a process in the host netns is outside the promise; the
>    engine lock file is opened `0600` and `EGRESSLOCK_LOCK_WAIT` is
>    clamped to one year; the netns root-leak symptom applies to podman
>    4.x.

### Changed
- App is faster after rust rewrite. Results on one machine (v0.12 compared to v0.15):
   - egresslock-setup doctor 1.3s -> 0.4s
   - egresslock verify 1.6s -> 1.2s
   - egresslock ensure 4.4s -> 3.4s
- **Release branches are labelled.** `master` carries stabilized
  releases and `vX.Y.Z-dev` branches are development previews and not
  stable — they may carry edge-case bugs or deferred polish.
- **Release version stamps are two-speed.** Dev-line builds carry the
  `<version>~dev+git<stamp>` pre-release marker; stabilized releases ship
  the bare version. Branch names keep the `vX.Y.Z-dev` spelling (`~` is
  not legal in a git refname).

### Fixed

- **Source-checkout builds and installs rebuild or refuse a stale engine
  binary, and the tarball contains only its payload.** `install-kit.sh` and
  `packaging/build-tarball.sh` now rebuild a compiled `egresslock` that
  predates the source tree when `cargo` is available, and otherwise refuse
  (rc 1 / rc 2) instead of deploying an old engine under the new version
  stamp. `EGRESSLOCK_BIN` overrides and extracted-tarball installs are
  unchanged. `build-tarball.sh` packages only the kit payload and the
  selected architecture's engine, so stray checkout files and unselected
  architecture binaries are never packaged. The stale-ELF acceptance and
  unselected-architecture leak date to `0.14.0`; the exclusion-based
  tarball copy dates to `0.1.0`.
- **`egresslock teardown --orphans` keeps a live
  `egresslock-anchor-<name>` profile's containers and refuses unreadable
  config directories.** A profile named `egresslock-anchor-<name>` is
  attributed to its real config and kept. `teardown --orphans` and
  `teardown all` now refuse a `0400` or unsearchable config directory (or
  parent) before touching anything, and a config whose ownership cannot
  be verified (permission, metadata, or symlink-loop error) is kept along
  with the shared nft table, exiting rc 1 instead of treating the config
  as absent. Genuinely absent configs keep the existing sweep behavior.
  The double-prefix attribution dates to `0.12.0`, and the
  config-directory preflight dates to `0.14.0`.
- **A signal during proxy `disallow` publication or gateway restart no
  longer restores the revoked allowlist entry.** `disallow` keeps the
  revoked entry removed and the previous allowlist backup on disk when a
  `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGQUIT` arrives during publication or the
  forced gateway restart. If a signal-time restore cannot put the previous
  allowlist back, the guidance now prescribes
  `egresslock ensure --replace-gateway` with the session-disruption
  warning (plain `ensure` only reloads the running gateway, leaving
  established proxied sessions alive). The pre-publication restore window
  dates to `0.14.0`.
- **`ensure --replace-gateway` now ends the replaced gateway's established
  proxied sessions instead of leaving them to hang or time out.** A proxied
  session to a revoked destination could hang until the workload's own
  timeout instead of dropping when the gateway was replaced; the
  replacement now gives the old gateway a bounded graceful stop before
  removing it, so the documented session drop is observable at the client.
  A stop failure never aborts the replace; exit codes, output and the
  container identity are unchanged. The replace path's forced removal
  without a stop dates to `0.8.0`.
- **The installer and packaging next-step hints now spell the account
  placeholder `ACCOUNT`.** The installed-kit hint, the `.deb` postinst
  hint, and the tarball `README.txt` now print
  `egresslock-setup init ACCOUNT --init-conf --enable`, and
  `uninstall-kit.sh`'s verify-timer warning now prints
  `egresslock-verify@ACCOUNT.timer`, matching `egresslock-setup`'s help
  and the docs. The placeholder has read this way since `0.12.0` (the
  tarball hint since `0.14.0`).
- **The `drop-unauthorized` success line now states its scope.** The
  recovery verb's completion line and the two revocation docs now say
  the check covers the connections the run could observe, rather than
  implying completeness beyond what the kernel's confirmed conntrack
  rows can show. The verb and the line both came in with the Rust
  engine in `0.14.0`.
- **The shipped docs link to files that are actually deployed.** The
  installed kit and the `.deb` carry `README.md`, `SECURITY.md`, and
  `LICENSE`; the `.deb`'s docs tree is `/usr/share/egresslock/docs/`
  (upgrades from earlier `.deb` releases migrate automatically); the
  `.deb` ships the `agent-container-example` recipe directory; and
  references to checkout-only files (`CHANGELOG.md`,
  `packaging/README.md`) are plain text. The `doc/docs` layout and the
  missing shipped files date to `0.12.0`.
- **Two failure messages are more precise.** When a policy install could
  not be confirmed (the installed rules could not be read back, or did
  not match), `ensure`/`disallow` no longer claim new firewall rules were
  applied; and when a `disallow` rewrite could not be put back, the
  message names the file that keeps the previous allowlist
  (`<allowlist>.egresslock-disallow-backup.*`). Both messages have read
  this way since the Rust engine in `0.14.0`.
- **A symbolic link at a PATH-wrapper destination is refused, not written
  through or deleted.** If `/usr/local/bin/egresslock` or
  `/usr/local/sbin/egresslock-setup` is a symlink, `install-kit.sh` now
  refuses the run (rc 1) and `uninstall-kit.sh` names the link and keeps
  it while the rest of the uninstall proceeds. The link and the file it
  points to are left untouched. The write-through has been possible since
  `0.1.0`.
- **A mistyped `uninstall-kit.sh --prefix` refuses before stopping timers
  or removing templates when another kit is live.** When the prefix is not a
  real kit (nonexistent or a non-kit directory) and the host verify service
  template (`/etc/systemd/system/egresslock-verify@.service`, or the `.deb`
  package's `/usr/lib/systemd/system/egresslock-verify@.service` on a
  `.deb`-only host) names another valid live installation (a prefix kit or
  the `.deb` under `/usr/lib/egresslock`), `uninstall-kit.sh` now exits
  rc 1 before stopping any timer or removing either template, naming the
  live prefix and the command to remove it instead (or `apt remove
  egresslock` / `dpkg -r egresslock` for a `.deb`). If the host verify
  service template exists but cannot be read, the run also fails
  closed with rc 1 before touching systemd or either template, naming the
  unreadable path and asking for `chmod 644` before re-running. A non-kit
  directory with no live target still keeps and names the two templates, so
  a typo cannot stop every account's drift timer for good; genuine stale
  templates whose kit is already gone are still removed. The unconditional
  template removal dates to `0.1.0`.
- **A refused `install-kit.sh` run writes no kit files.** The
  channel-conflict checks (installed `.deb`, deb-libdir marker, foreign
  `/usr/bin/egresslock`, another prefix's PATH wrapper) now run before
  the prefix is created or copied, so an rc-1 refusal leaves `--prefix`
  as it found it. The guard order dates to `0.1.0`.
- **`ensure` names an interrupted run's containers and pin-state
  window instead of dying silently.** A `SIGINT`/`SIGTERM`/`SIGHUP`/
  `SIGQUIT` during `ensure` now writes one line per container this run
  started or replaced, and — after the nft swap but before the `.pins`
  commit — a `state: not probed` pin line, then dies by the signal
  (`128 + signal`) without removing anything. The next plain `ensure`
  converges over the interrupted state (containers reused/replaced,
  pin record rewritten, stale stages swept); `SIGKILL` still prints
  nothing and leaves the same recoverable shape. The Rust engine has
  handled these signals since `0.14.0` without naming the state.
- **An interrupted run unwinds on every signal the frozen engine
  unwound on, not just four.** `ensure`, `allow`, and `disallow` now
  install the cleanup handler for the catchable-fatal signals an `EXIT`
  trap covers: `SIGHUP`/`SIGINT`/`SIGQUIT`/`SIGTERM` always (except an
  inherited ignore), and
  `SIGILL`/`SIGTRAP`/`SIGABRT`/`SIGBUS`/`SIGFPE`/`SIGSEGV`/`SIGUSR1`/
  `SIGUSR2`/`SIGPIPE`/`SIGALRM`/`SIGXCPU`/`SIGXFSZ`/`SIGVTALRM`/`SIGSYS`
  only when the signal is not ignored and carries no foreign handler —
  so a wrapper's own handler is never stolen. `SIGKILL`, job-control
  stops, and `SIGSTKFLT`/`SIGPROF`/`SIGIO`/`SIGPWR` do not run cleanup.
  `SIGPIPE` and `SIGXFSZ` stay ignored by design (a normal
  `EPIPE`/`EFBIG` error path, not a cleanup-then-death). The covered set
  is listed in [file-locations.md](docs/reference/file-locations.md).
  The four-signal handler set shipped in `0.14.0`.
- **`verify` names an unreadable firewall-chain read instead of
  reporting a policy diff.** When `nft list chain` cannot answer (a
  spawn failure or any nonzero exit other than the kernel's
  "No such file or directory"), `verify` now exits 1 with the named
  `cannot probe the nft policy …` refusal instead of a
  chain-mismatch diff. Probe refusals on a spawn failure now carry
  the runtime's error detail (`ensure`, `verify`, and the pin-state
  disclosure). The blind chain read dates to the Rust engine in
  `0.14.0`.
- **`verify --ensured` and named `verify` fail closed when `podman ps`
  cannot list running containers.** A container-runtime failure was
  previously read as "no anchors running": `verify --ensured` exited 0
  silently and a named `verify` skipped the anchor-hardening check.
  Both now exit 1 with a named `cannot list running Podman containers`
  refusal carrying the runtime error detail; a healthy empty listing
  still exits 0 silently in `--ensured` mode. The silent skip predates
  the Rust engine (`0.14.0`).
- **Failure-path recovery hints now name the account on every
  remaining surface.** The residual runtime warnings from `ensure`
  (chain-probe, install, pending-revocation clear) and `verify`
  (hard probe, bridge pair) print their recovery command as
  `as <account>: egresslock …`, so a hint copied from a journal or an
  admin shell runs as printed. `ensure` also restores the
  `started anchor <name>` line when a started anchor then fails its
  hardening check — matching the frozen engine's order. The unscoped
  hints date to the Rust engine in `0.14.0`.
- **A quoted-empty extra argument on `network` is rejected.** `egresslock
  network PROFILE ""` now fails with `Error: network takes no extra
  arguments.` plus the usage line (rc 2) before any config is read,
  matching `verify`/`rules`/`list`/`teardown`. The Rust engine accepted
  the stray empty token from `0.14.0` (the frozen Bash engine accepted
  it too).
- **`egresslock ensure`, `allow`, and `disallow` no longer skip
  re-enforcement or recovery if stdout or stderr closes** (e.g.
  `BrokenPipe` when piping a command into `grep -q` or `head`, or on a
  disconnected terminal). `ensure` no longer rolls back already-verified
  anchor and gateway containers, `allow` and `disallow` (proxy and
  direct) still run the re-ensure that converges the live policy after
  a config rewrite, proxy `disallow` still removes its previous
  allowlist backup after a converged revocation, and a direct-lane
  failure still runs its pending-record and config-restore unwind.
  Output-write failures still report rc 1. The `ensure` behavior dates
  to the Rust engine in `0.14.0`.
- **`disallow --direct` keeps its revocation tracking and restore
  disclosure honest when the parent-directory `fsync` fails.** A
  directory-fsync failure after the pending-record or config rename now
  keeps the landed mutation tracked (the preimage restore runs, or
  `.revoke-pending` is retained fail-closed), and a preimage restore
  whose own directory fsync fails is disclosed as restored with
  uncertain durability instead of "config line removed". The direct
  lane previously lost that tracking on a directory-fsync failure; the
  directory-fsync path dates to the Rust engine in `0.14.0`.

### Docs

- **The `egresslock-setup` help says how `import` commits the profile
  pair.** `import` stages the pair and moves it into place conf-last;
  a differing or torn destination pair needs `--force`. Full commit and
  recovery detail: [torn-conf-pair.md](docs/troubleshooting/torn-conf-pair.md).

- **The teardown reference matches what `teardown` reports.**
  [uninstall.md](docs/setup/uninstall.md) names
  `kept egresslock-<name> (in use)`, the chain-removal note for a
  `teardown all --yes` / `teardown NAME` re-run, and
  `kept network <name> (in use)` for the `--orphans` sweep.
  [policy-reference.md](docs/reference/policy-reference.md) scopes the
  survivors: a failed container removal does not keep the shared table;
  an unreadable network or nft listing, a failed table delete, or a
  failed chain delete does, and a reported keep names its cause
  (`kept egresslock-<name> (in use)`, `note: could not list …`, or
  `note: could not remove nft chain …`). The shared table is removed
  only for the last profile when the network and firewall listings
  succeeded, no kit network remains, and the table delete succeeds.

- **Installing and upgrading are a source build.** No prebuilt
  `.deb` or `.tar.gz` is published with this release — build it from
  the checkout; its name is globbed, not pinned to a version.
  [install.md](docs/setup/install.md) carries the Ubuntu/Debian
  requirements (`curl`, `build-essential`, `git`, `musl-tools`, the
  upstream `rustup` installer, and the one-time
  `rustup target add "$(uname -m)-unknown-linux-musl"`), and
  [upgrade.md](docs/setup/upgrade.md) scopes its re-ensure warning to
  chains last ensured before `0.12.0`.
  [uninstall.md](docs/setup/uninstall.md) tells the `.deb` and prefix
  channels apart.

- **The threat model scopes the enforced surface to forwarded workload
  traffic on a profile bridge.** [threat-model.md](docs/reference/threat-model.md)
  says a process speaking from the host network namespace — a systemd
  daemon, the engine itself, or the account's own shell — is never
  forwarded and is outside the promise, and that `proxy-env` is a
  convenience generator, not a trust boundary.
  [operator-obligations.md](docs/reference/operator-obligations.md)
  carries the matching obligation to confirm which processes run in the
  host netns.

- **The netns root-leak symptom is scoped to podman 4.x.**
  [netns-inspection.md](docs/troubleshooting/netns-inspection.md):
  root-owned files under `/run/user/<uid>/netns/` are a leak signature
  only on podman 4.x; on podman 5.x that directory holds per-container
  namespaces by design and the shared netns lives under the runroot.

- **The documented lock file and wait clamp match the engine.**
  [file-locations.md](docs/reference/file-locations.md): the engine
  lock file is opened `0600` (the umask can only narrow it, never widen
  it), and a run as root for an account normalizes an existing file to
  `0600`. [scripts-and-environment.md](docs/reference/scripts-and-environment.md)
  and `egresslock help env` state `EGRESSLOCK_LOCK_WAIT`'s one-year
  clamp: values above one year are clamped to one year. The same
  reference's stage-directory row names the state each cleanup warning
  can prove.

- **The gateway image reference states the base-pin policy.**
  [gateway-image.md](docs/reference/gateway-image.md): the base pin
  advances only with kit releases, and `egresslock doctor` reports
  whether the built image predates the security rebuild floor.

## 0.14.0 - 2026-12-04

> **Fresh Rust rewrite (`v0.14.0` MVP):** `v0.14.0` replaces the legacy
> ~18,000-line Bash scripts (`egresslock`, `egresslock-setup`,
> `egresslock-verify`, `egresslock-start`) with a single zero-dependency
> static `musl` Rust multicall binary (`amd64` / `arm64`). Core
> fail-closed enforcement invariants, CLI contracts, and the QEMU VM +
> adversarial test batteries pass against the Rust engine, **but this
> rewrite is brand new — edge-case bugs may exist, and significant
> internal refactoring or module rewrites are expected in upcoming
> `0.15+` releases.** Test in staging before production cutover and
> report any security discrepancy privately via [SECURITY.md](SECURITY.md).
>
> **Goal 1 trust-boundary changes:** the engine, setup, verify, and start
> entry points no longer depend on runtime `bash`, `awk`, `grep`, `sed`,
> `flock`, or `coreutils`, nor on an external `unshare(1)` binary; the
> Rust workspace adds zero external crates; engine locks use `O_CLOEXEC`
> guards; and staging uses private directories with atomic `fsync`.
>
> **Upgrading from `0.12.0`:** `0.13.0` was an internal-only final Bash
> baseline, first published here in `0.14.0`. Its action items (rebuild
> the gateway and `egl-base` images for the zlib security fix) and this
> release's architecture-specific `.deb` change both apply — read the
> `0.13.0` section below before upgrading.

### Changed

- **The engine, setup, verify, and start entry points are now one static
  `musl` Rust binary; the legacy Bash scripts are removed from the source
  tree.** `egresslock`, `egresslock-setup`, `egresslock-verify`, and
  `egresslock-start` still work exactly as commands — installers deploy
  the single binary plus relative applet symlinks — but a checkout no
  longer carries `./egresslock*` shell scripts (the permanent private
  reference is the `v0.13.0-bash-final` tag). Runtime `bash` is no longer
  required by any entry point.
- **The `.deb` and tarball are now per-architecture and carry the static
  `musl` engine instead of the Bash scripts.** The package is named
  `egresslock_<version>_amd64.deb` or `egresslock_<version>_arm64.deb`
  (the old `_all.deb` name is retired), declares `Architecture:
  amd64`/`arm64`, and no longer depends on `bash`. Install the file for
  the host's architecture:
  ```sh
  sudo dpkg -i "./packaging/egresslock_<VERSION>_$(dpkg --print-architecture).deb"
  ```
  Tarballs carry `bin/amd64/egresslock` and/or `bin/arm64/egresslock`;
  `install-kit.sh` deploys one static binary plus the
  `egresslock-{start,verify,setup}` symlinks, so target hosts need no
  Rust toolchain. No action is required beyond upgrading, unless a
  script hard-codes the old `_all.deb` name — use the arch-named file
  instead.

### Fixed

- **`ensure` no longer reads a failed pre-install `nft list chain` probe
  as "the chain does not exist".** A transient `nft`/netlink or spawn
  failure during that probe used to omit the `flush chain` line from the
  atomic install batch, so the new rules were appended to the chain that
  was still there — and a zero-`allow-host` profile reported success
  without the accept-count readback that catches a doubled chain. Absence
  now requires the kernel's `No such file or directory` answer; any other
  probe failure refuses with a named `cannot probe the nft chain …` line
  before `nft -f -` runs. Re-run `ensure` once pasta/podman answers the
  probe.

## 0.13.0 - 2026-11-29 (internal final Bash baseline; first published in 0.14.0)

> **Action required:**
>
> 1. **Rebuild the gateway image to pick up Debian's zlib security
>    fix (Debian DSA-6613-1: CVE-2026-27171, CVE-2026-85091).** The
>    gateway image is built from a digest-pinned Debian base that
>    carries `zlib1g`, and a rebuild does not update a package frozen
>    in that base. This release moves the pin to the 2026-11-23 image
>    carrying trixie-security's `1:1.3.dfsg+really1.3.1-1+deb13u1`; a
>    plain rebuild takes it, and a rebuild before this release does
>    not. The affected zlib functions are not on the gateway's request
>    path, so this is not an emergency. As each workload account (not
>    root; the image is per-account), rebuild once and replace every
>    gateway profile in it:
>    ```sh
>    egresslock build-gateway && egresslock ensure --replace-gateway <profile>
>    ```
>    If `build-gateway` reports `already built from deployed pin …`, the
>    image already carries the fix; no rebuild is needed. Each replace
>    drops that profile's proxied sessions while the new gateway starts;
>    until then running gateways keep the image they were built from,
>    and `egresslock doctor` shows `stale: base pin moved` for that
>    profile. Steps and pitfalls:
>    [The gateway image](docs/reference/gateway-image.md#rebuild-and-replace-the-gateway).
> 2. **If you use the `egl-base` example image, rebuild it to pick up
>    the same zlib1g fix.** It shares the gateway's base pin, so a plain
>    rebuild takes `zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1`:
>    ```sh
>    /usr/share/egresslock/examples/egl-base/build-egl-base
>    ```
>    If it reports `already built from deployed pin …`, the image
>    already carries the fix. Background: [the egl-base example
>    image](examples/egl-base/README.md).

### Security

- **Gateway and egl-base base refreshed for zlib DSA-6613-1.** The
  pinned `debian:13-slim` digest now carries
  `zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1`, fixing CVE-2026-27171
  and CVE-2026-85091. The gateway's request path does
  not call the affected zlib write/combine functions, so the exposure
  was hygiene rather than a fail-closed gap; the fix arrives with the
  image rebuild from the new pin — see action-required item 1. The
  `egl-base` example shares the pin (item 2). The move also carries
  the base's current `libssl3t64`/`openssl-provider-legacy`
  `3.5.9-1~deb13u1`, `libc6` `2.41-12+deb13u5` and `base-files`
  `13.8+deb13u8`.

### Fixed

- **Fixed `ensure` failing on hosts where SELinux denies nft the open of
  the generated `/tmp` policy file (observed on Fedora 45 with SELinux
  enforcing).** The install used to run `nft -f <temp file>`; the
  Fedora `iptables_t` domain may read that file but not open it, so
  `ensure` stopped with `Could not open file
  "/tmp/egresslock-policy.….nft": Permission denied`, then
  `nft policy install failed for profile '…' (fail closed)`. The policy
  is now fed to `nft -f -` on standard input, so nft never opens the
  file and `ensure` works under enforcing. Re-run
  `egresslock ensure <profile>` after upgrading; no other action is
  needed.
- **Fixed `egresslock-setup apparmor check` reporting `CHECK UNKNOWN`
  (exit 1) on hosts whose kernel has no AppArmor module (Fedora/RHEL)
  or has AppArmor switched off, while `apparmor add` skipped the same
  hosts at exit 0.** The check now states the fact — `AppArmor: not
  installed (no AppArmor in this kernel)` or `AppArmor: installed, but
  not enabled` — names the same reason in the `pasta amendment:`
  verdict and the `podman label:` row, and ends
  `Summary: CHECK OK (AppArmor patch not needed)` at exit 0. The
  `AppArmor:` probe reads the kernel module, not securityfs, so
  `CHECK UNKNOWN` stays reserved for an AppArmor that is present with
  its policy listing unreadable (still exit 1). No action is required;
  re-run the check after upgrading.
- **Fixed an issue with podman 4.9 hosts (e.g. Ubuntu 24.04 with
  slirp4netns) where the account lock file got stuck and egresslock
  commands failed with "another egresslock command is running" even
  though none was running.** After the first `ensure` or a `teardown`,
  the Podman network helper started by it outlived the engine and
  kept holding `~/.local/state/egresslock/engine.lock`, so every later
  command waited 30 s and failed. The fix stops every helper from
  keeping the lock (`slirp4netns` on podman 4, `pasta` on podman 5).
  A normal host needs no action. A host already stuck by a helper
  started before this upgrade is not cleared by upgrading alone:
  reboot once, or — with no egresslock command running — remove
  `~/.local/state/egresslock/engine.lock` once, then re-run.
- **Fixed `egresslock-setup apparmor check` reporting `CHECK FAILED
  (AppArmor patch incomplete)` (exit 1) on hosts that need no
  amendment — most commonly Ubuntu 24.04 with podman 4.9 and
  slirp4netns.** On those hosts the old check ended with a
  `CHECK FAILED` summary and exit code 1 even though every detail line
  was correct, so install step 3's `Summary:` grep read a healthy host
  as broken. It now ends `Summary: CHECK OK (AppArmor patch not
  needed)` with exit code 0; the detail lines are unchanged. No action
  is required — re-run the check after upgrading and it reports
  `CHECK OK`.
- **Fixed `egresslock doctor` claiming `network_backend: pasta` on
  hosts where pasta is installed but not used — for example Ubuntu
  24.04 with podman 4.9, where slirp4netns is the network helper.**
  The old row reported a backend based only on which helper binary was
  present, so a host could read "the backend is pasta" while its
  shared namespace was slirp4netns. The row is now named for what it
  measures: `rootless_network_helpers: pasta, slirp4netns` (one name,
  or `none found`), and it never names the active helper. Advisory
  only — exit codes are unchanged and no action is required.
- **`teardown --orphans` now names the shared firewall table it keeps
  when a kit container could not be removed.** The sweep prints one
  `kept nft table inet egresslock (container … could not be removed; …)`
  line with the manual `podman rm -f` and the re-run, beside the
  existing removal note. Exit codes are unchanged, and normal use needs
  no action.
- **Fixed a stray `awk: ... warning: regexp escape sequence ...` line
  printed by `ensure` and `verify` — on hosts whose `awk` is gawk (for
  example Ubuntu 24.04).** On those hosts every policy command printed
  a gawk warning before the real output, and the same line appeared in
  the verify timer's journal — noise that made a healthy engine look
  broken. The parser now writes the quote unescaped, which behaves
  identically on every awk; output and exit codes are otherwise
  unchanged, and no action is required.

### Docs

- **The CI-runner recipe covers the runner-specific controls.**
  [ci-runner.md](examples/recipes/ci-runner.md) now shows
  `container.docker_host: "-"` (no container runtime mounted into a
  job), a job-only proxy env generated at service start and named by
  the runner config's `env_file`, the runner-config home for the
  hardening flags, `valid_volumes: []`, a complete systemd unit, the
  JVM/Gradle proxy exception, the multi-instance pattern, and the
  registration boundary. It is one copy-paste happy path with expected
  output after each command and complete example files for the profile
  pair, runner config and unit. No action is required.
- **Install step 3's AppArmor check acts on the `Summary:` line.**
  [install.md](docs/setup/install.md) now greps
  `pasta amendment|Summary` and treats `Summary: CHECK OK (AppArmor
  patch not needed)` as the healthy result; the `pasta amendment:` line
  gives the reason (`pasta not enforced` or `podman unlabeled`). The
  old "Summary says incomplete" exception block is gone: a host that
  needs no amendment ends `CHECK OK`. No action is required.
- **The first-run AppArmor check now runs as root.**
  [first-run-checks.md](docs/quickstart/first-run-checks.md) shows
  `sudo egresslock-setup apparmor check`; an unprivileged run reports
  `CHECK UNKNOWN` where the kernel policy listing is root-only. No
  action is required.
- **The `egresslock-setup apparmor check` help and reference table say
  the check needs root for the full verdict.** Both describe it as
  read-only and safe to run unprivileged, but where the kernel AppArmor
  policy listing is root-only, an unprivileged run reports `CHECK
  UNKNOWN` (exit code 1). No action is required.
- **Root's one-time `apparmor add` is scoped to the amendment line.**
  [who-runs-what.md](docs/reference/who-runs-what.md) says to apply it
  only when the check reports `pasta amendment: required on this
  host`; the `Summary:` now agrees with that line. No action is
  required.
- **The [netns-inspection](docs/troubleshooting/netns-inspection.md)
  page locates the shared rootless netns by podman version.** On
  podman 4.x it is the `rootless-netns-<hash>` file under
  `/run/user/<uid>/netns/`; on podman 5.x those entries are
  per-container namespaces and the shared netns lives under the
  runroot (`<runRoot>/networks/rootless-netns/rootless-netns`, the
  path the holder's `--netns` argument names). The inspection command
  itself is unchanged: `podman unshare --rootless-netns`, as the
  account. No action is required.
- **The [pasta/AppArmor matrix](docs/troubleshooting/pasta-apparmor.md)
  now carries a dated, pre-fix live note for Ubuntu 24.04.** The note
  records that noble ships no pasta profile, needs no amendment, and
  passes the rootless-netns probe; current releases end `CHECK OK
  (AppArmor patch not needed)` on that shape. No action is required.
- **The [uninstall](docs/setup/uninstall.md) page's expected output
  matches the current commands.** `teardown` prints
  `removed egresslock-<profile>`, a `not present nft chain …` line is
  a clean result, and `dpkg -l` shows status `rc` after removal. No
  action is required.

## 0.12.0 - 2026-11-23

> **Action required:**
>
> 1. **Run `egresslock ensure all` in every account — verify fails
>    until you do.** From your own shell, as each account:
>
>    ```sh
>    sudo -iu ACCOUNT -- egresslock ensure all
>    ```
>
>    * Before the re-ensure, every verify — `verify --ensured`,
>      `verify all`, and the verify timer — fails with `verify: policy
>      chain p_PROFILE does not match the expected ruleset (…)` until
>      you re-ensure. The failure is expected on this upgrade: the
>      expected ruleset now includes the direct-path denial record
>      behind `denied PROFILE --direct` (New features, below), and a
>      chain ensured by the previous release does not. It does not
>      affect running workloads and is not a sign of tampering or a
>      security problem; fail-closed enforcement is unchanged — the
>      live chain still drops everything the previous release dropped.
>      The chain change is one added record rule, `ip saddr CIDR
>      ip protocol tcp update @d_PROFILE { ip daddr . tcp dport }
>      counter`, inserted immediately before the existing `ip saddr
>      CIDR counter drop` (the `@d_PROFILE` set it records into is
>      declared outside the chain, so the diff shows only the rule).
>      Example of that failure message, as it prints before the
>      re-ensure (the `7d6` hunk header varies with the profile's rule
>      count):
>
>      > verify: policy chain p_PROFILE does not match the expected ruleset (the live chain is not what this engine would install now — often after an upgrade or a conf change) — run as ACCOUNT: egresslock ensure PROFILE\
>      > details: ruleset diff — "<" is the expected ruleset, ">" is the live one\
>      > 7d6\
>      > < ip saddr CIDR ip protocol tcp update @d_PROFILE { ip daddr . tcp dport } counter
> 2. **Likely no action is needed. Only if you checkpoint workloads in
>    your own rootful Podman: launch them with `--cap-drop=all
>    --security-opt=no-new-privileges` before checkpointing, and
>    recreate a container that is already running unhardened.** A
>    restored checkpoint keeps the capabilities and `NoNewPrivs` it
>    recorded: the pair on `podman run` with a checkpoint image — or on
>    `podman container restore` — is silently discarded (CVE-2026-94603
>    class).
>    Details:
>    [container hardening baseline](docs/reference/container-hardening.md),
>    [threat model](docs/reference/threat-model.md).
> 3. **If you scripted against the emitted help or error text, update
>    the placeholder words.** Only text parsers are affected: help
>    pages, `usage:`, `Error:`, `note:`, and `fix:` lines now spell
>    placeholders as uppercase words (`PROFILE`, `HOST:PORT`, `CIDR`,
>    …) and join alternates with `or` (`teardown PROFILE, all
>    [--yes], or --orphans`); commands, flags, exit codes, and the
>    argument grammar are unchanged.
> 4. **Likely no action is needed. Only if your runner account is
>    named `all`: rename the OS account before running setup again.**
>    `all` is now reserved as an account name in setup commands, so
>    `init`, `import`, and `doctor` refuse it with exit 2 before reading
>    the account or writing anything; the engine still runs with the
>    account, and only setup refuses it. The safe order — stop the old
>    timer and linger first, rename the user and its primary group, then
>    re-run setup and re-ensure the profiles — is in [The account name
>    'all' is
>    reserved](docs/reference/scripts-and-environment.md#the-account-name-all-is-reserved).
> 5. **Likely no action is needed. Only if you hand-added a `no-proxy`
>    line to a conf: delete it.** The tool never wrote the line; a
>    leftover line is rejected at load (exit 2, naming the line and the
>    fix), and `proxy-env` supplies the value from the direct pins.
>
> **Important but no action required:**
>
> 1. **CLI change: `teardown --runtime` was replaced by `teardown all`
>    then `teardown --orphans`.** `teardown all` takes down every
>    profile's containers and network, then `teardown --orphans`
>    sweeps what no conf owns; the old flag exits 2 naming its
>    successors.
>
>    > egresslock teardown all\
>    > egresslock teardown --orphans
>
> 2. **CLI change: setup verbs now take the account positionally.**
>    Existing scripts keep working — `--account` remains a hidden
>    legacy alias — but the alias may be removed in a future release,
>    so write new scripts positionally (`init ACCOUNT`, `import
>    ACCOUNT`, `doctor [ACCOUNT]`).
>
>    > #still works:\
>    > egresslock-setup init --account ACCOUNT
>
>    > #new:\
>    > egresslock-setup init ACCOUNT
>
> 3. **CLI change: `egresslock-setup init` no longer accepts `--conf`.**
>    The flag was a one-release silent alias of `--from`. A script that
>    passes `--conf` exits 2 before any account write and names the
>    replacements; a conf path was never required for init (the
>    [install docs](docs/setup/install.md) carry the modes).

### New features

- **New `egresslock ensure all` and `egresslock verify all` — each
  covers every profile in the account.**
  `egresslock ensure all [--yes]` ensures every profile named by a
  `<profile>.conf` in the account confdir, in conf-file order, and
  stops at the first failure (there is no rollback; a retry converges
  the rest). More than one profile requires `--yes` (after `all`) or a
  terminal confirmation, and a non-terminal run without `--yes`
  refuses with exit 1 and changes nothing; a single profile runs
  without a prompt.
  `egresslock verify all` checks every profile, continues after
  per-profile failures, and ends in one tally; a profile that was
  never ensured is a named failure, not a skip. `verify --ensured` is
  unchanged — it verifies the profiles whose anchor is running — and
  the timer is unchanged.

  > egresslock ensure all\
  > egresslock verify all

- **New `egresslock denied PROFILE --direct` view — lists recent
  direct-path TCP denials.** The direct lane previously left no
  operator-readable
  record; the profile's terminal IPv4 forward drop now records each
  `IP:port` destination into a bounded in-kernel set (16384 entries,
  24h idle expiry), and `denied --direct` prints the members sorted,
  one `IP:PORT` per line:

  > egresslock denied PROFILE --direct

  Both `denied` views now
  print the same one-line caveat on **stderr before** the entries (the
  view covers one lane; a short or empty list is not proof), and a full
  direct record warns that later denials were dropped but are not
  listed. `egresslock help denied` and the docs carry the bulleted
  per-lane limitations, including that other protocols are not
  permitted for workload egress (DNS `:53` to the bridge gateway
  excepted), so UDP/ICMP are dropped rather than merely unlisted, and
  that IPv4 literals need a direct pin or `NO_PROXY`. An
  empty record prints the shared caveat and the empty-list sentence on
  **stderr** with empty stdout (so a paste loop cannot feed prose to
  `allow`); a missing record names `egresslock ensure PROFILE`, and a
  failed read names the rootless netns read. The list is destinations
  only — not hostnames or container identities — and covers terminal
  TCP drops only, so a short or empty list is not proof that nothing
  else was denied. Gateway `denied` entries, `--all`/`--days` (proxy
  log only), and fail-closed enforcement are otherwise unchanged.
- **`ensure` now points at the operator-obligations checklist.** After
  a successful explicit `ensure`, one `note:` line on stderr names the
  operator obligations checklist with its installed path and says that
  egresslock protects the policy, not the workload's launch settings.
  It is a
  standing pointer, not a launch-time check: `verify`,
  `allow`/`disallow`'s internal re-ensures, and the 15-minute timer
  stay silent; `egresslock-start` inherits the line because it invokes
  `ensure`.
- **`doctor` now reports three advisory groups.** A `podman_cve:` line
  follows the existing `podman:` row for each known-vulnerable
  advisory that matches a parseable Podman version — one line per
  matching advisory, now CVE-2026-94603 and CVE-2026-111361.
  Prefer Podman 5.8.10 / 6.2.0 (or a distro backport) for digest-pinned
  pulls — the threat model's Podman floor.
  A `workloads:` section, printed only with `egresslock doctor
  --workloads`, lists running non-kit containers in the
  invoking account that are attached to a profile network, the host
  network, or another container's network namespace and reports the
  launch obligations it can see (network mode, dual-homing, exposure
  binds, capabilities, no-new-privileges). An unreadable list, inspect,
  or status read prints
  `UNKNOWN` rather than a clean or skipped result. No section prints
  at zero candidates on the flagged path, the section is advisory only
  (not a check of your next launch), and bare doctor prints a
  `workloads:` pointer line instead of scanning running containers.
  A `conf:` row appears for each leftover retired `rule gateway-only`
  line in the account's conf files: the directive is ignored at load
  and has no effect, and the row names the file and the line — ignore
  it or delete it; no `ensure` is needed. No advisory changes the exit
  code.
- **`doctor` now reports a running gateway on a different image.**
  After the `gateway image:` block, a `running gateway:` line names
  each profile whose running gateway container image ID differs from
  the tagged image's ID, with a replace-only remedy (or rebuild first
  when the image row printed `stale:`/`rebuild:`). It is silent when
  no gateway runs, every ID matches, or the tagged image is absent,
  and prints `running gateway: UNKNOWN — …` when the comparison
  cannot be read. Advisory only: the read-only row never changes the
  exit code and never builds, replaces, or starts anything.

### Changed

- **Setup verbs now take the account positionally: `init ACCOUNT`,
  `import ACCOUNT`, and `doctor [ACCOUNT]`.** The account is the verb's
  main operand, so help, emitted fix/check lines, packaging next steps,
  and the docs now spell it positionally; the operand may appear before
  or after the flags (`init ACCOUNT --enable` and `init --enable
  ACCOUNT` both work). `--account` remains a hidden legacy alias:
  existing scripts keep working, the same value in both forms is
  accepted, and two different values (or a second positional) exit 2
  before any account is read. Bare `doctor` is still the host slice;
  an account operand adds the account slice. `all` is reserved as an
  account name on every setup path and refused with exit 2 at the same
  point; the check is case-sensitive, so `ALL` is unaffected, and the
  engine still runs with an account named `all` (action item 4). No
  action is required for the new spelling.

- **Stopping the per-account verify timer now also stops a verify run
  that is already in progress.** `systemctl disable --now
  egresslock-verify@<account>.timer` propagates the stop to that
  account's verify oneshot, and the uninstall steps stop the timer
  before the teardown step, so a verify no longer runs while the
  runtime is being removed. No action is required for an existing
  install.

- **Teardown now has one profile-scope grammar: `all` means every
  profile, named teardown works without its conf, and `--runtime` is
  replaced by `--orphans`.** `egresslock teardown all` selects every
  `<profile>.conf` in the account confdir (by file name only — the
  contents are never read, so a malformed conf cannot block an urgent
  stop), prints `teardown all: N profiles: …`, and, when more than one
  profile resolves, requires `--yes` or a terminal `y`; a non-terminal
  run without `--yes` refuses with exit 1 and removes nothing, while a
  single profile runs without a prompt. Zero configs is exit 2 with a
  pointer at `--orphans`; a legacy `all.conf` still refuses.
  `egresslock teardown <profile>` derives its object names from the
  token and no longer needs the conf, so a profile can be torn down
  after its files are archived; a well-formed unknown name is an
  idempotent exit-0 no-op. `egresslock teardown --orphans` replaces
  `--runtime`: it removes kit-named containers, networks, and
  `p_<profile>` chains that no remaining `<profile>.conf` owns, keeps
  live profiles silent (a legacy `all.conf` or an unreadable conf is
  kept and named, never swept), and deletes `inet egresslock` only
  when no config remains and no kit network or chain is left. A failed
  or timed-out listing
  prints `incomplete teardown` (named/`all`) or `incomplete sweep`
  (`--orphans`) and exits 1 instead of claiming `not present` or
  `no kit leftovers`. A config directory that exists but cannot be
  listed is a named refusal (`teardown all` exit 2, `--orphans` exit
  1) with nothing removed. `teardown --runtime` exits 2 for one release and
  names its two successors; uninstall becomes `teardown all --yes`
  then `teardown --orphans`. Kept objects and failed removals remain
  exit-0 disclosures with their existing notes. The scripted
  replacement is the first item under Important but no action required.
- **`v6deny` is now a reserved profile name; only an install that
  already has a profile named `v6deny` is affected.** Such a profile
  `v6deny` derives the shared IPv6-deny chain `p_v6deny`, so it could
  install into, verify against, or tear down the chain every profile
  shares. `egresslock init v6deny`, the named commands, the config
  loader, and `egresslock-setup doctor --profile v6deny` now exit 2
  with a named `reserved` error before a conf is read or a file is
  written; `egresslock-setup import` refuses such a source with exit
  1; `teardown v6deny` exits 2. A pre-existing `v6deny.conf` fails to
  load until renamed: rename the conf, allowlist, and `profile` line
  to a valid name, then `ensure` it, and sweep any old
  `egresslock-v6deny` runtime objects with `teardown --orphans` once
  no conf owns them. `main` and every other
  `[a-z0-9][a-z0-9-]*` name are unchanged. See
  [Reserved profile name](docs/reference/policy-reference.md#reserved-profile-name).
- **The engine and `egresslock-verify` now name the installed copy of
  the docs page — the prefix's `docs/`, or
  `/usr/share/egresslock/docs/` in the `.deb` — instead of a
  repo-relative `docs/` path.** The engine and
  `egresslock-verify` resolve one docs base on the host and print
  `<page title>: <absolute path>` only when that page exists; with no
  docs tree the line keeps the title and prints no path. A prefix
  install now ships the docs tree (regular `.md` pages, no `tickets/`
  or `BOARD.md`), so a pointer still resolves after the checkout or
  tarball is removed, and the `.deb` exposes the same `docs/` path as a
  relative symlink beside its documented `doc/docs/` tree. No action is
  required; `dpkg -L` gains only the alias.
- **Kit install/uninstall, `--init-conf`, and the deb builder now refuse
  a directory swapped in after their checks instead of acting on it.**
  `install-kit.sh`/`uninstall-kit.sh` exit 1 with `refusing: --prefix
  changed while the kit checked it`; the deb builder exits 2 with
  `refusing: EGRESSLOCK_DEB_KEEP_STAGE changed while the staged tree was
  checked`. `egresslock-setup --init-conf` no longer replaces a starter
  file that appeared while it ran: a regular allowlist is left in place,
  and the success line says it was already present. No action is
  required; a normal run is unchanged.
- **The hand-edited `no-proxy` conf directive is removed; `NO_PROXY` is
  derived from the installed direct pins.** `proxy-env` now emits
  `localhost,127.0.0.1` plus every unique IPv4 direct pin, in conf
  order; a hostname pin stays out, and HTTP(S) by name belongs on the
  profile's Squid allowlist. The tool never wrote a `no-proxy` line into
  a config — it could only ever have been added by hand — so if you did
  not add it yourself, it cannot have arrived from an upgrade. A
  leftover `no-proxy` line is rejected at load (exit 2, naming the line
  and the fix): delete it; `proxy-env` supplies the value. For a conf
  that never carried the line, the six assignments, the `noproxy`
  token, `--out`, and the loopback-only value for a profile with no
  direct pins are byte-identical. The deletion is action item 5; no
  gateway or network is restarted.
- **`install-kit.sh` now checks every shipped kit file before copying
  and deploys the documented file modes.** A source tree missing any
  shipped core, `gateway/`, `apparmor/`, or `examples/` file (including
  every `examples/recipes/` and `examples/egl-base/` leaf) fails with
  the existing incomplete-kit-tree message and nothing is written; a
  complete checkout or release tarball is unchanged. Every leaf is now
  installed with `install -m`, so the documented 0644/0755 modes hold
  under a nonstandard umask (under the standard kit umask the deployed
  modes are unchanged). No action is required.
- **`rule gateway-only` is retired and no longer config-driven.**
  Every profile now emits the workload→gateway proxy accept from its
  required `gateway` line — the same accept the line used to request.
  Compiled chains are byte-identical for the canonical shape (`init`
  starters and the shipped examples: the line was first among the
  rules). A conf that still carries `rule gateway-only` loads
  unchanged and silently (the line is ignored and does not affect
  behavior); `egresslock doctor` reports each leftover line with a
  `conf:` row naming the file and the line — ignore it or delete it;
  no `ensure` is needed. `init` / the shipped examples no longer
  write it. **Action required: none** for a canonical conf — the line first
  among the rules, as `init` writes it (deleting it only clears the
  doctor row). A hand-edited conf (an `allow-host` line above the retired
  line, or a duplicated line) or a conf written without the line
  compiles differently, and `verify` names the expected-ruleset drift
  until one `ensure` (action item 1). No gateway or network is
  restarted by the conf change itself; the later `ensure` reloads the
  gateway in place when the reload can be confirmed, and restarts it —
  dropping that profile's proxied sessions — when it cannot.
- **A `.deb` install now refuses (exit 1) when a prefix kit is still
  installed at `/opt/egresslock`,** even when no `/etc` unit template
  shadows the deb's — the last co-install shape that completed
  warn-only. The remedy is `uninstall-kit.sh --prefix
  /opt/egresslock`, then `dpkg --configure egresslock`.
- **The engine now warns about unrecognized and retired `EGRESSLOCK_*`
  environment variables.** Every invocation scans the process
  environment before dispatch: a name the project does not read prints
  one stderr warning, and a retired name prints the retired warning
  (`EGRESSLOCK_CONF` since v0.10.0; `EGRESSLOCK_LEGACY_PREFIX`, removed
  in 0.9.0). Commands keep their current output and exit codes, and
  variable values are never read or echoed. **Action required: none** —
  unset a reported name to silence the warning.
- **`EGRESSLOCK_SHARE` is now a test-harness override like its
  siblings.** `egresslock-setup` and the engine's doctor ignore it and
  print the one warning naming `EGRESSLOCK_KIT_ALLOW_NON_ROOT=1`
  unless that flag is set; both hidden help pages mark the
  requirement.
- **The doctor's two `chmod` fix lines now `%q`-quote the policy-file
  path and the confdir,** so a path containing spaces stays one
  argument when the printed `fix:` line is pasted.
- **The `ensure` recovery hints this release reworked now name the
  account before the command, e.g. `run as ACCOUNT: egresslock ensure
  PROFILE`,** and the command ends its line, so a hint copied from a
  journal, screenshot, or admin shell runs as printed instead of
  dead-ending at the root refusal or failing with a bash syntax error.
  A two-command remedy puts each command on its own line, scoped the
  same way. No command, flag, exit code, fail-closed behavior, or
  policy change; no action is required.
- **Four refusal families now name the next action.** `proxy-env --out`
  refuses an unusable target with one cause-specific next step (the
  five texts that already named a move are unchanged); `ensure` and
  `init` name `podman network ls` after a failed network list; the
  engine (and the shipped `egl-base` example builder) names `ls /`
  when `/` cannot be entered (and says it is not a kit reinstall); and
  `egresslock-setup import` prints the staged sibling's `fix:` line for
  an in-place conf, allowlist, or torn pair, naming the in-place path
  and that nothing was changed. Exit codes, check order, and
  fail-closed side effects are unchanged; no action is required.

### Removed

- **The named verify mode is gone, and the per-account
  `~/.config/egresslock/unit.env` file is no longer created or read;
  the verify timer now checks profiles with a running anchor.**
  `egresslock-verify` always
  runs `egresslock verify --ensured`, which verifies every profile with
  a running anchor, using the `*.conf` files in the account's config
  directory (the same aggregate the engine uses).
  `egresslock-setup init` no longer writes `unit.env`
  and no longer accepts `--profile` (rc 2 with a pointer to
  `egresslock-setup doctor --profile`, the read-only inspection
  narrowing that stays); `egresslock-setup doctor` no longer reports a
  `unit.env` row. `egresslock-start` is unchanged and still requires
  `EGRESSLOCK_PROFILE` to choose the profile it ensures. Existing
  `unit.env` files are ignored by the timer and safe to delete. Named
  mode was never a default: `init` wrote `EGRESSLOCK_PROFILE` only when
  run with `--profile` — the default run kept the file in aggregate
  mode — so an account is affected only if someone chose named mode
  explicitly. An account that used named mode becomes aggregate on
  upgrade (a fully torn-down profile, a deleted conf, or a torn state
  no longer alarms the timer).
- **`egresslock-setup init` no longer accepts `--conf`.** The one-release
  silent alias of `--from` is retired: a leftover `init
  --conf PATH` (including the legacy verb-less `--account A --conf C`
  bundle) is refused with rc 2 before any account write and names both
  replacements, `init ACCOUNT --from PATH` or `import ACCOUNT --from PATH`
  (on a live host the account and engine checks still run first and can
  exit 1 instead).
  `init --conf ''` (an empty value) is refused too, instead of running
  a silent pathless init. `init --from`, `import`,
  and the `doctor --conf` display hint are unchanged; replace a
  leftover `init --conf` with `init --from`.

### Fixed

- **`verify` now fails closed when the nft ruleset listing cannot be
  trusted.** A rule or chain comment that contains text shaped like a
  table header or chain declaration can no longer hide another table's
  early forward hook, and a line break in a comment or table name can
  no longer re-attribute that hook to this kit's table. When the
  listing cannot be read, a table or chain header cannot be recognized,
  or a hook priority cannot be read, `verify` prints a named failure
  and exits 1 instead of passing silently. The existing foreign-hook
  warning and its wording are unchanged, and a listing that
  `nft list ruleset` renders normally still verifies green. No action
  is required.
- **`egresslock-verify`'s netns probe now has a real 5s bound when
  the runtime ignores TERM.** The wrapper copies the engine's
  `timeout -k 1 5` probe, so a TERM-immune
  `podman unshare --rootless-netns` is KILLed after a 1s grace instead
  of running until systemd's own start timeout — or forever on a
  manual run. The named `netns probe timed out after 5s` line is printed
  only when the probe reached the bound; the KILL outcome adds that the
  probe ignored TERM and was killed after the grace (exit 1 either way).
  A 124 or 137 that arrives before the bound is not a timeout — a probe's
  own 124, or an external SIGKILL (OOM kill, stray `kill -9`, runtime
  abort), keeps the generic broken-probe report with the real rc. The
  `-h` text and the verify-timer page now define the sweep's silent
  exit 0 as "no profile with a running anchor and nothing stale", not
  "nothing ensured": a stopped anchor with its policy chain still
  installed is skipped silently and is still enforcing. No action is
  required.
- **`verify --ensured` help, index, and usage now state the sweep's
  real scope: profiles with a running anchor.** A profile whose anchor
  is running is verified; one whose anchor is not running is skipped —
  both with no network object and with its policy still installed — and
  a network left without its policy is a named failure. The shipped
  docs and comments that repeated "every profile" say the same scope.
  No behavior, exit code, timer, or scan change.
- **`--direct` now refuses a symlinked profile conf instead of replacing
  the operator's link.** A symbolic link at `<profile>.conf` is named
  and left untouched before any rewrite, so `allow … --direct` and
  `disallow … --direct` no longer replace the link with a regular file
  while the file it points to keeps its old contents. The refusal writes
  no temporary file and no pending-revocation record; the automatic
  restore path refuses a link without flattening it too. A duplicate
  entry read through the link still prints `entry already present`, and
  a regular conf is rewritten as before. Edit the file the link points
  to by hand while no egresslock command is running, then
  `ensure PROFILE`. No action is required unless a refusal names your
  conf.
- **A failed log-rotation restore now reports the leftover generation,
  and the next rotation repairs it so the gateway log cap keeps
  working.** When the gateway log restore links
  `/var/log/squid/access.log.1` back and then cannot remove the extra
  name, the two paths are one file and the next rotation's move used to
  be refused forever — the log then grew past
  `EGRESSLOCK_GW_LOG_MAX_BYTES` with no operator-actionable line. The
  run now says the two paths are the same file; the next over-cap
  rotation removes the proven duplicate (`repaired:`) and rotates
  normally. A `.1` that is a different file is never removed, and no
  clobbering move is ever used. No action is required unless a warning
  asks for one.
- **Uninstalling the kit now finds every enabled verify timer
  instance.** `uninstall-kit.sh`'s timer sweep no longer trusts
  `systemctl list-unit-files` alone: it also reads the manager's loaded
  timers, the unit directory's instance files, and its
  `timers.target.wants` enablement links. An instance that systemd 257
  omits from the file listing is now stopped — and, if its stop fails,
  named in the warning — instead of being left behind while the summary
  says `timers stopped`. If any of those `systemctl` queries fails, the
  closing summary keeps `timer stop not confirmed`. Summary text and
  exit codes are unchanged; no action is required.
- **`teardown <profile>` now removes that profile's firewall chain.**
  After the profile's gateway, anchor, and network phase, teardown
  flushes and deletes its `p_<profile>` chain from `inet egresslock`;
  when it was the last profile and no kit network is in use, it
  deletes the shared table too (including `p_v6deny`). A network
  still in use, an unreadable network or nft listing, or a failed
  removal keeps the firewall state, and the run names why and the
  manual next step. Kept objects and failed removals are reported
  without failing the run (exit 0); an unreadable or timed-out
  listing is never treated as absence — teardown removes nothing it
  could not see, prints `incomplete teardown`, and exits 1. The
  account-wide grammar change is in `### Changed` above; `verify
  --ensured` and the timer are unchanged.
- **Emitted help and usage text is paste-inert.** The `--help` summary
  index, the per-command help pages (`egresslock help COMMAND`,
  `egresslock-setup help VERB`), every emitted `usage:`, `Error:`,
  `note:`, or `fix:` line (argument errors, next-action lines, and config
  errors), and runnable `docs/**` examples (`sh` fences and
  command-shaped inline spans) now spell placeholders as uppercase words
  (`PROFILE`, `HOST:PORT`, `CIDR`, `ACCOUNT`, `NAME`, `PATH`, `COMMAND`);
  alternates use `or` (`teardown PROFILE, all [--yes], or
  --orphans`). Pasting
  a single-command example from this text no longer opens, creates, or
  truncates a file: the placeholder reaches the command as plain
  arguments and fails validation (engine exit 2, setup exit 1 or 2)
  before any state change. A next-action line that intentionally chains
  commands with `&&` still runs its first command when pasted — read
  those lines before running them. Prose example identities
  (`<account>`, `<profile>` in artifact
  names) are unchanged. If you scripted against the old text, see
  action item 3; commands, flags, exit codes, and the argument grammar
  are unchanged.
- **`teardown --orphans` keeps the kit firewall table when it cannot
  list Podman networks:** a workload still attached to a kit network
  may depend on it, so a blind network sweep now prints
  `kept nft table …`, keeps the table, and exits 1 with
  `incomplete sweep` — re-run it once the listing succeeds. A
  complete sweep, and a sweep that kept a network in use, are
  unchanged.
- **Warning, purge, and repair-hint wording now matches what the
  commands do.** The staging-cleanup warning says the private stage may
  hold staged copies of the allowlist and that deleting it does not
  change the live allowlist; `uninstall-kit.sh` names a removed symbolic
  link instead of claiming it purged account data; the import refusal's
  `mv` hint is a shell-quoted, non-clobbering `mv -n -T --` that says an
  occupied name moves nothing; the hidden `help env test` page scopes
  the ignored-override warning to commands that resolve the override;
  and the bridge-unresolved policy-emit error gains a runnable next
  action. No behavior, exit code, or policy change.
- **A failed gateway allowlist apply leaves a pre-existing deployed
  file alone.** The rollback previously treated a name it could not see
  in its pre-publication snapshot as one this run had published: a
  pre-existing dangling symlink at a staged name was removed, and a
  pre-existing regular file or directory there was rewritten from the
  snapshot. The rollback now removes only the `allowlist.*` names this
  run created, so a failed apply cannot delete or replace an object it
  did not create. The "nothing was replaced" refusals are unchanged and
  now hold for every pre-existing object type. No command, flag, or
  exit code changes.

### Docs

- **Simplified [uninstall.md](docs/setup/uninstall.md).**
- **The netns-inspection troubleshooting page now reaches the live
  policy.** The [troubleshooting
  steps](docs/troubleshooting/netns-inspection.md) run entirely as
  the account through `podman unshare --rootless-netns` — no root
  step and no PID to find — and call `nft` by its absolute path
  (`/usr/sbin/nft`), because a non-root `PATH` often omits
  `/usr/sbin`. The rootless helper (pasta on podman 5.x) only holds
  that netns open; `nsenter` into one of its PIDs shows the host
  netns, not the policy. No action is required.
- **New operator-obligations checklist.**
  [docs/reference/operator-obligations.md](docs/reference/operator-obligations.md)
  collects the do / do-not list for keeping workload traffic
  protected — the launch hardening baseline, `ensure`/`verify` before
  workloads (including after a reboot, and the note that the verify
  timer signals a missing policy but never repairs it), host patching,
  and the launch modes, mount bans, and resolver-input write access.
  No behavior change.
- **The threat model's dated v0.12 review is in** — no claim added,
  dropped, or reversed; two descriptions were brought up to date.

## 0.11.0 - 2026-11-11

> **Operator-important changes:**
>
> **Action required:**
> 1. **Run `egresslock ensure <profile>` for every gateway profile
>    after installing this release: `verify` fails until each profile
>    is ensured.** Nothing breaks — the gateway keeps enforcing the
>    deployed policy — but every `verify` (and the 15-minute timer)
>    fails with `verify: the deployed gateway configuration has no live
>    configuration check (it was generated by an older egresslock)`
>    until that profile's ensure has regenerated and activated its
>    deployed configuration. The ensure also removes firewall chains
>    left behind by profiles you deleted earlier (`ensure: removed
>    unexpected chain '<name>'`). A failing timer is the intended
>    signal, not a fault.
> 2. **Rebuild the gateway image to pick up Debian's Squid and apt
>    security fixes (CVE-2026-61642, SQUID-2026:6; Debian DSA-6606-1 —
>    and CVE-2026-109518, DSA-6607-1).**
>    The gateway runs Squid, which enforces each profile's allowlist,
>    and its build installs packages with the Debian base's `apt`.
>    Debian fixed Squid in trixie-security `6.13-2+deb13u4` (the same
>    DSA covers CVE-2026-104786 and CVE-2026-62846) and apt in `3.0.4`;
>    this release moves the base pin to an image carrying both. The
>    Squid fix arrives with an image rebuild, and the apt fix needs this
>    release's new base pin, so a rebuild before this release does not
>    carry it. As each workload account (not root; the image
>    is per-account), rebuild once and replace every gateway profile in
>    it:
>    ```sh
>    egresslock build-gateway --force && egresslock ensure --replace-gateway <profile>
>    ```
>    Each replace drops that profile's proxied sessions while the new
>    gateway starts; until then running gateways keep the image they
>    were built from. Steps and pitfalls:
>    [The gateway image](docs/reference/gateway-image.md#rebuild-and-replace-the-gateway).
> 3. **If you use the `egl-base` example image, rebuild it to pick up
>    Debian's updated CA bundle (DSA-6572-1) and apt fix
>    (CVE-2026-109518, DSA-6607-1).** Debian's `ca-certificates` update
>    removes the compromised emSign root CA, and the new shared base
>    pin carries apt `3.0.4`; the image installs both from apt. This
>    release moves that pin, so the rebuild takes both. As the workload
>    account (not root; the image is per-account):
>    ```sh
>    /usr/share/egresslock/examples/egl-base/build-egl-base --force
>    ```
>    The gateway image does not install `ca-certificates` and does not
>    verify TLS; its rebuild is item 2. Keep the host's own CA bundle
>    and Java keystore current with your normal security updates.
>    Background: [the egl-base example
>    image](examples/egl-base/README.md).
> 4. **Likely no action is needed. Only if a proxy `disallow` refuses
>    your allowlist file — it is a symbolic link, or its group
>    permissions differ from its other permissions (`0640`, `0660`,
>    `0664`, `0750`; typically a hand-created group-shared file).** The
>    refusal names its fix — `chmod 600 -- <path>`, or for a link, edit
>    the file it points to by hand while no egresslock command is
>    running, then `egresslock ensure <profile>` — and nothing was
>    changed. An allowlist written by egresslock (`init`, `import`, or
>    a `--init-conf` starter since 0.9.0) is `0600` and is never
>    refused. A pre-0.9.0 `--init-conf` starter is `0644`, which
>    `disallow` still accepts — but `chmod 600` also closes that file's
>    world-readable policy leak (`allow` has required `0600` since
>    0.10.0). The refusals are new because the rewrite used to widen
>    access on exactly these files (Security below).
> 5. **Likely no action is needed. Only if you set one of the kit's
>    test-mode environment overrides outside the test harness.** The
>    overrides listed in `egresslock help env test` and
>    `egresslock-setup help env test` work only in test mode; on a
>    production run they are ignored and the production defaults apply.
>    Normal operator variables (`help env`) are unaffected.
> 6. **Likely no action is needed. Only if a conf was hand-templated
>    with `${VAR}` in a `rule allow-host` host or `no-proxy` entry.**
>    Such an entry now fails the load (exit 2) with `env-var
>    interpolation is not supported`, the offending line, and the fix:
>    write the hostname into the conf — or generate the conf outside
>    egresslock — and re-run `egresslock ensure <profile>`. A host field
>    is now always the literal text in the conf; the interpolation was
>    removed as a security tightening (Removed below).
>
> **Important but no action required:**
> 1. **New account confdirs are created `0700`** (Security below).

### Security

- **Revocation is safer to apply, and an interrupted run can no longer
  fail open silently:**
  - **An interrupted direct revocation is recorded.** If
    `egresslock disallow <profile> <host:port> --direct` is cut off
    between the firewall swap and the connection check, the engine
    records the unfinished revocation; the connection may keep going
    until the next `egresslock ensure <profile>`, and `verify` (and the
    15-minute timer) fail with `verify: unfinished revocation …` until
    that ensure finishes the revocation and clears the record. A reboot
    empties the saved connections, so a leftover record heals to a
    no-op at the next ensure.
  - **Direct `disallow` ends revoked connections before touching the
    gateway, then re-checks after the policy is verified.** A gateway
    reload can no longer delay or block the revocation. `removed:` now
    prints only after that confirmation pass, so it still means this
    run ended the connections it could observe were no longer allowed
    (the documented sub-second packet window is unchanged); a later
    failure fails the command without `removed:`, discloses only what
    the run proved, and names `egresslock ensure <profile>` as the next
    step. If a connection is believed to have survived, run that
    `ensure` first, then `egresslock drop-unauthorized <profile>
    <port>` — it ends the connections on that port the policy no longer
    allows and keeps the connections the policy still allows.
  - **Proxy `disallow` no longer widens access to the allowlist during
    a rewrite.** Previously a symlinked allowlist was replaced by a
    `0777` regular file — world-accessible on a stock `0755` confdir,
    and the referent still held the revoked entry — the staged copy was
    world-accessible while it was written, and an access entry
    inherited from the parent directory's default ACL could become
    effective. Now the candidate is staged `0600` in a private
    directory, a symbolic link is refused, and the exact mode is
    preserved only when the group permissions equal the other
    permissions (otherwise the rewrite refuses — Action required
    item 4). Named ACL entries and security labels are not preserved;
    if you rely on one, re-apply it after the rewrite (`setfacl`).
    The replacement is still committed by a single rename; a failed or
    interrupted rename keeps the previous file as a hard-link backup
    (named in the failure output; a killed run leaves it at the same
    path unnamed) — inspect the allowlist, then retry the same command
    if the revoked entry is still there, or apply the removal with
    `egresslock ensure --replace-gateway <profile>` (it drops every
    proxied session on the profile) if it is gone, and delete the
    backup once no command is running. A plain `egresslock ensure
    <profile>` only reloads the running gateway, so established
    proxied sessions to revoked destinations may keep running until
    they close.
- **`verify` (and the 15-minute timer) now fail on anything in the
  profile's firewall chain or the kit's firewall table that the profile
  configs do not define.** Previously some rule lines — those starting
  with an unrecognized token — and any extra chain in the `inet
  egresslock` table were skipped, so a tampered firewall could still
  report `profile '<p>' verified` (rc 0). An undefined chain now fails
  with `verify: unexpected chain '<name>'` (rc 1); a table that cannot
  be read reports `verify: cannot read the egresslock firewall table`
  (rc 1) instead of a drift claim. An `egresslock ensure <profile>`
  removes such unexpected chains — including ones left behind by a
  profile you deleted — and then verifies green.
- **Configuration-directory permissions.** A missing
  `~/.config/egresslock` is now created `0700` by `egresslock init`,
  `egresslock-setup --init-conf`, and `egresslock-setup import`,
  instead of inheriting the account umask (`0755` Ubuntu / `0775`
  Debian), so other local users cannot list profile or staging names.
  Existing confdirs keep their modes and policy files remain `0600`;
  no action is needed for an existing install.
- **The kit's test-mode environment overrides are ignored on a
  production run.** The hooks listed in `egresslock help env test` and
  `egresslock-setup help env test` — image selections such as
  `EGRESSLOCK_GW_IMAGE` on the engine, path overrides such as
  `EGRESSLOCK_UNIT_DIR` on the kit scripts — do nothing unless
  `EGRESSLOCK_KIT_ALLOW_NON_ROOT=1` is set (Action required item 5).
  If you relocated an install with the path overrides, uninstall will
  not remove those files — delete them by hand. The production default
  applies to the next create or `ensure --replace-gateway`, not to an
  already-running gateway or anchor.
- **A test-mode override set without the test flag now says so.**
  A command that resolves the override prints one warning to stderr
  naming the variable and saying it is ignored, while the production
  default still applies. Commands that never resolve it (for example
  `list`, `verify --ensured`, or `doctor` without Podman) stay silent.
  `EGRESSLOCK_KIT_ALLOW_NON_ROOT` set to anything other than exactly
  `1` also warns once, because test mode stays off and the overrides
  stay inert. Exit codes, stdout, and behavior are unchanged, and the
  value is never printed. No action is needed for a default install;
  unset the variable to silence the warning.
- **Gateway base refreshed for apt CVE-2026-109518 (DSA-6607-1).** The
  pinned `debian:13-slim` digest now carries apt `3.0.4` and
  `libapt-pkg7.0 3.0.4`. The gateway does not run `apt` at runtime;
  the exposure was the build's package install, so the fix arrives
  with the image rebuild from the new pin — see the action-required
  item 2 above. The `egl-base` example shares the pin and takes the
  same fix (item 3).

### New features

- **`doctor` reports policy files that are not owner-only (`0600`) and a
  confdir that other users can write.** `sudo egresslock-setup doctor
  --account <acct>` now prints one `PROBLEM: policy file modes:` row per
  non-`0600` profile conf, allowlist, and `unit.env`, plus one row when
  the confdir itself is writable by other users (any local user could
  replace the policy files), each with the exact `chmod` command to run
  as the account. Doctor exits 1 until they are fixed. The check is
  read-only, follows symlinks, and skips missing files; the engine's own
  records (`<profile>.pins`, `<profile>.revoke-pending`) and the
  `0644`-by-design `gateway-build.log` are not reported. `0755`/`0775`
  confdirs stay silent, and fresh installs already write `0600` files
  and see one `OK: policy file modes` row. This closes the gap where a
  legacy `0644` allowlist stayed world-readable and `allow` refused to
  rewrite it.

- **`doctor` advises a rebuild when a kit-built image predates the
  kit's security rebuild floor or is more than 30 days old.** The
  rebuild floor is the date of a known fix that a rebuild delivers: an
  image built before that date lacks the fix even though its base pin
  has not moved, so the age of the *base* is not enough to see it. Both
  `egresslock doctor` and `sudo egresslock-setup doctor --account
  <acct>` print an advisory `rebuild:` line naming the date and the
  remedy — the floor check and the 30-day age check point at the same
  remedy, a rebuild; nothing is rebuilt automatically. The floor also
  changes the build helpers: when an image is below the floor, even a
  plain `build-gateway`/`build-egl-base` re-fetches the security
  packages (`--no-cache`); an image that is merely old needs `--force`.
  A moved base pin keeps its existing `stale:` report — the base itself
  is wrong, not just old — and a new `egl-base image:` row mirrors the
  gateway row.
- **`allow` and `ensure` reload a warm gateway instead of restarting
  it.** Established proxied sessions keep running across the reload; a
  new connection can briefly fail while the gateway reopens its
  listener. If the reload cannot be confirmed, the engine prints one
  warning and restarts the gateway, which drops established proxied
  sessions. `disallow` still restarts the gateway, severing established
  tunnels to the removed destination. The first apply, or one that
  finds the gateway on an older config path, still restarts. No action
  is required.

### Changed

- **`verify` now checks that the running gateway loaded the deployed
  configuration.** `verify` (and the 15-minute timer) send one probe
  request through the gateway and exit 1 with a named `verify:` line
  and a re-ensure hint when the live gateway does not match the
  deployed configuration. `ensure` runs the same check after
  activation, so its success line still means the deployed
  configuration is live. The first `verify` on a profile whose deployed
  configuration was generated by an older engine fails with
  `verify: the deployed gateway configuration has no live configuration
  check (it was generated by an older egresslock)` until an ensure runs
  — Action required item 1; a failing timer is the intended signal, not
  a fault. `denied` omits the engine's own probe request for the exact
  reserved host only; no other log record is hidden.
- **A redundant `ensure` now prints `allowlist applied, health
  verified`.** Scripts that match on `ensure` output should match the
  new line. A post-apply health failure now removes the gateway instead
  of leaving it in place. No action is required.
- **`install-kit.sh` checks that the kit tree is complete before
  copying anything.** A source tree missing
  `examples/egl-base/README.md` fails with the existing
  `incomplete kit tree at <src> (missing: ...)` message and nothing is
  written; restore the full checkout or re-extract the release tarball
  and re-run.
- **The anchor image no longer prefers a local `localhost/base:latest`
  tag.** The tag was never shipped or built by anything in the kit;
  `ensure` now uses the digest-pinned alpine fallback unless the
  test-only anchor image override selects one explicitly. A running
  anchor is not replaced — the next create or replace uses the new
  order.
- **The threat model now names two live-confirmed edge boundaries.**
  A co-tenant SNI and a mismatched HTTP Host ride an allowlisted shared
  IP's blind CONNECT (the name layer authorizes the CONNECT host; the
  tunnel bytes choose what the origin sees), and the gateway's own
  egress exemption carries no destination, port, or protocol predicate
  (defense-in-depth only — the gateway is the trusted enforcement
  position; no workload path opens). The page's review date moves to
  2026-11-10. No behavior change and no action needed.

### Removed

- **The checkout-only `./build-gateway` helper is removed.** Use
  `egresslock build-gateway` (or the `egresslock-setup build-gateway`
  alias); it builds the same image from the `gateway/` directory next
  to the engine. Differences: a plain build makes no change when the
  image already matches the deployed base pin (`--force` always
  rebuilds), and the image tag override is `EGRESSLOCK_GW_IMAGE`, not
  `IMAGE`. No action is needed unless a script invoked `./build-gateway`
  directly.
- **Conf host fields are literals; `${VAR}` interpolation is removed.**
  A templated entry fails the load (exit 2) with a named fix — Action
  required item 6.

### Fixed

- **`allow`/`disallow` success lines and the `refreshed:` drift notice
  are now copy-paste safe.** The engine joins the entry and the file
  with a plain word — `added: <entry> to <file>`,
  `removed: <entry> from <file>` (direct lines keep the `rule
  allow-host` token), and `refreshed: host <h> <old-ips> to
  <new-ips> …` — instead of `->`. Pasting an old-style `added: <entry>
  -> <file>` line from scrollback or notes still runs `<entry>` with a
  `>` redirect and truncates `<file>`; do not paste those. Only log
  scrapers that matched the old arrow shape need updating — the
  `added:`/`removed:` prefixes and the rest of each line are unchanged.
- **The kit's success lines and the build banners are now copy-paste
  safe.** `egresslock-setup` joins the account and its `unit.env` with a
  plain word — `unit.env written for <account> to
  /home/<account>/.config/egresslock/unit.env` — and `install-kit.sh`
  prints `PATH wrapper installed: <wrapper> to <target>` instead of
  `->`. Pasted, an old-style line runs the first word with a `>`
  redirect and truncates the named file. The build progress banners drop
  their leading `>>`: `Building <image> FROM <pin>` and `Done: <image>`
  (pasting the old `>> Building …` appended a file named `Building` in
  the current directory). Only log scrapers that matched the old shapes
  need updating; the `unit.env written for`, `PATH wrapper installed:`,
  `Building`, and `Done:` keys are unchanged. Old `… -> …` or `>> …`
  lines in scrollback or notes still write if pasted — do not paste
  those.
- **`teardown --runtime` keeps the kit firewall table while a workload
  still uses a kit network.** The workload stays policed instead of
  being left with no policy; the sweep prints `kept nft table …`.
  Remove the workload and re-run the sweep to delete the table.
- **A failed proxy `disallow` no longer claims a removal when the
  allowlist was already put back.** The engine decides the restore by
  the state it produced, not the rename's exit status: if the pre-image
  is back at the path, you get the "nothing was revoked … retry"
  guidance; if the rewritten file is still in place, the
  could-not-put-back recovery. `removed:` still never prints for a
  failed apply.
- **`allow --direct`/`disallow --direct` now handle comments on a rule
  line correctly.** A trailing comment previously hid the rule:
  `disallow --direct` refused with `rule not present`, and `allow
  --direct` added a duplicate rule. Now `rule allow-host host:22 # ssh`
  is one configured rule — `disallow --direct` removes the whole line
  (comment included, plus every equivalent port spelling), and `allow
  --direct` reports it as already present. A fully commented-out
  `# rule ...` line is still not a rule. No action beyond upgrading.
- **Gateway cleanup keeps an age margin on host staging directories.**
  A cleanup run (for example one with `EGRESSLOCK_GW_CLEANUP_GRACE=0`)
  now leaves `/tmp/egresslock-allowlist.*` host staging directories
  alone until they are 10 s older than the grace window; deployed
  gateway files keep the configured grace exactly. This is an age-based
  mitigation, not a liveness check; no operator action is required.
- **`teardown --runtime` reports an incomplete sweep instead of a clean
  one.** When it cannot list containers, networks, or nft tables, it
  prints one `incomplete sweep: …` line, names what was not swept, and
  exits 1; `no kit runtime` prints only when every listing succeeded
  and nothing was removed. Only scripts that check the exit status need
  attention.
- **Kit install/uninstall and `--init-conf` refuse a destination that
  would be replaced or deleted through a link.** `install-kit.sh` and
  `uninstall-kit.sh` refuse a symlinked `--prefix` (exit 2) before any
  copy, delete, or service stop — pass the real directory the link
  points to. `egresslock-setup init --init-conf` refuses a dangling
  `main.conf`/`main-allowlist` instead of replacing the link, leaves a
  starter pair another initializer completed intact, and a failed conf
  write leaves the allowlist in place (inspect it before reuse). A
  symlink target ending in a newline is named byte-for-byte and never
  offered as a retry; recovery hints quote every path and move aside
  with `mv -n -T`. Normal use is unchanged. A refused run never deletes
  or overwrites your files — except that a refused build can leave an
  empty keep-stage directory absent, and a failed `--init-conf` leaves
  the allowlist in place; inspect it before reuse. (The builder-only
  `EGRESSLOCK_DEB_KEEP_STAGE` staging path is hardened the same way.)
- **Kit install/uninstall no longer claim success when systemd could
  not confirm a step.** The final `systemctl daemon-reload` warns on
  stderr and keeps exit code 0 (a missing `systemctl`, a failed reload,
  or a chroot/offline systemd): the kit is still fully installed or
  removed, and the warning names the command to run once systemd is
  available. `uninstall-kit.sh` checks each `disable --now` and prints
  `timer stop not confirmed` instead of `timers stopped` when a timer
  could not be disabled or the enabled-timer list could not be read,
  naming the unit(s) and the check/stop commands. Exit codes stay 0 and
  removal is unchanged; on a normal systemd host nothing changes.
- **`verify` names the cause and the fix when the live policy is not
  what the engine would install.** A profile-chain or shared v6-deny
  mismatch (typically after an upgrade or a conf change) leads with
  `the live chain is not what this engine would install now` and
  `— run: egresslock ensure <profile> (as <account>)`, with the ruleset
  diff under a `details:` line; the direct-rule count and port-order
  rows carry the same re-ensure hint. `verify` remains read-only, and
  the searchable `does not match the expected ruleset` phrase is
  unchanged.
- **`verify` names `--ensured` when run bare and rejects flag-shaped
  profile tokens.** The zero-argument usage now includes `egresslock
  verify --ensured`; `verify --ensure` fails with `Error: unknown
  verify option '--ensure' (only --ensured is accepted.)` instead of
  the invalid-profile-name error. Valid forms are unchanged.
- **The published recipes and reference pages now match the engine.**
  Several pages made claims the engine does not back: bare host names
  were said to match any port (a bare name enters the port-443 group
  only — other ports need an explicit `:port` entry), `no-proxy` read
  as if it alone reached hosts directly (it only extends `NO_PROXY`
  and grants nothing on the network without a direct pin), the
  `NFT_BIN`/`CONNTRACK_BIN` default lookup order was given backwards
  (`$PATH` first, then the `/usr/sbin` fallback), the pasta
  rootless-default boundary was stated as podman 4.6 (it is 5.0, per
  the podman 5.0 release notes), and containment and observability
  claims went beyond what the threat model documents. No shipped
  behavior changed.

## 0.10.0 - 2026-11-02

> **Operator-important changes:**
>
> **Action required:**
> 1. **Keep your host OS and kernel security-patched.** egresslock's
>    Podman containers share the **host's kernel**; the kit cannot patch
>    the host's OS or kernel.
> 2. **Likely no action is needed. Only if you hand-edited a `.conf`
>    file to point to a different allowlist.** The `gateway` line must
>    now name exactly `<profile>-allowlist`, the file next to the conf.
>    Any other basename, a path component, or an absolute path fails
>    every load (exit 2, naming the conf line and the expected file);
>    `egresslock-setup import` refuses such a source (rc 1, nothing
>    written). `egresslock init` and the starter already write the pair.
>    For a conf that needs migrating, see
>    [migrating an older hand-written pair](docs/reference/policy-reference.md#file-names-the-convention).
> 3. **Likely no action is needed. Only if you launch podman with an
>    explicit `--out=<path>` whose directory other users can write to.**
>    The shipped examples use the bare `--out`
>    (`--env-file="$(egresslock proxy-env <profile> --out)"`), which is
>    unaffected — as is the default runtime dir. An explicit path like
>    that is now refused with a named error (exit 1, nothing written)
>    instead of a warning. See
>    [Proxy clients](docs/reference/proxy-clients.md) for a private
>    directory, the bare `--out`, and the `podman run --env KEY=value`
>    alternative.
> 4. **Likely no action is needed. Only if you named a profile
>    `all`.** `all` is now reserved for the `teardown all` keyword, so a
>    profile of that name no longer works: its `all.conf` fails to load
>    (exit 2, named `reserved`; `list` and `verify --ensured` fail
>    closed until it is migrated), and `teardown all` refuses (exit 2)
>    while the file exists instead of tearing down `main`. Rename the
>    conf, allowlist, and `all.pins`, then remove the old profile's
>    runtime objects — the steps are in
>    [Reserved profile name](docs/reference/policy-reference.md#reserved-profile-name).
>    No other profile name is affected; `teardown all` keeps its
>    main.conf-only meaning once no `all.conf` exists.
>
> **Important but no action required:**
> 1. **One verb for allowing and disallowing.** `allow`/`disallow` now
>    accepts the `--direct` flag for the direct firewall path (direct
>    path is for 1) non-HTTP(s) traffic and 2) bare IP destinations);
>    e.g.
>    ```
>    egresslock allow <profile> self-hosted-git.example:22 --direct
>    ```
>    without `--direct`, the command acts normally (proxy path).
>    `allow-direct`/`disallow-direct` are new
>    shortcuts; `allow-host`/`disallow-host` still work as compatibility
>    aliases but are no longer shown in `usage` and are planned for
>    removal in a later release. Every successful mutation now prints one
>    `path:` line naming the store it changed; a proxy allow on a port
>    other than 80/443 shows a hint. Since those are likely to require a
>    --direct rule, it will print a two-line stderr note with the command
>    to add the direct rule.
> 2. **One verb for viewing allowlists.** You can see normal allowlist
>    (proxy) and direct with
>    ```
>    egresslock allowlist <profile>
>    egresslock allowlist <profile> --direct
>    ```
> 3. **The gateway's in-container config path moved.** `/etc/squid/agent/`
>    is now `/etc/squid/egresslock/`. Gateways you have not yet replaced
>    keep working unchanged with the new engine. The new gateway image
>    keeps the old path available through a temporary `/etc/squid/agent`
>    symlink for backwards compatibility (which will be in place at least
>    through v0.12), so older engines and scripts that
>    still name it keep working. Nothing is required; the first `ensure`
>    after the upgrade rewrites the generated config and restarts each
>    gateway once. Optional: to adopt the new gateway image, run
>    `egresslock build-gateway --force && egresslock ensure --replace-gateway <profile>`
>    per gateway profile — a vocabulary-only rebuild leaves the base pin
>    unchanged, so plain `build-gateway` no-ops.
> 4. **Gateway allowlists are now deployed as immutable, content-addressed
>    group files, and the running gateway's activation is recorded.** The
>    published `squid.conf` references files such as
>    `allowlist.domains.<sha256>`; a failed apply no longer overwrites the
>    files the running configuration uses. The first `ensure` after this
>    upgrade, after a reboot, or after a crash may restart each gateway
>    once to record which deployed generation the current container
>    loaded. Nothing is required: later redundant ensures return to
>    `already converged, not restarted`. Unreferenced old group files are
>    removed only after a grace window (default 3600 s) and a successful
>    verification; an apply that cannot prove whether publication
>    happened tells you to run `egresslock ensure` and does not claim the
>    old policy is still live.
> 5. **A leftover `EGRESSLOCK_CONF` now warns and is ignored.** The
>    variable was already not read; setting it (including an empty
>    assignment) now prints
>    `Warning: EGRESSLOCK_CONF is retired and is no longer read.` on
>    stderr, and the command continues as if it were unset. You do not
>    need to unset it before upgrading. If it comes from a stale
>    `unit.env`, `egresslock-setup doctor` still reports
>    `PROBLEM: unit.env: STALE` and the pathless setup re-run that
>    cleans it.

### Security

- **Four test-harness environment overrides no longer steer a
  privileged command.** They are ignored unless the harness's test-mode
  flag is set; without it each command uses its production default.
  Nothing in a normal deployment sets that flag. No action is needed;
  the overrides are listed in
  [scripts and environment](docs/reference/scripts-and-environment.md).
- **Conf `${VAR}` values come only from the invoking environment.** A
  `rule allow-host` / `no-proxy` host field's `${VAR}` (or
  `${VAR:-default}`) is expanded from the environment of the `egresslock`
  command that parses it — never from the engine's own variables. An
  exported name takes its exported value, even when it collides with an
  engine variable; an unset or empty name takes its `:-default`, or
  fails the load closed.
- **Out-of-range ports are rejected, not wrapped.** A port token such as
  `18446744073709551617` now fails closed with the named `invalid port`
  error (exit 2) instead of passing 64-bit arithmetic.
- **Leading-zero ports are emitted and compared in decimal.** An accepted
  spelling such as `:0443` is normalized to `443` before it reaches a pin
  record, nft chain, or conntrack comparison, so nft never reads it as
  octal 291 and `drop-unauthorized`/revocation name the same rule as the
  canonical listing.
- **`proxy-env --out` refuses a directory another user can write to.**
  An explicit `--out=<path>` whose directory is group-writable now
  exits 1 with a named error instead of being accepted with a
  warning (world-writable directories were already refused): a group
  member could replace the env file and point the container's
  proxied traffic at a proxy they control. The path printed is the
  real file path, so the consumer opens the directory we checked. A
  runtime dir writable only by your account is unaffected; an
  operator who needs a shared location can pass them to `podman run`
  with `--env KEY=value` instead.

### New features

- **Unified `allow`/`disallow` with an explicit direct path.** The two
  pairs of commands are now one verb per direction: `allow`/`disallow`
  handle both stores, with `--direct` selecting the direct firewall rule
  (today's `allow-host`/`disallow-host` operation) and the default
  staying the proxy allowlist. A name with or without a port is a
  proxied destination (a bare name is the 443 group); the direct path
  takes exactly one `host:port`; an IPv4 literal on the proxy path is
  refused with the exact `--direct` retry. `disallow` is path-scoped —
  the same destination can exist in both stores, and each removal names
  its path.
- **You can now easily see a profile's direct-path entries.**
  `egresslock allowlist <profile> --direct` lists the configured
  rules for allow-host (direct) entries in a readable format
  (one `host:port` per line, in conf order) from the profile conf. It
  does not resolve names, read the pin record, or change anything;
  `egresslock allowlist-direct <profile>` is a new alias for
  `egresslock allowlist <profile> --direct`.

### Command syntax changes

- **(new)** `egresslock allow-direct <profile> <host:port>` and
  `egresslock disallow-direct <profile> <host:port>` are shortcuts for
  `allow`/`disallow … --direct` (the path is already selected, so they
  take no flags).
- **(new)** `egresslock allow --direct <profile> <host:port>` /
  `disallow --direct`: `--direct` is accepted before or after the
  profile, at most once.
- **(renamed)** `allow-host`/`disallow-host` are now `allow-direct`/
  `disallow-direct`. The old names remain accepted compatibility
  aliases, hidden from `usage`/`--help` but fully gated, and are planned
  for removal in a later release.
- **(removed)** `EGRESSLOCK_CONF` — a set variable (including an empty
  assignment) now prints a warning and is not read, instead of being
  silently ignored; a profile's config is at
  `<account-home>/.config/egresslock/<profile>.conf`. No operator action
  is required; see *Important but no action required*.

### Changed

- **`egresslock allowlist <profile>` lists the configured proxy entries,
  not the allowlist file's raw bytes.** Comments and blank lines are no
  longer printed; each stored entry prints once, in file order, under a
  header naming the lane, the entry count, the source, and how names are
  resolved. An empty allowlist prints `0 proxy entries`. An invalid
  allowlist line now fails the command closed (rc 1) and names the
  entry. `egresslock allowlist <profile> --direct` keeps its rows and
  uses the same header shape. There is no `--raw` flag; use the file
  itself if you need the comments.
- **`egresslock-setup import` and `init` refuse an invalid allowlist
  entry before commit.** They validate a staged or live pair with the
  deployed engine, which now checks every allowlist entry; an invalid
  entry fails the import (rc 1, the error names the entry) and leaves
  the destination untouched. Identical halves are still validated, so
  re-importing an already-installed invalid pair is refused rather than
  reported `unchanged`, and `--force` has improved validation. The
  files-in-place refusal now also prints the engine's error.
- **Gateway config deployment is atomic and activation is proved.** Each
  non-empty allowlist group is generated as an immutable
  `allowlist.domains.<sha256>` / `allowlist.p<port>.<sha256>` file whose
  name is the hash of its exact bytes; a same-filesystem `mv -T` of the
  generated `squid.conf` is the single publication boundary. A run that
  finds an existing same-name group reuses it only when it is a regular,
  non-symlink file with identical bytes, and otherwise fails closed
  without clobbering it. The engine invalidates `.egresslock-activated`
  before publication and records it only after the restart, health probe,
  deployed-byte read-back and a PID 1 argv check
  (`squid -N -f <cfgdir>/squid.conf`); the converged skip now requires
  that witness to match the deployed generation, current container ID and
  `StartedAt`. If a rename reports failure or loses its result, the engine
  reads back and, when needed, removes the per-run container stage to
  quiesce a delayed rename. Only a non-zero rename result whose read-back
  equals the pre-publication config is a proven pre-publication failure;
  a zero result with any other read-back, a read/probe error, or an
  ambiguous sweep is disclosed as unknown instead of restoring the source
  or claiming the old config. A missing config is proved absent only when
  the probes explicitly report not found. Cleanup runs only after
  verification, keeps `squid.conf`,
  `allowlist.conf`, the witness and every deployed reference, and removes
  only unreferenced regular `allowlist.*`/`check.conf` files and private
  stage directories older than `EGRESSLOCK_GW_CLEANUP_GRACE` (default
  3600 s); an unreadable reference set skips cleanup. The EGL-389
  rollback and source-restore disclosures remain in place.
- **The `EGRESSLOCK_APPARMOR_PROFILES` listing override is ignored on a
  production root run.** A root `egresslock-setup apparmor add|check`
  (and the installer's advisory) reads the kernel profiles listing
  unless `EGRESSLOCK_KIT_ALLOW_NON_ROOT=1` is set, the same rule as the
  other test-harness hooks. A non-root `apparmor check` may still point
  it at a copied listing, since the kernel listing is root-only on many
  kernels. No operator action is needed.
- **Proxy `allow` rewrites only a regular 0600 allowlist.** A proxy
  `allow` that needs to add an entry or repair the final newline now
  refuses a symlink or any source mode other than exactly 0600: named
  error, source unchanged, no entry lines, no `ensure`. The refusal
  names `chmod 600 -- <path>` and says to retry the same `egresslock
  allow` command — an allowlist left at `0644` by a default umask is
  fixed that way; `allow` never changes the mode itself, and group or
  other access on the allowlist is not a supported sharing model. A
  clean no-op still works for a readable 0444/0644 or symlinked source.
  The rewrite preserves the source uid/gid and exact 0600 and needs a
  writable source parent with room for a full copy; replacing a hard
  link leaves its peers unchanged. POSIX ACL identity and other
  security metadata (including SELinux labels, capabilities and other
  xattrs) are not preserved; inherited dormant ACL entries can differ
  from the source and become effective after a later `chmod`. A signal
  around the rename can leave the commit outcome unknown — inspect the
  file before retrying. Operators must serialize editors,
  `egresslock-setup import` and other accounts sharing the source with
  engine commands; the engine lock covers this account's engine verbs
  only. If you rely on ACLs or security labels, make a
  metadata-preserving external edit while serialized, then run
  `egresslock ensure <profile>`; do not `chmod` a file whose access
  other users rely on.
- **Every profile must have a `gateway` line.** A conf whose profile
  block has no `gateway` directive is rejected at load (exit 2) with one
  named error pointing at the `profile` line; it names the gateway line
  to add, the allowlist file to create, and the `egresslock ensure` to
  run. Only a hand-written or hand-edited conf can lack the line —
  `egresslock init` always writes one — and a conf whose line was
  deleted now fails to load with the exact line to restore. Direct
  `rule allow-host` entries still work, but the profile needs a gateway
  beside them.
- **Path disclosure and the port hint.** Every successful `allow`/
  `disallow` mutation prints exactly one `path: proxy — gateway
  allowlist <path>` or `path: direct — firewall rule in <conf> (does
  not change client proxy settings)` line before `added:`/`removed:`.
  A proxy `allow` of an explicit port other than 80/443 prints a
  two-line stderr note offering an additional direct rule (the
  allowlist entry stays); it never changes the chosen path or port.
- **Canonical direct-path messages.** Failure and recovery text for the
  direct path now prints `allow … --direct`/`disallow … --direct`, even
  when an older compatibility name was used. An IPv4 literal on the
  proxy path likewise names that retry instead of `allow-host`.
- **Verify-failure guidance.** The engine's verify hints now say to run
  `ensure` as the account, e.g. `run: egresslock ensure <profile> (as
  <account>)`. The doctor's failed-verify rows re-run the check with
  `sudo systemctl start egresslock-verify@<account>.service` (output in
  the service journal) and, when the named profile is known, print the
  scoped repair `sudo -iu <account> -- egresslock ensure <profile>`. No
  rc or policy behavior change.
- **Help and usage-error text refreshed.** `egresslock help <command>`
  pages use plainer wording, the summary index says what each command
  does, and a usage error points at the command index or the command's
  help page instead of dumping a generic screen. No command behavior
  changed; no action needed.

### Fixed

- **`import --force` can no longer replace a directory or a symbolic
  link.** It replaces only a regular-file pair: a destination half that
  is a directory, symbolic link, or special file is refused (rc 1) with
  the path and kind, and nothing is moved or deleted. The import path no
  longer deletes recursively; a refused or failed import leaves the
  destination bytes untouched. Normal re-pin use is unchanged: a
  differing or torn pair of regular files is still replaced allowlist-
  first, conf last.
- **An unreadable profile conf now exits 2.** It prints the named
  `Error: config file cannot be read: <path> (check the file's
  permissions)` instead of exit 1 with a raw `Permission denied` line;
  only a conf with broken permissions is affected.
- **A full disk now fails named and applies no partial policy.** An
  incomplete nftables candidate is never installed; a failed conf or
  pin-record write exits 1 with a named line instead of a false
  `already present`/`removed:` claim; a pin write that fails after a
  successful apply says what is known about the live firewall; and
  `verify` refuses to report a match when its expected ruleset could
  not be written (including the forward-hook header). The lock's
  holder record is diagnostic only — `verify` warns and keeps the lock.
  See [a full disk breaks an egresslock write](docs/troubleshooting/disk-full.md).
- **Proxy `allow` replaces the allowlist atomically.** A proxy-path
  `allow` now builds the complete new allowlist — existing bytes, the
  one-newline repair when a nonempty file lacks a final newline, and the
  missing entries in argument order — in a private 0700 directory beside
  the source, then commits it with a same-filesystem rename. A detected
  read, write or metadata failure before the commit exits 1 with a
  named error, leaves the source bytes/mode/owner unchanged, prints no
  `added:`/`entry already present:` lines, and does not run `ensure`.
  Entry lines are printed only after the source commit (or a clean
  no-op), still in argument order and before the hints and
  `re_ensuring`. A clean no-op still performs a full read check but does
  not write or need source/parent write permission. A failed or
  interrupted rename reports that the outcome may be unknown, so
  inspect the source before retrying. `added:` reports the source
  change, not successful gateway activation; a later apply failure does
  not roll the source back.
- **A failed proxy `disallow` puts the allowlist back and never claims a
  removal.** If the reinstall fails before the gateway applies the new
  allowlist, the source file is restored byte-identically (same-directory
  hard-link/rename, one retry), the staged `allowlist.*` set inside the
  gateway is rolled back, the running gateway is left untouched, and the
  command exits 1 with a phase-aware `nothing was revoked` disclosure and
  the exact retry. A failure after the config swap keeps the removal and
  names `ensure` instead; if the source cannot be put back, the disclosure
  states the file/live divergence without stopping a healthy pre-existing
  gateway. `removed:` is printed only after a successful reinstall (now
  after the ready lines, matching the direct path), so a failed attempt
  cannot claim the entry was removed, and the ordinary retry re-attempts
  instead of failing `entry not present`.
- **`init` names the real cause when Podman cannot list networks.** If
  `egresslock init` cannot run `podman network ls`, it now exits 1 with
  the same diagnosis `ensure` gives — `cannot list Podman networks; the
  subnet-overlap pre-check cannot run (fail closed): <podman output>` —
  instead of the misleading `no free /24 …` (auto-pick) or
  `overlaps an existing profile/network` (`--subnet`) message. It still
  refuses to write a conf/allowlist pair, a real overlap still reports
  the overlap, and a successful init is unchanged. No action.
- **`all` is reserved as a profile name.** `egresslock init all` and
  named commands with `all` now fail with exit 2 and a named `reserved`
  error instead of creating an unreachable profile or resolving
  `main.conf`; the config loader refuses a legacy `all.conf`, and
  `teardown all` refuses (exit 2) while one exists instead of tearing
  down `main`. `egresslock-setup --profile all` and an imported source
  whose `profile` line names `all` refuse too. `main` and every other
  valid name are unchanged; `teardown all` keeps its main.conf-only
  meaning once no `all.conf` exists. Migrating a legacy `all` profile
  is covered in
  [Reserved profile name](docs/reference/policy-reference.md#reserved-profile-name).
- **The gateway allowlist is always the profile's pair half.** The
  parser accepts only `<profile>-allowlist` for the `gateway` line:
  another profile's file, an absolute path, or a path component now
  exits 2 at load (naming the conf line and the expected file).
  `egresslock-setup import` likewise refuses a source whose gateway
  line names anything else (rc 1, nothing written). A conforming pair
  loads and imports byte-identically.
- **Extra arguments are rejected by `verify`/`rules`/`list`/`teardown`.**
  A stray token now fails with `Error: <command> takes no extra
  arguments.` plus the usage line (rc 2) before any config is read,
  instead of being silently ignored; `teardown all --runtime` in
  particular no longer silently runs the main-conf teardown (the runtime
  sweep stays `teardown --runtime`). Valid forms are unchanged; no
  action required.
- **Netns-probe failures and inherited working directories.** A
  `sudo -u <account> egresslock …` run from a directory the account
  cannot traverse no longer fails: the engine, `egresslock-verify`, and
  the `build-gateway` / `build-egl-base` helpers run their
  container-runtime commands from `/`, and relative paths
  such as `proxy-env --out` still resolve against the directory you
  ran the command from. Relative Podman settings (`CONTAINERS_CONF`,
  the registries/storage configs, `TMPDIR`, `XDG_*`) keep that same
  invocation-directory meaning too. Before this release, that failure
  — and any other failed rootless-netns probe — led with a fixed
  AppArmor diagnosis (an AppArmor label and the pasta profile, with
  AppArmor fixes to try) even though AppArmor was often not the cause. A failed
  probe now prints podman's actual error and routes on it: an
  AppArmor-shaped error (`rc 126` / `permission denied`) leads with
  `sudo egresslock-setup apparmor check` (apply the amendment only
  when the check says it is required); any other error points at the
  netns-inspection page. No rc or policy behavior change; no action
  required.

### Internal

- **`bash tests/run.sh` takes a per-harness timeout override** —
  `EGRESSLOCK_HARNESS_TIMEOUT=<seconds>` (positive integer, default 600)
  lets a slow or loaded host finish the engine battery; CI keeps 600.
- **The engine battery's `egl139` section runs faster** — setup-only
  legs now restore a green fixture snapshot instead of re-running
  `ensure`, and the shared mocks fork fewer helper processes; its 142
  passing assertions are unchanged.
- **The `egl139` conntrack fixtures are fidelity-checked** — the mock
  keeps the old awk's numeric port comparison (so a leading-zero
  `:0443` still matches `dport=443`), snapshot/restore preserves the
  real `$STATE/opslog` and `callorder.log`, and a failed snapshot or
  copy fails the section by name instead of being masked by cleanup.
  Eleven new `egl362` assertions cover those paths, including an
  end-to-end `:0443` revocation and a survivor that must fail closed.

## 0.9.0 - 2026-10-23

> **Operator-important changes:**
>
> **Action required:**
> 1. **Rebuild the gateway image to pick up the openssl and xz-utils
>    security fixes (DSA-6531-1, DSA-6549-1, October 2026).** A kit
>    upgrade alone does **not** patch a running gateway. Run the
>    commands **as each workload account** (not root — the image is
>    per-account), then replace every gateway profile in that account:
>    ```sh
>    sudo -iu <workload-account>
>    ```
>    then
>    ```sh
>    egresslock build-gateway --force && egresslock ensure --replace-gateway <profile>
>    ```
>    Rebuild once per account, and repeat `--replace-gateway` for every
>    gateway profile in it. Until then, running gateways keep the old
>    base; see
>    [The gateway image](docs/reference/gateway-image.md#rebuild-and-replace-the-gateway).
> 2. **Security — if you built the `egl-base` example image before
>    2026-10-14, rebuild it in each `workload account` (account with
>    egresslock profiles) to get the latest security patches.**
>    Versions of curl in the image build prior
>    to that have a security vulnerability (CVE-2026-92392; Debian
>    DSA-6558-1). Run the image building helper **as the workload
>    account** (not root — the image is per-account):
>    ```sh
>    sudo -iu <workload-account>
>    ```
>    then
>    ```sh
>    /usr/share/egresslock/examples/egl-base/build-egl-base --force
>    ```
>    If you are using the `egl-base` image, you should run this command,
>    even if you don't upgrade to v0.9.0. You can skip this if you never built
>    `egl-base`.
> 3. **Config path option has been removed**
>    - The `egresslock --config <file>` option and the `EGRESSLOCK_CONF`
>    environment variable have been removed to simplify commands and
>    improve security; `egresslock` now always expects a profile's config at 
>    `<account-home>/.config/egresslock/<profile>.conf`, account home from
>    `getent passwd`.
>    - **If you used a custom path for `--config or EGRESSLOCK_CONF`** you must
>    move the files to `<account-home>/.config/egresslock/` and no longer
>    use those options.
>    - **If you used the standard path but still specified `--config or
>    EGRESSLOCK_CONF`**, simply don't use the options any more.
> 4. **.conf files no longer allow multiple `profile` blocks.** It is
>    unlikely you did so, but if you hand-edited a .conf to add added
>    multiple profiles into one file, split them into one `<name>.conf`
>    per profile.
>
> **Important but no action required:**
> 1. **Drift warnings from `allow-host` entries can now be resolved.**
>   The fix depends on the shape of the name's DNS answer:
>    - **(a) several A records in one answer, the order rotating:**
>   `egresslock verify` used to warn `drift:` every cycle because only the
>   first address was pinned; it now pins the whole answer, so the warning
>   stops once you run `egresslock ensure <profile>`.
>    - **(b) one A record drawn from a rotating pool, the value changing
>   over time** (e.g. `github.com` over SSH): a single-address answer has
>   no stable set to pin, so it stays a documented workaround — see
>   [Rotating names](docs/reference/rotating-names.md).
> 2. Setup commands have been changed and new ones added to simplify
>   install steps. Updated/changed steps can be found on readme, install
>   guides, and help text. `sudo egresslock-setup init`, 
>   `sudo egresslock-setup import`, and `sudo egresslock-setup help`
> 3. New `egresslock` commands: `egresslock help <command>`,
>    `egresslock drop-unauthorized`, and `egresslock proxy-env --out`;
> 4. Other important changes are listed below.

### Security

- **`egresslock disallow-host` ends every revoked flow it can observe, and
  proves it** — old DNS addresses, the peer-direction conntrack entry, and
  half-closed or still-starting flows — keeps connections another remaining
  rule still authorizes, and refuses with a named error instead of a bare
  `removed:` when it cannot prove severance. One accepted gap behind a green
  `removed:` (0.9.0): a packet accepted just before the swap but recorded in
  conntrack only after the check runs is invisible to the check — in that
  sub-second window one flow can still finish behind a green `removed:`.
- **A failed `egresslock disallow-host` recovers.** It puts the rule
  back when it can, or names the state and prints `egresslock
  drop-unauthorized <profile> <port>` — one idempotent command that ends
  the leftover revoked flows and keeps the still-allowed ones.
- **`egresslock` serializes profile-mutating commands** under one
  account-wide lock (`ensure`, `allow`, `disallow`, `allow-host`,
  `disallow-host`, `teardown`, `init`), so two can no longer race or undo
  each other; tune the wait with `EGRESSLOCK_LOCK_WAIT`.
- **Gateway base refreshed for DSA-6531-1 (openssl) and DSA-6549-1
  (xz-utils / liblzma5).** The pinned `debian:13-slim` digest now
  carries `libssl3t64 3.5.7-1~deb13u3` and
  `liblzma5 5.8.1-1+deb13u2`.
  A kit upgrade alone does not patch a running gateway — see the
  action-required item 1 above.

### New features

- **`allow-host` pins up to 16 addresses, not just one.** A profile that
  allows a name resolving to several addresses now pins the whole answer
  (deduplicated, sorted) instead of only the first record — so
  `egresslock verify` stops warning `drift:` when the resolver merely
  reorders the records, and every pinned member is reachable. A larger
  answer truncates to 16 with a named `note:`. Existing profiles pick
  this up on their next `egresslock ensure <profile>`.

### Command syntax changes

- **(new)** `egresslock-setup import --account <acct> --from <conf>`
  copies a profile pair (conf + allowlist) into an account without
  clobbering: it stages the files as the account, validates them with the
  deployed engine, commits allowlist-first, and never touches
  `unit.env`, linger, or the timer.
- **(new)** `egresslock drop-unauthorized <profile> <port>` ends the
  leftover connections a revocation could not clear and checks none
  remain; safe to re-run.
- **(new)** `egresslock help <command>` (plus `egresslock help config`
  and `egresslock help env`) prints one command's flags and examples;
  `egresslock --help` is now a short command index.
- **(new)** `egresslock proxy-env <profile> --out` writes the proxy env
  file (mode 0600) under your runtime dir and prints its path, so
  `podman run --env-file="$(egresslock proxy-env <profile> --out)"`
  replaces the `egresslock proxy-env <profile> > <file>` redirect you had
  to write yourself; `--out=<path>` writes elsewhere and is refused if
  the directory is world-writable.
- **(changed)** `egresslock-setup init` is now pathless: it wires the
  conf(s) already in the fixed confdir and, with `--enable`, arms linger
  + the verify timer. Use `--from <conf>` (or `import` first) when the
  conf is not in place yet.
- **(changed)** `egresslock-setup` now takes verbs (`init`, `doctor`,
  `build-gateway`, `apparmor add|remove|check`, `help`); the legacy flag
  forms (`--doctor`, `--build-gateway`, `--apparmor-*`) keep working.
- **(removed)** `egresslock --config <file>` and `EGRESSLOCK_CONF` — see
  *Action required*.

### Changed

- **`egresslock-setup` ends with a next-step block** (become the account,
  build the profile, verify) and the gateway build is quiet by default —
  one line, with the full output in
  `~/.config/egresslock/gateway-build.log` (last lines shown on failure).
- **Removed the one-time pre-rename compatibility code** carried since
  the product rename: the config-directory migration and its
  both-directories refusal, the legacy unit/prefix sweeps in
  `install-kit.sh`/`uninstall-kit.sh` and the `.deb` postinst, the
  leftover-kit warning, `EGRESSLOCK_LEGACY_PREFIX`, and stale
  `agent_policy` table handling. `/tmp` scratch files are now
  `egresslock-*`. Current installs need no action; a host still on the
  old config directory gets the normal missing-config error (move the
  files by hand), and a leftover pre-rename timer enablement shows as a
  doctor problem.

### Fixed

- **`egresslock-setup doctor` diagnoses a failed verify unit instead of
  sending you to an empty journal.** It checks whether the account's
  verify timer is armed first, names the real cause (a timer that could
  not start versus a verify run that failed), shows a failed verify
  service's last and next run, and prints a runnable clear/re-arm
  command plus the check that proves the fix. A disabled, masked, or
  static timer is named as such; the timer journal is shown only when
  an enabled timer fails to start, and the service journal on service
  failures. A 203/EXEC already explained by the verify-unit row is a
  note, not a second problem. No configuration change or action is
  needed.
- **`egresslock denied <profile>` showed only the oldest 8 MB of the
  gateway access log.** It now reads the newest bytes with a 32 MB
  default, so the most recent denials are the ones shown; change the cap
  with `EGRESSLOCK_DENIED_MAX_BYTES` (smaller reads less, `0` reads the
  whole log).
- **`egresslock denied <profile>` now also lists Squid
  `TCP_DENIED_ABORTED/403`** CONNECT denies that were previously
  invisible.
- **`egresslock-setup doctor` output is actionable as printed:** real
  unit names, runnable `journalctl` hints (bounded with `-n 20`), a
  one-line health summary, and `--account` scoping.
- **`egresslock doctor` no longer misreads Podman's `<no value>` base
  label** — `base unknown (pre-label image)` replaces a false `stale:`
  row.
- **`egresslock verify` prints the real cause** of a gateway exec
  failure instead of claiming an invalid Squid config.
- **The `egresslock-setup` AppArmor hint is shorter** and prints only
  when wiring an account.
- **A torn starter conf pair is refused** with the missing path and fix,
  never silently healed.
- **One `egresslock ensure <profile>` recovers from an unclean
  rootless-runtime stop** (retries the wedged container removal).
- **`egresslock-setup doctor` rows carry `OK:`/`PROBLEM:`/`NOTE:`
  tokens.**
- **First-run gateway builds use docker image format** — the HEALTHCHECK
  warning is gone and the healthcheck is honored.

### Docs

- **Threat model:** states what live testing confirmed for `allow-host`
  pins and profile isolation, and names bash `/dev/tcp` / `/dev/udp` as
  proxy-ignoring clients.
- **Corrections:** install-walk file modes, the delete-profile `.pins`
  move, and the `allow`/`disallow` pages now state the gateway-restart
  session severance.
- **New [Rotating names](docs/reference/rotating-names.md) reference**
  and worked [GitHub recipe](examples/recipes/github.md) for names whose
  DNS rotates a single address; the `drift:` troubleshooting guidance
  names the case.
- **Recipes:** the opencode/hermes in-container `apt` steps now carry the
  capabilities they need under `--cap-drop=all`.
- **New reference page: [File
  locations](docs/reference/file-locations.md)** — where egresslock keeps
  its files, with the mode and what removes or regenerates each.
- **New troubleshooting page: [Revoking an allow-host rule whose name no
  longer resolves](docs/troubleshooting/revocation-name-gone.md).**
- **New recipe: [deploy one conf+allowlist pair across multiple servers
  with `egresslock-setup import`](examples/recipes/fleet-deploy.md)** —
  stage one pair, run root `import`/`init` per host, then the
  account-side `ensure` that applies a re-pin.

### Internal

- **Code comments in the shipped scripts were corrected and tightened**
  for accuracy and brevity; no behavior change.
- **`bash tests/run.sh --track fast`** skips registered slow sections
  (the default battery and the pre-release gate still run everything);
  low-value tests pruned; per-section timings recorded.
- **Test mocks no longer fork `basename`/`mkdir` on hot paths** — the
  engine battery runs ~33% faster.

## 0.8.0 - 2026-10-10

> **Operator-important changes:**
>
> **Action required:**
> - **Rebuild the gateway image to pick up the openssl security
>   fix (DSA-6531-1, October 2026).** A kit upgrade alone does
>   **not** patch a running gateway. Rebuild and replace per
>   [The gateway image](docs/reference/gateway-image.md#rebuild-and-replace-the-gateway);
>   until then, running gateways keep the old base.
> - **Make sure your workload launchers use the hardened flags.**
>   Every production `podman run` should carry `--cap-drop=all` and
>   `--security-opt=no-new-privileges` (add `--userns=keep-id` and
>   `--read-only` where compatible). Egresslock's policy confines
>   network egress; it does not harden the workload's capabilities or
>   filesystem — a workload with extra capabilities can act outside the
>   policy. The threat model's launcher obligation assumes these flags
>   are in place; the shipped recipes now model it. Update any launcher
>   you built from an earlier recipe, and confirm your own. See
>   [container hardening](docs/reference/container-hardening.md). The
>   minimal `podman run` in the quickstarts teaches the policy loop, not
>   a production launcher.

### Added

- **New shared example image `egl-base` ships with the kit.** The
  quickstarts now use one local example image, built from the same
  pinned Debian base as the gateway, with ssh, curl, dig, ping and
  rsync included. The README builds it as a numbered step, via a helper at
  `examples/egl-base/build-egl-base` that reports whether
  `localhost/egl-base:latest` is missing, current, or built from an
  older Debian base, and rebuilds it when needed (re-run it after a kit
  upgrade whose notes move the base pin). Build it once per account:
  `podman build -t localhost/egl-base:latest
  /usr/share/egresslock/examples/egl-base` (prefix installs:
  `/opt/egresslock/examples/egl-base`). No action required unless you
  follow the quickstarts.

- **New `egresslock build-gateway` — rebuild the gateway image without
  root.** Run it in your account's own shell (no root, no `--account`)
  and it builds from the deployed gateway context next to the engine.
  If the image is missing or was built from an older base pin, it
  builds; if it already matches the deployed pin it prints an explicit
  up-to-date line (`--force` rebuilds anyway — the squid package is
  deliberately unpinned, so a same-pin rebuild can take squid security
  updates). `egresslock-setup --build-gateway` keeps working and now
  delegates to the same command. No user action needed — additive; the
  old command now rebuilds a stale image instead of silently skipping
  it. A running gateway is not replaced: after a rebuild, run
  `egresslock ensure --replace-gateway <profile>` (below).

- **New `egresslock ensure --replace-gateway <profile>` — easily
  replace a running gateway.** After `egresslock build-gateway` (or
  `build-gateway --force`), run `egresslock ensure --replace-gateway
  <profile>` to start a new gateway container from the current image.
  That replacement drops the profile's proxied sessions until the new
  gateway answers; ensure prints a stderr notice. A missing or unsafe
  target image is refused **before** removing the running gateway
  container (earlier ensure steps — network / anchor / nft / pins —
  are not undone). Duplicate `--replace-gateway` is a usage error.
  Plain `egresslock ensure <profile>` is unchanged: a healthy gateway is
  not replaced. `allow` / `disallow` / starting an agent never pass
  this flag. Action required only when a release note tells you to
  rebuild the gateway: after upgrading the kit, run the two commands.
  Custom `EGRESSLOCK_GW_IMAGE` remains per-invocation — set it on the
  `--replace-gateway` ensure if you use a non-default image.

- **`egresslock doctor` now shows the gateway image's base and flags a
  stale image.** The `gateway image:` row reports the base digest the
  image was built from (and its build date), and prints `stale: base
  pin moved` when the installed kit's deployed pin expects a different
  base — the same check `sudo egresslock-setup --doctor --account
  <acct>` already showed, now available in the account shell with no
  root. Advisory only: exit codes are unchanged, and a missing image is
  information, not an error. No action on install; when the release
  notes say the base moved, rebuild with `egresslock build-gateway` and
  replace the running gateway — see [The gateway
  image](docs/reference/gateway-image.md#rebuild-and-replace-the-gateway).

### Security

- **A failed `ensure` now removes the bad kit container instead of
  leaving it running.** When the live-hardening assertion on the
  gateway or the anchor detects a wrong or unreadable capability state,
  `ensure` force-removes that container (`podman rm -f`) before failing
  closed. Previously it reported the failure but left the
  `--restart=always` container alive — including the gateway sitting on
  the policy's egress-exemption path. If the removal itself fails, the
  error names the runtime error and the exact manual
  `podman rm -f <name>` command; the exit code is unchanged (1).
  `verify` stays read-only and only reports the bad state.
- **Gateway base refreshed for DSA-6531-1 (openssl).** The pinned
  `debian:13-slim` digest now carries `libssl3t64 3.5.7-1~deb13u3`.
  A kit upgrade alone does not patch a running gateway — see the
  action-required item above.

### Docs

- **Recipe launches are gated on the preflight.** Every recipe now
  chains `egresslock ensure <profile> && egresslock verify <profile>
  && podman run …`, so a failed check stops the launch instead of
  continuing unprotected. Re-copy the block if you kept an earlier
  copy. The rule is stated in [container
  hardening](docs/reference/container-hardening.md).

- **Shipped examples use consistent baseline hardening.** The recipe
  set recommends `--cap-drop=all`,
  `--security-opt=no-new-privileges`, and `--userns=keep-id`
  (read-only where compatible), plus a single hardening-defaults
  reference.
- **Threat model: the T9-neighbor clause is hedged.** The clause now
  carries the "flags passed are not flags honored" caveat for the
  CVE-2026-94603 discard class.
- **The gateway image's maintenance story is now documented in one
  place.** When to rebuild, what the doctor's `stale:` means, and the
  rebuild/replace steps live on
  [The gateway image](docs/reference/gateway-image.md); install,
  upgrade, uninstall, container hardening, and the doctor output link
  it. No behavior change; no action needed.
- **Threat model T9 wording is honest about capabilities.** The T9
  row and the cap-drop guidance now name the capability each
  technique needs: adding an interface address needs
  `CAP_NET_ADMIN`, absent from the tested default set; creating the
  tested `AF_PACKET`/`SOCK_RAW` socket under plain defaults returned
  `EPERM` in the tested lane. The cap-drop guidance is precise:
  `--cap-drop=all` drops defaults without neutralizing an explicit
  `--cap-add`. No operator action; the cap-drop obligation is
  unchanged.
- **Quickstart and setup docs were revised for readers.** Several pages
  were simplified and focused on the task at hand. No action required.
- **Uninstall guide now leads with the `.deb` path.** For a `.deb`
  install, disable the account's verify timer
  (`sudo systemctl disable --now egresslock-verify@<account>.timer`)
  then `sudo apt remove egresslock`; the checkout `uninstall-kit.sh`
  path is the manual/prefix variant. The recipes now state the two
  safety prerequisites: stop and remove every workload attached to a
  kit network before runtime teardown (teardown deletes the kit's nft
  enforcement and does not remove non-kit-named workloads), and run
  teardown for EVERY account with kit runtime — not only the timer
  accounts — before the host-global AppArmor unapply and package or
  prefix removal. Account examples now create a password-disabled
  service account (`adduser --disabled-password`). No action
  required — existing installs are unchanged until you next
  uninstall.

### Fixed

- **`disallow-host` no longer false-fails when the rootless netns
  lacks `/proc/net/nf_conntrack`.** The severance proof now reads
  the conntrack table over ctnetlink (`conntrack -L`) — the same
  interface as the revocation probe and flush — so the command
  completes with `removed:` instead of `ct unproven`. When the
  flush deletes nothing, there is no `warn: ... failed`. No action
  required.

- **Command usage errors now surface before config errors.** An
  invalid invocation (unknown or duplicate flag, missing/extra
  argument, bad destination) reports its usage error and exits 2
  even when the profile config is missing, malformed, or
  unreadable. Valid invocations are unchanged; a missing config
  still exits 2 with `no profile config`, and a broken config still
  fails closed. No action required.

## 0.7.0 - 2026-10-01

> **Operator-important changes:**
>
> **Action required:**
> - **None for a default install** — the kit-built gateway and the
>   digest-pinned anchor fallback do not carry a checkpoint
>   annotation. Stop reading here unless you override the kit
>   images (`EGRESSLOCK_GW_IMAGE`, `EGRESSLOCK_ANCHOR_IMAGE`, or
>   an unpinned `localhost/base:latest` in the account store). A
>   checkpoint-annotated override now fails `ensure` closed with
>   a named error — replace the image. Optional check:
>   `egresslock ensure <profile>`.

> **Behavior changes:**
> - **Kit containers now refuse checkpoint-annotated images and
>   assert their live hardening** (CVE-2026-94603 /
>   GHSA-2cvf-wqm6-wr9g). `ensure` and both `verify` verbs fail
>   closed, named, when a kit image — gateway or anchor, including
>   `EGRESSLOCK_GW_IMAGE` / `EGRESSLOCK_ANCHOR_IMAGE` overrides —
>   carries the annotation
>   `io.podman.annotations.checkpoint.runtime.name`, or when the
>   live capability state of a kit container reads wrong or
>   unreadable (in-container `CapEff` / `NoNewPrivs`, read from the
>   container's PID 1). A running kit container whose live hardening
>   is wrong is replaced by the next `ensure`, not blessed. Override
>   images must provide `cat` for the live read — a missing `cat`
>   is a named failure, never a skip.
> - **Fresh-account first `ensure` now pulls the anchor's resolved
>   image before inspecting it** (the same pull `podman run` already
>   performed, moved ahead of the new annotation check); a failed
>   pull fails closed with a named manual-pull instruction.

### Security

- **CVE-2026-94603 / GHSA-2cvf-wqm6-wr9g — checkpoint-annotation
  images and discarded sandbox flags.** The kit now refuses to run
  its own gateway/anchor images when they carry the
  container-checkpoint annotation, and asserts the launch-time
  hardening pair (`--cap-drop=all`,
  `--security-opt=no-new-privileges`) live on both kit containers at
  `ensure` and on both `verify` verbs — the assertion reads the
  container's own PID 1, not `podman inspect`, which this CVE
  invalidates as an oracle. The annotation-triggered checkpoint
  interpretation is live-observed in the kit's VM lane (guest Podman
  5.4.2, in the advisory range: a benign annotated image was treated
  as a checkpoint and failed at the restore import); the silent
  flag-discard end state and the affected range / fixed floor
  (≥ 5.8.8 / 6.1.3) are per the advisory — not observed or confirmed
  from this tree. Workload launchers remain the operator's
  obligation; the kit ships no workload preflight.

### Docs

- Threat model: the cap-drop operator obligation now records that
  **flags passed are not flags honored**, with the same
  live-observed / advisory split as above; the T9 row notes that a
  silently discarded workload cap-drop (not observed from this tree)
  would make the recorded residual reachable with no operator-cap
  violation. Overview and release checklist mirror the hedge; the
  stale claim that the kit enforces the pair "only on the gateway"
  is fixed (the anchor is covered too).

### Internal

- Test scripts derive the release base from `VERSION_BASE` instead
  of hardcoding it.
- Docs ship-gate path containment hardened: normalized link targets
  outside the tree root are rejected.
- Real-host smoke matrix for the runtime seam (live Podman / pasta
  spine; operator live pass green; private tree only).

## 0.6.0 - 2026-09-28

> **Operator-important changes:**
>
> **Action required:**
> - **`rule public-only` is removed.** Most confs need no action —
>   the kit never created this rule; if you didn't add
>   `rule public-only` to your conf by hand, you can stop reading
>   here. If you did, delete the line and run
>   `egresslock ensure <profile>` (until then, every engine
>   command fails closed at parse: `unknown rule kind
>   'public-only'`). There is no like-for-like replacement for
>   "accept all public IPv4" — build a similar policy by adding
>   each destination individually with `allow` (allowlist) /
>   `allow-host` (direct).
>
> **Behavior changes:**
> - **Clearer error messages.** Engine messages now say what went
>   wrong in plain words, instead of citing inscrutable codes.
> - **Better error message when `disallow-host` cannot confirm the
>   old connection is really dead.** It now tells you the exact
>   state and prints the command that finishes the job by hand,
>   instead of the old dead "retry disallow-host" hint.
> - **The threat model's T14 accepted risk (the `public-only` drop
>   set is narrower than all special-use ranges) is retired:** the
>   mode is gone, so the risk no longer exists to accept.

### Internal

- **Runtime seam.** Every Podman invocation now goes through a small
  adapter layer in the engine instead of being scattered across
  command paths. Podman-only today; the seam exists so a second
  container runtime can be added later without touching policy
  logic.
- **In-file decomposition.** The engine, setup, and doctor paths
  were split into smaller per-step helpers (config loading, ensure,
  teardown, denied listing, doctor kit checks). No behavior change —
  outputs are byte-identical, and the test battery
  (`bash tests/run.sh`) pins the order.

## 0.5.0 - 2026-09-24

> **Operator-important changes:**
>
> **Action required:**
> - **New dependency: `conntrack`.** The kit now requires the
>   `conntrack` package (used by `disallow-host` to sever revoked
>   direct flows immediately). Install it with the other requirements:
>   `sudo apt-get install -y podman netavark nftables conntrack`.
> - **Do NOT run workloads with `--network=container:<gateway>` or
>   `--network=host`.** Those network modes bypass the profile policy
>   (the container shares the gateway's netns or the host network and
>   can reach outside the allowlist). The threat model now names these
>   as operator obligations — attach workloads to the profile network
>   only.
> - **Run `egresslock ensure <profile>` once per profile that uses
>   `allow-host` after this upgrade.** `verify` now checks allow-host
>   pins against an ensure-time record; the record is written on the
>   first `ensure` after upgrading. Until then, `verify` fails closed
>   with a re-ensure hint. Profiles with no allow-host pins are
>   exempt — no record is needed and `verify` stays silent.
> - **Trailing-dot allowlist entries are rejected** (`name.` no longer
>   silently accepted). If you have such an entry, `allow`/`ensure`
>   will now fail closed with a named error — remove the trailing dot.
> - **IP-literal proxy requests are now denied, even when the IP's
>   reverse-DNS name is allowlisted.** The gateway no longer adopts
>   rDNS for IP-literal CONNECTs — the name allowlist only ever
>   matches hostnames, never IPs. Example: if you had
>   `curl -x http://gateway http://192.0.2.1:8080/` working because
>   `192.0.2.1` reverse-resolves to an allowlisted name, it is now
>   denied (403). To pin an address, use the address-pin mechanism:
>   `egresslock allow-host <profile> 192.0.2.1:8080`.
>
> **Behavior changes:**
> - **`disallow-host` now severs established direct flows at once.**
>   Revoking a pin previously left flows alive until conntrack expiry
>   (~5 days); now the mutator kills them immediately (and fails
>   loudly if it cannot prove severance). If you rely on a grace
>   window after revoking pins, note this change.
> - **After a reboot**, `verify` (and the drift timer) now report the
>   unpolicied state by name ("network exists but policy does not —
>   run: `egresslock ensure <profile>`") instead of failing
>   generically.

### Security

All items below are findings from the adversarial live-testing
program (tier-2 batteries), confirmed live, with the fix shipped in
this release. Severity per the finding record:

- **HIGH — cross-profile source spoof.** A co-located privileged
  sibling could no longer be used to route cross-profile traffic:
  saddr-keyed accepts are now scoped to the profile's own bridge (a
  packet arriving on another profile's bridge no longer matches), and
  a counted anti-spoof drop closes the cross-profile source-spoof
  path.
- **HIGH — rDNS relay through the gateway.** An attacker-controlled
  PTR record could relay TCP through the gateway when the
  IP-literal's reverse-DNS name matched an allowlisted entry; the
  generated `dstdomain` ACLs now carry `-n`, so the proxy never
  adopts rDNS for IP-literal requests.
- **HIGH — revoked pins kept serving established flows.**
  `disallow-host` left flows alive after revocation — a fail-open on
  the documented kill-switch: revoked pins kept serving existing
  flows until conntrack expiry (~5 days), invisible to a green
  `verify`. Revocation is now a real kill-switch: the mutator deletes
  the revoked destination's conntrack entries after the atomic
  ruleset swap and proves the data-path state is gone before printing
  `removed:`. Missing `conntrack` tooling aborts with nothing changed
  — never a silent lie.
- **HIGH — tampered allow-host pins passed verify.** An in-place
  chain edit rekeying a live pin's address went undetected (drift-warn
  only). `ensure` now records installed pin addresses, and `verify`
  fails closed with a named error when the live chain diverges from
  the record.
- **MEDIUM — policy silently absent after reboot.** A persisted
  profile network could carry no policy after reboot while `verify`
  failed generically. `verify` (and the drift timer) now name the
  stale-unpolicied state and point at `egresslock ensure <profile>`.

### Fixes

- **Trailing-dot allowlist entries** (e.g. `example.test.`) were
  accepted by the grammar but could never match — a silently dead
  allowlist line. They are now rejected with a named error.

### Added

- Documented as a first-class troubleshooting path: the `read-timeout`
  knob for long non-streaming calls (slow local inference), with a
  dedicated recipe and a rewritten, simpler troubleshooting page.

### Docs

- Threat model now names operator obligations for network modes
  (`--network=container:<gateway>`, `--network=host`) and narrows
  several earlier claims.
- Added local-LLM setup tips, including the `read-timeout` knob for
  long silent inference calls.

## 0.4.0 - 2026-09-21

### Security

- A co-located container holding elevated capabilities could bypass
  the egress policy by spoofing the gateway's source IP address. The
  gateway exemption is now bound to the gateway's MAC address as well,
  so the gateway IP alone no longer satisfies it.

### Fixes

- `ensure` on an already-converged profile no longer restarts gateways
  or severs proxied sessions — an unchanged profile is a no-op.
- First-time policy creation is now a single atomic nft transaction:
  no unprotected window between creating the policy and installing its
  rules.
- The drift-check timer now verifies all profiles in the account
  confdir, not just the wired one.
- `allow-host` with an unresolvable name fails with one clean error
  plus a remediation hint instead of raw nft output.

### Added

- New per-profile conf knob `read-timeout <seconds>` (default 900,
  always emitted) for long silent non-streaming calls through the
  proxy.
- Commands now disclose which config and profiles they resolved to on
  stderr — every time, including piped output.

### Kit

- Shipped systemd units carry generated-file/do-not-modify comments,
  and the deb installer discloses every systemd unit mutation it
  performs.

### Docs

- Threat-model updated with live adversarial-probe evidence; new
  host-service connectivity page.

## 0.3.0 - 2026-09-19

### Security

- First-create ordering hardening: starts the anchor before
  installing policy, creates the profile chain with its rules in one
  transaction, and installs policy before gateway startup. This
  removes the previous empty-chain and gateway-start exposure; the
  remaining bootstrap race before policy installation is tracked
  separately.
- Threat-model honesty pass: the docs now state plainly what the
  gateway does and does not defend against (DNS/egress enforcement
  is not host-compromise protection), instead of implying stronger
  isolation than is delivered.

### Fixes

- Uninstall hardening: the removal paths are constrained and the
  `--prefix` value is charset-validated, so a malformed prefix can
  no longer widen what gets deleted.
- Co-install guard: installing the `.deb` where an explicit-prefix
  deploy already owns the shared tree now fails closed with an
  explanation instead of silently shadowing it.

### Tests / packaging

- `egresslock-setup --doctor` gained verify-unit health rows: shadow
  detection for stray `/etc` unit fragments, ExecStart-target
  mismatch, failed instances, and timer wiring for the periodic
  re-verify service.
- Test-battery growth across the engine and kit suites; on the
  public tree the cases that need private-tree fixtures skip with a
  named `SKIP` line by design.

## 0.2.0 - 2026-09-16

### Tests / packaging

- Hermetic test battery: the suites no longer hang or read the real
  host (package database, `/usr/bin` guard, nftables, pasta,
  AppArmor status, user-namespace probes). The public tree runs the
  same harness, skipping private-tree fixtures by name.
- Bounded network-namespace probes: a wedged rootless-netns call is
  a named 5-second failure instead of an indefinite hang during
  ensure / verify / doctor; `timeout(1)` (coreutils) is required and
  named when missing.
- Explicit-prefix deploys fail closed instead of silently consuming
  a co-installed `.deb`'s shared tree.
- `EGRESSLOCK_UB_BIN` / `EGRESSLOCK_USERNS_SYSCTL` environment hooks
  for test harnesses — no-ops when unset.

## 0.1.1 - 2026-09-12

Tests-only hotfix: the shipped test suite invoked packaging and
internal files that are deliberately not published with the snapshot;
the affected cases now skip cleanly when those files are absent, so
`bash tests/run.sh` is green on the public tree. The version base
stayed `0.1.0` — this release exists as the corresponding public
snapshot commit only (no tag was minted).

## 0.1.0 - 2026-09-12

Initial release: the egresslock engine (per-profile nftables egress
policy, allowlist-driven, fail-closed by default), rootless Podman
gateway/anchor runtime, install/uninstall kit (`.deb` and
explicit-prefix paths), gateway container image, AppArmor profile,
systemd verify units and timer, and the mock test battery.
