# How to: migrate from v0.15 to v0.16

`v0.16` replaces the flat profile layout with per-profile directories.
An account that still has the old flat files fails closed (exit 2) on
every profile-reading command until it is migrated. Fresh `v0.16`
installs need no migration; this page is for an existing account
upgraded from `v0.15` or earlier.

> **Before you start**
>
> 1. the new kit is installed and `egresslock --version` reports
>    `v0.16` or newer
> 2. run the migration as the egresslock account, never root
> 3. keep `~/.config/egresslock/.bak-v0.15/` until you are sure you will
>    not downgrade to `v0.15` (step 3)

### 1. What changed

- **v0.15 (flat):** `~/.config/egresslock/<profile>.conf` +
  `<profile>-allowlist`, plus `<profile>.pins`, `<profile>.revoke-pending`,
  and `gateway-build.log`
- **v0.16:** per-profile directories `~/.config/egresslock/profiles/<name>/`,
  with account state under `~/.local/state/egresslock/profiles/<name>/`

Run the migration once after installing the new build: it converts all
profiles, moves the state records, and archives the old flat files under
`~/.config/egresslock/.bak-v0.15/` (never deletes them).

### 2. Run the migration

Both runs happen as the account — the script refuses root. Preview
first, then run for real.

**Preview — `--dry-run` (recommended first).** It runs the same
preflight checks and full staging pass as a real run, in a temporary
directory, and prints what a real run would do. Nothing in the account
home is created or modified:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh --dry-run
```

<details><summary>Expected output:</summary>
one profile `main` with state to migrate. A profile with no `.pins` or
non-empty `.revoke-pending` omits the `would migrate state` line;
`gateway-build.log`, retired `rule gateway-only` lines, and orphan
files each add their own line when present:

<pre>
$ sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh --dry-run
migrate: validating and staging profile 'main'...
migrate: dry-run: would create profile 'main' at '/home/<account>/.config/egresslock/profiles/main/'
migrate: dry-run: would migrate state for profile 'main' -> '/home/<account>/.local/state/egresslock/profiles/main/'
migrate: dry-run: would archive legacy v0.15 flat files at '/home/<account>/.config/egresslock/.bak-v0.15/'
migrate: dry-run complete — no files were changed.
</pre>
</details>

**Real run:**

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh
```

<details><summary>Expected output:</summary>
the same account as the dry run above, shown with one proxy entry
(`api.example.test:443`) and one direct rule (`git.example.test:2222`);
your account's own list table and allowlist entries appear between
`migrate: validating migrated account with egresslock...` and the
closing summary. `gateway-build.log`, retired `rule gateway-only`
lines, and orphan files each add their own progress line when present:

<pre>
$ sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh
migrate: validating and staging profile 'main'...
migrate: committing profile 'main' -> '/home/<account>/.config/egresslock/profiles/main/'
migrate: migrating state for profile 'main' -> '/home/<account>/.local/state/egresslock/profiles/main/'
migrate: archiving legacy v0.15 files -> '/home/<account>/.config/egresslock/.bak-v0.15/'
migrate: validating migrated account with egresslock...
NAME           NETWORK                SUBNET
main           egresslock-main        10.199.0.0/24
profile 'main' — 1 proxy entries from the allowlist file (the proxy resolves each entry per request):
api.example.test:443
profile 'main' — 1 direct entries from the direct.allowlist (pinned to addresses at ensure; traffic is not proxied):
git.example.test:2222
migrate: migrated profile(s): main
migrate: legacy v0.15 flat files archived at '/home/<account>/.config/egresslock/.bak-v0.15/'
migrate: next steps: run 'egresslock doctor' and 'egresslock verify all' as the account
</pre>
</details>

Prefix installs: both runs use the same script at
`$PREFIX/scripts/migrate-v015-to-v016.sh` (for example
`/opt/egresslock/scripts/migrate-v015-to-v016.sh`).

<details><summary>What a real run does</summary>

- serializes on the account engine lock, then probes the `egresslock`
  binary (`v0.16` or newer)
- checks that the account home, `.config/egresslock`, `profiles/`, and any
  existing backup directory are readable and searchable, failing closed on
  permission errors instead of treating the account as empty
- validates and stages every profile before touching live files —
  refusing symlinked sources, unexpected directives, pre-existing
  destinations, a conflicting unfinished pending-revocation record, UTF-8
  BOMs, and invalid proxy allowlist entries (including IPv4 literals,
  malformed hosts/ports, and `${VAR}` interpolation)
- writes a durable `0600` migration manifest at
  `~/.config/egresslock/.bak-v0.15/.migrate-manifest`, marks the commit with
  `.migrate-in-progress`, and writes the new profile layout; copies pins
  and `revoke-pending` under `~/.local/state/egresslock/profiles/<name>/`
  (and `gateway-build.log` to `~/.local/state/egresslock/`) via atomic,
  synced copies
- archives every old flat file under `~/.config/egresslock/.bak-v0.15/`
  (never deletes them), moving all non-`.conf` files first and `*.conf`
  files last
- verifies the archive against the manifest, atomically switches to the
  `.migrate-validating` marker, and validates the result with
  `egresslock list` and `egresslock allowlist`; prints a `migrate:`
  progress line at each phase and profile boundary

Normalization and edge cases:

- retired v0.15 `rule gateway-only` lines (which had no effect) are
  accepted and dropped from the migrated layout; proxy-allowlist entries
  keep v0.15's whitespace-stripped semantics with CRLF line endings
  normalized, and rule comment separators are normalized to one space so
  the emitted files match the v1 grammar
- orphan flat artifacts with no matching `<name>.conf` are archived under
  `.bak-v0.15/` too; a non-empty orphan `.revoke-pending` still fails closed
- a clean account prints `nothing to migrate` and exits 0 (with a note
  naming any earlier backup), so a re-run is safe
</details>

### 3. Verify and clean up

Verify the migrated account in the account shell:

```sh
# account — you are in the account shell
# prompt: <account>@host:~$

egresslock list
egresslock doctor
egresslock verify all
```

<details><summary>Expected output:</summary>
the migrated account lists its profiles and verifies clean; `doctor`
prints the host health rows (full health walk:
[check-everything](../reference/check-everything.md)):

<pre>
<account>@host:~$ egresslock list
NAME           NETWORK                SUBNET
main           egresslock-main        10.199.0.0/24
<account>@host:~$ egresslock verify all
profile 'main' policy and gateway verified
verify all: 1 profile verified
</pre>
</details>

After those checks are green, remove the backup directory. Keep
`~/.config/egresslock/.bak-v0.15/` until you are sure you will not
downgrade to `v0.15`: it is the only copy of the pre-migration flat
files, and a downgrade needs it to restore the old layout.

```sh
# account — you are in the account shell
# prompt: <account>@host:~$

rm -rf ~/.config/egresslock/.bak-v0.15
```

### 4. Roll back a failed or interrupted migration

If the script's own post-migration validation fails, it exits 1 and
leaves `~/.config/egresslock/.bak-v0.15/` intact with the original flat
files. If the migration is killed or the machine loses power while it
is committing or archiving, a re-run refuses and identifies the
interrupted commit/archival phase instead of treating the directory as a
real earlier backup or declaring success with an incomplete archive. An
empty `.bak-v0.15/` left by a crash before the manifest write (no live
file was moved yet) is removed safely on the next run — previewed by
`--dry-run` without changes.

Do **not** try to manually roll forward a partial or interrupted
migration: an `ENOSPC` or mid-commit kill can leave copied state files
incomplete. Always roll back to the untouched v0.15 originals and
re-run the script so the full conversion and validation run cleanly.

Use the script's manifest-scoped `--rollback` (preview with `--dry-run`
first). It restores only the flat files recorded in
`.bak-v0.15/.migrate-manifest`, moves migrated v0.16 profile/state files
aside under `.rollback-v0.16-<stamp>/` (never deletes them and never
uses `rm -rf`), removes the phase markers and the now-empty backup
directory, and leaves any unrelated v0.16 profiles/state untouched:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh --rollback --dry-run
sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh --rollback
```

Prefix installs use `$PREFIX/scripts/migrate-v015-to-v016.sh` (for
example `/opt/egresslock/scripts/migrate-v015-to-v016.sh`). Nothing is
deleted: the archived flat files are back in `~/.config/egresslock/`,
and the migrated profile directories/state are preserved in the
`.rollback-v0.16-<stamp>/` directories printed by the script. Re-run
the migration script from step 2 after fixing the cause. Stale
`.migrate-stage.<pid>/` directories left by an interrupted run are
removed automatically by the next run. If `--rollback` itself is killed
or the machine loses power, re-run `--rollback` (preview with
`--dry-run`): a private `.rollback-in-progress` marker in
`~/.config/egresslock/` records the preservation stamp and whether the
rollback interrupted an incomplete forward migration, so the re-run
finishes the same restore, reuses the same `.rollback-v0.16-<stamp>/`
directories, and applies the same rollback checks (an interrupted
forward migration's never-committed profile is not misread as a
post-migration policy deletion). While that marker exists, a forward
migration refuses and points back to `--rollback`. If `--rollback` refuses because
post-migration policy/revocation changes were detected, see step 5 for
the reconciliation flow.

### 5. Roll back a successful migration or downgrade to v0.15

**Before running the migration script:** downgrading from `v0.16` back
to `v0.15` is safe — installing `v0.16` makes no changes to accounts,
systemd units, AppArmor, gateway images, or firewall chains, and the
engine fails closed on flat `*.conf`.

**After a successful migration (while `.bak-v0.15/` still exists):**
downgrading back to `v0.15` is safe **only if you roll back the files
first**. The `--rollback` command restores the manifest-listed flat
files, preserves the migrated v0.16 profile directories under
`~/.config/egresslock/.rollback-v0.16-<stamp>/` and migrated state under
`~/.local/state/egresslock/.rollback-v0.16-<stamp>/`, and never deletes
coexisting unrelated v0.16 profiles or state. If the rollback is
interrupted, re-run it to resume from `.rollback-in-progress`. Preview
first:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh --rollback --dry-run
sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh --rollback
```

**Reconcile post-migration changes first.** If you edited the migrated
`profile.conf`, `proxy.allowlist`, or `direct.allowlist` after migration,
or there is a newer/modified non-empty `revoke-pending` record under
`~/.local/state/egresslock/profiles/<name>/`, `--rollback` refuses and
names each changed path. Rolling back immediately would restore
pre-migration permissions and separate the newer revocation/policy
state. Finish pending revocations or record the policy removals so they
can be re-applied on v0.15, then re-run with
`--allow-post-migration-changes`; the newer v0.16 files are still
preserved aside under `.rollback-v0.16-<stamp>/`, never deleted:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh --rollback --allow-post-migration-changes
```

Then install `v0.15`, and as the account run `egresslock verify all`
followed by `egresslock ensure all` (if verify reports networks missing
on a host where they were not preserved, `ensure all` recreates them):

```sh
# account — you are in the account shell
# prompt: <account>@host:~$

egresslock verify all
egresslock ensure all
```

**Warning:** do **not** run a downgraded `v0.15` binary against a
migrated account without rolling back first. `v0.15` only scans flat
`*.conf`, sees zero profiles, and its `teardown all` invites
`teardown --orphans`, which would tear down the migrated account's live
networks and gateways.
