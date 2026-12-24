# Recipe: deploy one profile directory across multiple servers

Goal: build one egresslock profile directory — `profile.conf` plus its
`proxy.allowlist` and optional `direct.allowlist` — deploy the same
profile directory to N matching hosts with root
`egresslock-setup import`, wire each host with `egresslock-setup init`,
and apply it as the service account with `egresslock ensure`; then
re-pin every host from the same staged profile directory when the
policy changes.

There is no egresslock "push" or remote command: "multiple servers"
means your existing config-management tool or SSH loop runs these local
root commands on each host. The recipe documents that loop and its
constraints; it does not add a feature.

## Before you start

- **One profile directory, matching hosts.** The account name is a
  command operand, not part of the files, so one profile directory fits
  every host that uses the same directory name, profile subnet, and
  gateway IP. Hosts that need different values need different profile
  directories — that is a config-management templating concern and is
  out of scope here.
- **The subnet must be free on every host.** `ensure` rejects a profile
  whose subnet overlaps an existing Podman network, and the gateway IP
  must sit inside the subnet — not the network address, not `.1` (the
  bridge gateway), not the last usable address (the anchor). `.2` is
  valid for a `/24`; see
  [the policy reference](../../docs/reference/policy-reference.md#rules-to-keep-straight).
- **Real host root, with mount namespaces.** `import` and `init --from`
  run as actual host root — not container-mapped root — and validate
  the staged profile directory in a private mount namespace. A host or
  wrapper that denies `unshare -m` makes the import refuse before it
  touches the destination (it fails closed). Pathless `init` and
  `doctor` do not need a mount namespace.
- **The source must be readable by the account.** Before any write,
  `import` checks that the target account can read the source profile
  directory and its files. Stage the profile directory at an absolute
  path the service account can read on each host.
- **No passwordless sudo.** `egresslock-setup` takes free-form
  arguments (the account operand, `--from`, `--prefix`), so a `NOPASSWD` rule
  without an exact-argv restriction is equivalent to full root. The kit
  ships no sudoers snippet; run these commands through your existing
  root channel instead. See
  [who runs what](../../docs/reference/who-runs-what.md#root-sudo-and-nopasswd-no-passwordless-root).

## What you end up with

```
# staged once, then copied to every host at the same path
/srv/egress/svc/
  profile.conf
  proxy.allowlist
  direct.allowlist   # optional; absent materializes an empty 0600 file

# on each host after the root step
/home/svc/.config/egresslock/profiles/svc/
  profile.conf
  proxy.allowlist
  direct.allowlist
```

## 1. Stage the profile directory

Write the profile directory once — on your control host or in your
config repo — then distribute its files to `/srv/egress/svc/` on every
host:

```sh
# /srv/egress/svc/profile.conf — one profile, one gateway
schema = 1

[network]
subnet = 10.199.8.0/24
gateway_ip = 10.199.8.2
gateway_port = 3128

# /srv/egress/svc/proxy.allowlist — gateway allowlist
svc.example.test:443
packages.example.test:443

# /srv/egress/svc/direct.allowlist — optional; empty = deny all direct
```

The destination profile name defaults to the source directory basename
(`svc` here; override with `--profile NAME`), and the source must be a
directory (`--from /srv/egress/svc`). `profile.conf` is required,
`proxy.allowlist` is required unless `--allowlist PATH` overrides it,
and `direct.allowlist` is optional: when absent, import materializes an
empty 0600 file. A regular-file `--from` is refused with rc 2 expecting
a profile directory.

`import` takes the account as its positional operand; it is never in the files.
Check the exact flags on the host with `egresslock-setup help import`.

## 2. First deploy on each host

As root on the host (via `sudo` from your own shell, or your
config-management tool's root channel):

```sh
sudo egresslock-setup init svc \
    --from /srv/egress/svc --enable
```

This imports the profile directory, validates it as the account, builds
the gateway image if missing, and enables linger plus the verify timer.
It stops at wiring — the runtime policy is applied by the account step
below.

```sh
sudo -iu svc -- egresslock ensure svc
sudo -iu svc -- egresslock verify svc
```

No `--force` on a first deploy: `import` installs into an absent
destination profile directory, and `init --from` refuses a differing
destination with rc 1, leaving it untouched. A pre-existing starter
(for example the shipped `main` profile when your profile is also
`main`) must be inspected first, then replaced with the re-pin form in
step 3. `init` has no profile force — `--force` is accepted only by
`import` (replacement) and `build-gateway` (rebuild), not by `init`.

`init` validates every profile directory's `profile.conf` and required
`proxy.allowlist` in the account's config directory, and the verify
timer checks every profile with a running anchor — there is no named
mode. That is the right form for a dedicated single-profile account; an
account with several profiles gets every one with a running anchor
checked. For a one-off single-profile runtime check, run
`egresslock verify svc` as the account; to inspect one profile,
`egresslock-setup doctor svc --profile svc`.

If you prefer copy and wiring as separate steps, split it — same
result, still no `--force`:

```sh
sudo egresslock-setup import svc --from /srv/egress/svc
sudo egresslock-setup init svc --enable
```

## 3. Re-pin every host

When the staged profile directory changes — an allowlist entry most
often, `profile.conf` rarely — replace it on each host and re-apply:

```sh
sudo egresslock-setup import svc \
    --from /srv/egress/svc --force
sudo egresslock-setup init svc --enable
sudo -iu svc -- egresslock ensure svc
sudo -iu svc -- egresslock verify svc
```

- `--force` on `import` replaces the profile directory's policy files
  (allowlists first, `profile.conf` last, with pre-backup and rollback);
  the flag also exists on `build-gateway` (rebuild the gateway image).
  It is not valid on `init`; never put it there — `init --from` refuses
  a differing destination instead.
- The account-side `ensure` is the step that applies the new policy.
  `import` never runs `ensure`, and `init` only wires — without
  `ensure`, a host keeps serving the old runtime policy even though its
  files changed.
- Re-running the loop is idempotent: an identical profile succeeds with
  rc 0 — with `--force` it is rewritten with the same bytes; without it
  `import` reports `unchanged`.

## 4. Loop over the hosts

Every host runs the same four steps in order: root `import` → root
`init` → account `ensure` → account `verify`. A placeholder SSH loop:

```sh
#!/bin/sh
# run on your control host; hosts.txt holds one host name per line
set -u
status=0
while IFS= read -r host; do
    [ -n "$host" ] || continue
    if ssh "root@$host" 'set -e
        egresslock-setup import svc --from /srv/egress/svc --force
        egresslock-setup init svc --enable
        sudo -iu svc -- egresslock ensure svc
        sudo -iu svc -- egresslock verify svc
    '; then
        echo "ok   $host"
    else
        echo "FAIL $host — fix the named cause, then re-run this host" >&2
        status=1
    fi
done < hosts.txt
exit "$status"
```

The loop assumes the profile directory is already at the same absolute
path on every host. Put it there with your config-management tool (or
`scp`) before the loop runs; `import` reads it on the host, as root,
and checks the account can read it too.

If the kit is installed at a non-default prefix, add `--prefix <path>`
to both `egresslock-setup` commands.

## 5. Per-host outcomes

| rc | Meaning | Next |
|---|---|---|
| 0 | Imported and wired (an identical profile also returns 0) | Run the account `ensure` / `verify`; check `egresslock denied svc` after a workload. |
| 1 | Refused or validation failed; the destination was not touched | Read the named cause — source not readable by the account, subnet collision, differing or torn profile without `--force`, failed staged validation — fix it, then re-run that host. |
| 2 | Usage error (missing or unknown flag, `--profile` without `--from` on `init`) | Fix the command or loop; the host was not changed. |

`import` is atomic: the profile directory is staged and validated as the
account before anything is committed, and a refusal or failed validation
leaves the destination bytes untouched. A fresh destination lands as one
atomic directory rename; only a `--force` replacement moves files
(allowlists first, `profile.conf` last, with backup and rollback).
On `init --from`, an import refusal stops `init` before anything is
wired. A failed `init` prints the `FAIL` step last — the steps before it
ran, and re-running the same host is safe.

## 6. Check one host by hand

```sh
sudo -iu svc -- egresslock verify svc
sudo -iu svc -- egresslock denied svc
```

`verify` checks the live policy; `denied` shows what the gateway
blocked, which is the fastest way to tell whether a host is running the
policy you just deployed. The verify timer re-checks every 15 minutes
once `--enable` ran.
