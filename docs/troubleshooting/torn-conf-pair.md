# `torn conf pair` / `allowlist file missing` when a profile file is missing

## Symptom

Setup or ensure fails closed over a profile directory that is missing a
required file. A profile lives in
`~/.config/egresslock/profiles/<name>/` and normally holds
`profile.conf`, `proxy.allowlist`, and `direct.allowlist`.

Missing `proxy.allowlist` with `profile.conf` present — setup's
`--init-conf` refuses the torn pair:

    egresslock-setup: torn conf pair; refusing (not repaired; the account cannot be used until the allowlist exists):
      present: /home/<account>/.config/egresslock/profiles/main/profile.conf
      missing: /home/<account>/.config/egresslock/profiles/main/proxy.allowlist
      fix: create the allowlist as the account — an empty file is the valid deny-all starter:
           sudo -u <account> touch -- /home/<account>/.config/egresslock/profiles/main/proxy.allowlist
      or start over: if this confdir holds nothing else, move the conf aside and re-run (only this conf moves):
           sudo -u <account> mv -n -T -- /home/<account>/.config/egresslock/profiles/main/profile.conf /home/<account>/.config/egresslock/profiles/main/profile.conf.bak

and `ensure`, `verify`, `allowlist`, and the other allowlist-reading
commands (`allow`, `disallow`, `denied`) fail closed:

    Error: allowlist file missing: /home/<account>/.config/egresslock/profiles/main/proxy.allowlist (expected profiles/main/proxy.allowlist)

Missing `profile.conf` with a profile directory present is a different
fail-closed refusal — the engine has no profile to load:

    Error: no profile config: '/home/<account>/.config/egresslock/profiles/main/profile.conf' not found

The `touch` hint in the `--init-conf` message creates the file under your
umask (0644 on a typical host), while the starter files are documented
0600. Use the `install -m 600` command in [Fix](#fix) instead.

## Cause

The `--init-conf` starter is a directory:
`profiles/main/{profile.conf, proxy.allowlist, direct.allowlist}`.
Current setup stages each starter as an account-owned temp (forced
`fchmod 0600`) and publishes it no-clobber with `link(2)` (rename
fallback only when `link(2)` is unsupported and the target is absent),
proxy and direct allowlists first, then `profile.conf` last; a crash can
leave a partial profile directory. This symptom also comes from
deleting or renaming a file after setup, or from a confdir first
written by an older kit.

`proxy.allowlist` is required on read: `ensure`, `verify`, `allowlist`,
and the direct/proxy mutators fail closed until it exists.
`direct.allowlist` is optional on read (absent means zero direct rules),
and every generator (`init`, `--init-conf`, `import`, and the migration
script) materializes an empty 0600 copy. `profile.conf` is required;
without it the engine reports `no profile config`.

Setup never creates a missing `proxy.allowlist` beside an existing
`profile.conf` — it must not overwrite or silently re-create an
operator's allowlist, so `--init-conf` refuses the torn pair. When
`profile.conf` is missing instead, `--init-conf` writes the missing
starter `profile.conf` (and an empty `direct.allowlist` if absent) and
leaves any existing allowlist in place. The tool does not heal a torn
profile automatically.

## Fix

Add the missing required file as the account, with mode 0600. An empty
`proxy.allowlist` is a valid, deny-all starter (the shipped starter is
empty):

```sh
sudo -u ACCOUNT install -m 600 /dev/null /home/ACCOUNT/.config/egresslock/profiles/main/proxy.allowlist
```

Then re-run setup and ensure:

```sh
sudo egresslock-setup init ACCOUNT --init-conf --enable
# as the account:
egresslock ensure main
```

If `profile.conf` is the missing file, re-run `--init-conf` to write the
starter `profile.conf` while keeping the existing allowlist untouched
(only the missing starter files are written). If you need a wholly fresh
starter profile, move the whole profile directory aside first, then
re-run setup:

```sh
sudo -u ACCOUNT mv /home/ACCOUNT/.config/egresslock/profiles/main \
    /home/ACCOUNT/.config/egresslock/profiles/main.bak
```

Anything else in the profile directory you want to keep can be moved
out the same way first; `--init-conf` only writes the starter files when
they are absent.

## Links

- Back to the [symptom index](../troubleshooting.md).
- [first-run-checks](../quickstart/first-run-checks.md) — the checks
  right after initial setup, including the first `ensure`.
- [scripts-and-environment](../reference/scripts-and-environment.md) —
  what setup does, flag by flag.
- [which-check](which-check.md) — which doctor/check command answers
  which question.
- [policy-reference: File names](../reference/policy-reference.md#file-names-the-convention) —
  the profile layout and the v0.15 migration (`*.conf` → `profiles/<name>/`).
