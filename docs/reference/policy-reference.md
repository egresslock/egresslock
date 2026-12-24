# Policy reference

The profile-conf grammar, the allowlist format, and the fail-closed
rules that govern them. This page answers: **"what can I configure,
and which mechanism allows which destination?"** The practical
"how do I allow X" walkthroughs:
[allow-a-domain](../quickstart/allow-a-domain.md) and
[allow-non-http](../quickstart/allow-non-http.md).

This page is the exhaustive reference for the conf grammar, files, and
lifecycle. The first-run path is [install](../setup/install.md) +
[first-run checks](../quickstart/first-run-checks.md); creating an
additional profile is optional — see
[Profile lifecycle](#profile-lifecycle).

**On this page:** [Destination → mechanism decision table](#destination--mechanism-decision-table) ·
[Profile conf](#profile-conf) ·
[Concepts](#concepts) · [Runtime and verification](#runtime-and-verification) ·
[Account ownership](#account-ownership) · [File names (the convention)](#file-names-the-convention) ·
[Rules to keep straight](#rules-to-keep-straight) · [Profile lifecycle](#profile-lifecycle) ·
[The allowlist file](#the-allowlist-file) · [Direct rules in detail](#direct-rules-in-detail)

## Destination → mechanism decision table

| If the destination is... | Use | Command | Special considerations |
|---|---|---|---|
| domain, HTTP(S), standard port | Squid allowlist | `allow main example.com` (bare = 443 group) | Squid checks the name on every request and resolves through its DNS cache — no address pin or drift signal; a warm cache can keep the old answer until it expires or the gateway restarts. apt/wget/git/pip read only the LOWERCASE proxy vars |
| domain, HTTP(S), non-standard port | Squid allowlist, explicit port | `allow main example.com:8443` | becomes its own per-port dstdomain group; a plain-HTTP GET denial needs an explicit `:80` entry (a bare 443 entry does NOT cover port 80) |
| domain, non-HTTP protocol (ssh, git-over-SSH, rsync) | nft direct rule (`direct.allowlist`) | `allow main git.example.test:2222 --direct` | bypasses the gateway; ssh ignores HTTP(S)_PROXY so no NO_PROXY entry is needed; pins the host's A set at `ensure` (up to the first 16 sorted distinct addresses; a larger answer truncates with a named stderr note) — drift only if a member address appears/disappears ([T13](threat-model.md#attacks-table)); a name that serves one rotating A per query (`github.com` SSH) can never be pinned stably — see [Direct rules in detail](#direct-rules-in-detail) |
| IPv4 literal, any port/protocol | nft direct rule (`direct.allowlist`) | `allow main 192.0.2.24:11434 --direct` | literals are REJECTED on the proxy path and accepted here (the proxy-path error names this retry); never drifts; `proxy-env` unions the pin into NO_PROXY — check `proxy-env main noproxy`, and **recreate** the workload; see [allow-non-http](../quickstart/allow-non-http.md) |
| HTTP(S) service on the SAME host | Squid allowlist | `allow main host.containers.internal:8000` | proxied; the gateway resolves the podman-injected name; the host's LAN IP itself can never work (pasta hairpin — [paths-and-signatures](paths-and-signatures.md); fix: [cannot-reach-host-service](../troubleshooting/cannot-reach-host-service.md)) |
| non-HTTP service on the SAME host | nft direct rule, IP literal | `allow main 169.254.1.2:8000 --direct` | `169.254.1.2` is pasta's host address (podman map-guest-addr); the NAME cannot be pinned — [paths-and-signatures](paths-and-signatures.md); the pin trusts the address, not the service — a process that binds later inherits the grant; fix: [cannot-reach-host-service](../troubleshooting/cannot-reach-host-service.md) |
| IP/CIDR range | not yet supported | — | (planned: conf rule, nft-only — dstdomain cannot express CIDRs) |

**HTTP(S) by name is always proxied.** There is no name bypass: `NO_PROXY` is derived (`localhost,127.0.0.1` plus the profile's IPv4 direct pins), so a hostname cannot be added to it. Put the destination on the profile's Squid allowlist instead — it still uses the gateway. Only an IPv4 `--direct` pin also lands in the emitted `NO_PROXY`, which is what lets a proxy-honoring client take that literal down the direct path.

Which endpoint each lane authorizes at each event — and the accepted crossings — is stated once in the threat model's [authorization bindings](threat-model.md#authorization-bindings--lane--event); this table routes a destination to a mechanism, not a drift signal.

## Profile conf

Each profile is a directory under `~/.config/egresslock/profiles/<name>/`
containing `profile.conf` (the v1 INI config), `proxy.allowlist`
(required), and `direct.allowlist` (optional on read). The profile name
comes from the directory name, never from file contents (see
[File names](#file-names-the-convention)). `profile.conf` uses a closed
INI grammar; `#` comments and blank lines are ignored. A config line's
active text (before the first `#`) containing a NUL byte or invalid
UTF-8 is refused with exit 2 (the byte is not silently truncated or
skipped); unknown keys, duplicate keys, duplicate or unknown sections,
missing `=`, empty values, a missing or non-`1` `schema`, `${...}`
interpolation tokens, and contradictory values all fail closed with
exit 2. Comments are stripped on raw bytes first, so a comment tail with
stray bytes is ignored safely.

| Directive / key | Meaning |
|---|---|
| `schema = 1` | **required exactly once**, at top level before any section; the only allowed top-level key. Any other top-level key or value fails closed (exit 2). |
| `[network]` section | **required**. Holds `subnet`, `gateway_ip`, `gateway_port` (all three required; no other keys). `subnet` is the private IPv4 CIDR for the profile's own bridge network (`egresslock-<name>`) — the range its containers get addresses from; it is internal plumbing, not a LAN or an access grant. Prefixlen 8-29, canonical network address. `gateway_ip` is the static gateway IP inside the subnet, strictly between the bridge gateway (first usable address) and the anchor address (last usable); `.2` is valid for a `/24`. `gateway_port` is the Squid port, canonical decimal 1-65535. |
| `[gateway]` section | optional. Accepts optional `read_timeout = <seconds>`: a positive canonical decimal (no leading zeros or suffixes) no greater than `4294967295` (`u32`), default 900 — Squid's stock 15 minutes. Raise it for long silent non-streaming calls (LLM completions); lower it for CI-style tight failure timing. The generated gateway config always carries the explicit `read_timeout <N> seconds` line. See [troubleshooting: long request dies at exactly 15m00](../troubleshooting/long-request-15m.md). An empty `[gateway]` section is valid (default 900). |
| `[policy]` section | optional; reserved for future policy keys and currently accepts zero keys. Any key inside it fails closed today. |

There is no `profile` line, no inline direct-rule directive, no
`read-timeout` hyphen spelling, and no per-conf `gateway` directive: the
gateway is part of every profile, and its address and port come from
`[network] gateway_ip` / `gateway_port`. Legacy flat v0.15 confs are
refused by the fail-closed migration guard (see
[File names](#file-names-the-convention)).

### Schema compatibility and downgrades

`profile.conf`'s top-level `schema = <N>` governs all three profile
policy files (`profile.conf`, `proxy.allowlist`, and `direct.allowlist`)
collectively; allowlists do not carry an independent schema header.
Application version (for example `0.16.0` or `0.17.0`) and policy schema
version (`schema = 1`) are independent: multiple application releases
may share `schema = 1`.

| Rule | Contract |
|---|---|
| New engine + old supported schema | Preserves the schema's documented semantics, or requires an explicit migration for an incompatible change. |
| Old engine + newer schema (`schema = 2`, etc.) | **Refuses** (fail closed). |
| Unknown `[policy]` / `[network]` / `[gateway]` key or unknown section | **Refuses**. |
| Unknown allowlist attribute (on either `proxy.allowlist` or `direct.allowlist`, including reserved/future enforcement keys such as `until`, `trust`, `methods`, `upload`) | **Refuses**. |
| Duplicate section, duplicate policy key, or duplicate allowlist attribute | **Refuses**. |
| Missing optional metadata (`added`, `review_by`, `project`, `why`) or absent optional sections (`[gateway]`, `[policy]`) | **Accepts**. |
| Missing required keys (`schema`, `[network]`, `subnet`, `gateway_ip`, `gateway_port`) | **Refuses**. |

Evolution follows two rules:

- Additive syntax (new `[policy]` keys or new allowlist attributes) may
  be introduced within an existing schema when older engines already
  fail closed on the unknown key/attribute, so an old engine refuses the
  new configuration rather than silently ignoring it.
- Any change that alters the authorization semantics of an
  already-accepted configuration incompatibly requires a `schema` bump
  (and explicit migration).

Two consequences of those rules:

- An omitted `[policy]` key in `schema = 1` cannot be made fail-closed
  on older `schema = 1` engines: an older engine only sees keys present
  in `profile.conf`, so any future tightening of default authorization
  semantics must either bump `schema` or write an explicit key into
  `profile.conf`.
- Extra sibling files inside `profiles/<name>/` or
  `~/.config/egresslock/` are not enumerated by the engine (aside from
  the top-level `*.conf` legacy guard). Security-bearing future
  features must therefore not rely solely on a new sibling file; they
  must require a `profile.conf` key or a `schema` bump so older engines
  fail closed.

## Concepts

| Concept | What it is | Per profile? |
|---|---|---|
| profile | a profile directory holding the conf and its allowlists | one directory per profile: `profiles/<name>/` |
| profile conf | the declarative v1 INI config (`schema = 1`, `[network]`, optional `[gateway]`, `[policy]`) | `~/.config/egresslock/profiles/<name>/profile.conf` |
| proxy allowlist | the gateway's allowed destinations (`dstdomain`) | `~/.config/egresslock/profiles/<name>/proxy.allowlist` (required) |
| direct allowlist | configured direct `host:port` rules, resolved/pinned at `ensure` | `~/.config/egresslock/profiles/<name>/direct.allowlist` (optional on read; absent = zero direct rules) |
| Podman network | `egresslock-<profile>` | created by `ensure` |
| anchor | `egresslock-anchor-<profile>` keeps the netns/policy alive | created by `ensure` |
| gateway | `egresslock-gateway-<profile>` Squid container; explicit direct-access rules use a separate path | created by `ensure` |
| verify | compares the live nftables policy with the expected profile rules | run per profile or by the verify timer |

## Runtime and verification

`ensure <profile>` creates or validates the profile network, starts the
anchor, starts or refreshes the gateway, installs the
nftables policy, and verifies the result before a workload should start. The
anchor keeps the account's rootless network namespace and policy alive between
workloads.

`ensure` on an already-converged profile is **non-disruptive on the
confirmed-reload path**: healthy containers are kept, and no established
session is severed when the running gateway reloads in place. The
generated gateway config and allowlist groups are still republished
(identical content-addressed names are reused), and the running gateway
is then reloaded in place (the engine signals the running daemon) when it
was started on the deployed config. The reload is confirmed only after
the gateway's own `cache.log` names the re-read config, the container's
start time is unchanged, and the proxy probe answers; otherwise the
engine warns and falls back to a restart, which **does** drop established
proxied sessions (the warning says so). On the confirmed reload path a
new connection can be refused during the sub-second listener close/reopen,
but established proxied sessions stay.
The first apply, and an apply that finds the running instance on the
bootstrap or an older config path, restarts that gateway once instead
(the bootstrap restart is silent; a fallback restart warns).
Every successful apply prints the same ready line,
`gateway '<name>' ready (allowlist applied, health verified)`; there is no
converged-skip or activation-witness file, and a redundant `ensure` now
reports the apply line rather than `already converged, not restarted`.
A post-apply health failure removes the gateway instead of leaving it
in place; the next `egresslock ensure PROFILE` recreates it.
The deployed allowlist groups are content-addressed and immutable, and the
single `squid.conf` rename publishes them; unreferenced old group files and
private stage directories are removed only after verification and a grace
window (default 3600 s), never a deployed reference or `allowlist.conf`.
The nftables policy refresh (atomic;
established/related keeps direct flows) and DNS-pin healing still run on
every ensure; those never sever sessions. `disallow --direct` is the
exception: it is the kill-switch, not a refresh — it ends every revoked
flow it can observe and proves severance. The full contract
(pending-revocation record, failure disclosures, accepted sub-second
gap): [Direct rules in detail](#direct-rules-in-detail).

A manual conf edit that removes a direct rule followed by `ensure` is a
policy refresh, not the kill-switch: it does not flush conntrack, so
any established flow to the address that rule had installed persists
until it expires naturally or until a later `disallow --direct` on that
port ends it. The one exception is an interrupted `disallow … --direct`
that left a pending-revocation record: the next `ensure` finishes that
revocation (it ends the recorded connections and clears the record),
and `verify` reports it as `unfinished revocation` until then. An
unhealthy container takes the replace path as before, and a warm
gateway takes the reload path even when its config changed; `disallow`
on the proxy path forces the restart so a revoked destination cannot
continue on an established CONNECT tunnel. `ensure` remains the
crash-recovery command.

`verify <profile>` compares the live nftables chain with the rules expected
from the profile. Structural drift or a missing healthy runtime fails
verification. For direct rules, `ensure` also writes a pin
record (`~/.local/state/egresslock/profiles/<profile>/pins`) of the addresses it installed;
`verify` fails closed with a named error when a live pin's address diverges
from that record (a post-ensure chain edit), when the record is missing
(re-run `ensure`), or when it is unreadable. DNS drift for direct hostname rules remains a signal only: `verify` warns when the fresh
A set differs from the pinned set (a resolver reorder is not a change)
and does not re-pin; re-run `ensure` to resolve and install fresh pins. A name
that serves one rotating address per query re-pins only the one member it
saw — a later cycle that resolves another member warns again. The systemd
verify timer repeats this check for the account. Where the pin record
and every other account-side file lives (mode, lifecycle, leftovers):
[File locations](file-locations.md).

## Account ownership

Run profile commands as the dedicated unprivileged account, never as root.
Each account has its own rootless Podman store and rootless network namespace;
accounts cannot see or affect one another's networks through this kit. Root
installs or distributes the kit, but does not run the account's policy jobs.

The profile configuration and allowlists remain in the account's
`~/.config/egresslock/` and are not mounted into workload containers by the
kit; the operator's launcher is the only path in. The broader trust
assumptions and limits are in the
[threat model](threat-model.md).

## File names (the convention)

Each profile is a directory under `~/.config/egresslock/profiles/<name>/`:

```
~/.config/egresslock/
  profiles/<name>/
    profile.conf      # 0600, required: v1 INI schema = 1
    proxy.allowlist   # 0600, required: unified key=value grammar
    direct.allowlist  # 0600, optional on read (absent = zero direct rules)
  lists/              # reserved for future shared fragments; not read today
```

- `profiles/` and each `profiles/<name>/` directory are `0700`; the
  policy files are `0600`. `egresslock-setup doctor ACCOUNT` reports any
  file not `0600`, any profile directory or `profiles/` not `0700`, and
  a confdir writable by other users (the fix runs as the account).
- The **profile name is the directory name** — `profiles/main/profile.conf`
  is profile `main`; file contents never carry a profile name. Valid
  names are `[a-z0-9][a-z0-9-]*`, **1–63 characters**, must not start
  with `-`, and the names `all` and `v6deny` are reserved (see
  [Reserved profile name](#reserved-profile-name)). Names longer than
  63 characters are refused with exit 2 at every creation/load boundary
  and by the migration script (the 63-character cap keeps every derived
  path and firewall object name well under OS limits); explicit
  `egresslock teardown NAME` accepts up to 255 characters as
  the pre-v0.16 cleanup escape hatch.
- `profile.conf` is required and parse errors fail closed (exit 2). A
  missing `profile.conf` reports `Error: no profile config: '<path>' not
  found` (rc 2). The grammar is in [Profile conf](#profile-conf).
- `proxy.allowlist` is **required on read**: a missing file fails closed
  with `Error: allowlist file missing: <path> (expected
  profiles/<name>/proxy.allowlist)`. `direct.allowlist` is **optional on
  read**: absent means zero direct rules; if present it must be a
  regular readable file with valid entries, or the load fails closed (a
  directory, symlink, non-regular file, or parse error never silently
  means zero rules). `egresslock init`, `--init-conf`, `import`, and the
  migration script materialize an empty `0600` `direct.allowlist`.
- The gateway is part of every profile from `profile.conf`'s
  `[network] gateway_ip` / `gateway_port`; there is no `gateway`
  directive and no sibling-file name to match.
- **Symlinks and rewrites:** the proxy `allow`/`disallow` rewrites
  require a regular `0600` (or mode-preserved, for `disallow`) file and
  refuse a symlink at `profiles/<name>/proxy.allowlist` (edit the
  referent by hand while no egresslock command is running, then
  `ensure <profile>`; a plain `ensure` reloads, while
  `ensure --replace-gateway` drops every proxied session on the profile
  — see
  [File locations](file-locations.md#how-proxy-disallow-writes-the-allowlist)).
  A hard link is allowed and the rewrite leaves its other names
  unchanged. The `--direct` writers replace a regular
  `direct.allowlist` under a regular profile directory only; a symlink
  is refused and the file it points to is never written. The `--direct`
  writers never rewrite `profile.conf`; edit it by hand while no
  egresslock command is running, then `ensure <profile>`.

### Legacy v0.15 flat layout (migration guard)

`v0.15` and earlier kept one flat `<profile>.conf` +
`<profile>-allowlist` pair directly in `~/.config/egresslock/`. An
unmigrated top-level `*.conf` entry is refused fail-closed (exit 2) by
every profile-reading command, `egresslock-setup init`/`import`, and
`teardown all`/`teardown --orphans` (an entry that is a regular file,
live symlink, or broken symlink counts; a directory ending `.conf` is
ignored). The refusal names the files and prints:

    Error: unmigrated v0.15 profile config(s) in '<confdir>': <names...>
      v0.16 stores profiles in '<confdir>/profiles/<name>/{profile.conf, proxy.allowlist, direct.allowlist}'.
      Run the migration script: scripts/migrate-v015-to-v016.sh (see docs/setup/upgrade.md)
      Nothing was changed (fail closed).

The explicit single-profile escape hatch is `egresslock teardown
PROFILE`: it loads no conf (object names derive from the token) and
is not blocked by the legacy guard. For `teardown all` and `teardown
--orphans` the guard runs before any listing and nothing is removed.
`egresslock-setup doctor ACCOUNT` prints a `FAIL: legacy v0.15 layout
detected (...) ...` row and does not inspect profiles.

Migrate with `scripts/migrate-v015-to-v016.sh` as the account after
installing the new build — the step-by-step and rollback are in
[Migrating from v0.15 to v0.16](../setup/migrate-v015-to-v016.md).
The script serializes on the account lock, validates and stages every
profile, moves state records under
`~/.local/state/egresslock/profiles/<name>/`, archives the old flat
files under `~/.config/egresslock/.bak-v0.15/` (never deletes them),
and validates the result. There is no auto-rename or silent fallback.

The different failure — a profile directory whose `proxy.allowlist` or
`profile.conf` is missing — is
[torn conf pair](../troubleshooting/torn-conf-pair.md).

## Rules to keep straight

- **Subnets must not collide** — `ensure` rejects a profile whose
  subnet would overlap an existing Podman network (a pre-check before
  it creates the profile network). Pick a distinct range per profile.
- **Gateway IP must be inside the subnet's usable range**: not the
  network address, not the bridge gateway (first usable = `.1`), not
  the anchor (last usable). `.2` is valid for a `/24`.
- **Each profile directory is self-contained** — `profile.conf`, required
  `proxy.allowlist`, and optional `direct.allowlist`; there is no
  sibling-filename directive to match. The engine reads only
  `profiles/<name>/` for that profile.
- **Run every command as the account** (`sudo -iu ACCOUNT`), never
  root.
- **Commands that change a profile serialize.** `ensure`, the four
  mutators, `teardown`, and `init` take one account-wide lock for the
  whole read → apply → verify critical section, so two commands can no
  longer undo each other or race the gateway container. A losing
  command waits 30 s (tunable: `EGRESSLOCK_LOCK_WAIT`) and then fails
  closed with a named message; `verify` shares the lock and proceeds
  without it rather than blocking the timer. See
  [concurrent-commands](../troubleshooting/concurrent-commands.md).
  The lock is keyed to the account's home directory as the system account
  database records it, not the `HOME` variable, so a command started with
  a different `HOME` cannot bypass another command's lock.

## Profile lifecycle

- `ensure <profile>` applies (or re-applies) one profile's policy; an
  already-converged profile is a no-op.
- `ensure all [--yes]` ensures every profile directory under `profiles/`
  in the default confdir, in name order, and stops at the first failure. There is no rollback: earlier profiles stay ensured
  and a retry converges the rest. When more than one profile resolves,
  it prints the list and requires `--yes` or a terminal `y`; a
  non-terminal run without `--yes` refuses with exit 1 and changes
  nothing. A single profile runs without a prompt.
  `--replace-gateway` applies to every profile.
- `verify <profile>` checks one profile; `verify all` (no profile)
  checks every profile directory under `profiles/`, continues after
  each named failure, and ends with one tally. A never-ensured
  profile is a named failure (the same lines as `verify <profile>`),
  not a skip. `verify --ensured` (no profile) aggregates every profile directory
  under `profiles/` in the default confdir — a profile with a live anchor is verified, a
  never-ensured one is skipped, and a post-reboot leftover (network up,
  policy gone) is a named failure.
- `teardown <profile>` stops the anchor (and gateway), removes the
  network, and removes the profile's own firewall chain from the kit's
  `inet egresslock` table. It works without the conf: object names
  derive from the profile name, so a name with nothing left prints the
  `not present` lines plus `nothing left for profile '<name>'` and
  exits 0. When it was the last profile and no kit network is in use,
  it removes the shared table (including the shared `p_v6deny` chain)
  too. A network still in use, an unreadable network or nft listing,
  or a failed table delete keeps the firewall state; the run names why
  and the next step, and never points at an account-wide sweep. A
  failed container removal does not keep the table; a failed chain
  delete keeps that chain and names the manual recipe. A blind
  container, network, or nft listing prints `incomplete teardown` and
  exits 1 (it never claims `not present` or `nothing left`).
  `teardown v6deny` exits 2: `v6deny` is reserved because it derives
  the shared `p_v6deny` chain (see
  [Reserved profile name](#reserved-profile-name)).
- `teardown all [--yes]` tears down every profile directory under
  `profiles/` — not just `main`. It reads the directory names only
  (contents are never read), prints one `teardown all: N profile(s): …`
  line, and when more than one profile resolves requires `--yes` or a
  terminal `y`; a non-terminal run without `--yes` refuses with exit 1
  and removes nothing. A directory whose name is not a valid profile
  name is named in a `note:` and skipped. Zero profile directories is
  exit 2 with a pointer at `teardown --orphans`. A legacy top-level
  `*.conf` triggers the fail-closed guard (exit 2). While a reserved
  `profiles/all` directory exists, `teardown all` refuses (exit 2) —
  see [Reserved profile name](#reserved-profile-name). A config
  directory that exists but cannot be listed is a named exit-2 refusal
  with nothing removed.
- `teardown --orphans` is the config-aware recovery sweep: it
  name-scans this store for kit containers, networks, and
  `p_<profile>` chains and removes those no remaining profile directory
  (`profiles/<name>/`) owns, then deletes `inet egresslock` only when no
  profile directory remains and no kit network, kit container, or chain
  is left. Live-profile objects are kept silently; a legacy top-level
  `*.conf` triggers the fail-closed guard before any listing, and a
  damaged/unreadable profile directory is kept and named, never swept. An object whose
  config ownership cannot be verified (a permission, metadata, or
  symlink-loop error) is kept and named, the shared table is kept,
  and the run exits 1. Every listing is bounded at 5s. When it cannot
  list containers, networks, or the firewall table, or cannot verify a
  config's ownership, it prints `incomplete sweep` and exits 1; a failed
  removal or a kept network still exits 0 with its own note. A kept
  network, or a kit container that could not be removed, also keeps
  the firewall table (the attached workload stays policed); remove the
  workload (or the named container) and re-run to delete it. `no kit
  leftovers` prints only when it saw nothing kit-owned at all. A
  config directory that exists but cannot be listed is a named exit-1
  refusal with nothing removed. Confirm the store is clean (see
  [Checking everything](check-everything.md)).

### Reserved profile name

`all` is not a profile name. Every name boundary refuses it: `init`,
named commands (`ensure`, `verify`, `network`, `rules`, `allow`,
`disallow`, …), the config loader, and `egresslock-setup doctor --profile`
exit 2 with a named `reserved` error before a conf is read or a file
is written. `egresslock-setup import` refuses a destination profile name `all`
(from the `--from` directory basename or `--profile NAME`) with exit 2,
before any destination write. `main` and every other valid
1–63-character `[a-z0-9][a-z0-9-]*` name are unchanged.

`v6deny` is reserved too: the name derives the shared IPv6-deny chain
`p_v6deny` (`chain_of` replaces `-` with `_`), so a profile named
`v6deny` would install into, verify against, or tear down the chain
every profile shares. The same boundaries refuse it: `init`, the named
commands, the config loader, and `egresslock-setup doctor --profile`
exit 2; `egresslock-setup import` refuses the destination name with exit 2.
`teardown v6deny` exits 2 as well: the token names the shared chain,
not a profile.

A profile directory named `all` written by an earlier release is not
auto-healed: the loader refuses the reserved name (so `list`,
`verify --ensured`, `ensure all`, and `verify all` fail closed), and
`teardown all` refuses while `profiles/all` exists instead of guessing
a target. To migrate:

1. Rename `~/.config/egresslock/profiles/all` to a valid name and
   update the profile's state directory too if present
   (`~/.local/state/egresslock/profiles/all`). There is no name inside
   `profile.conf` to edit.
2. If the old profile was ever ensured, its runtime objects keep the
   reserved name: `egresslock-all` (network),
   `egresslock-anchor-all`, and `egresslock-gateway-all`. With the
   reserved profile directory renamed or removed,
   `egresslock teardown --orphans` sweeps those now-unowned objects;
   while a workload still uses `egresslock-all`, the sweep keeps the
   network and firewall table too (remove the workload and re-run). You
   can also delete those Podman objects by hand. The sweep prints
   `incomplete sweep` and exits 1 when it cannot list the runtime, so
   confirm nothing remains.
3. `egresslock ensure NEW-NAME`.

A profile directory named `v6deny` is not auto-healed either: the
loader refuses the reserved name (so `list`, `verify --ensured`,
`ensure all`, and `verify all` fail closed), the named commands refuse
the token, and `teardown v6deny` refuses. To migrate:

1. Rename `~/.config/egresslock/profiles/v6deny` to a valid name (and
   its state directory if present), then `egresslock ensure NEW-NAME`.
   (If the profile was never used, remove it instead.)
2. If it was ever ensured, its old runtime objects keep the reserved
   name: `egresslock-v6deny` (network), `egresslock-anchor-v6deny`, and
   `egresslock-gateway-v6deny`. Once no valid profile directory owns
   them, `egresslock teardown --orphans` removes them; stop any workload
   attached to `egresslock-v6deny` first (an in-use network is kept and
   named). The sweep never removes the shared `p_v6deny` chain.
3. If it was the last profile, the sweep also deletes the shared table
   once no profile directory remains.

With `profiles/all` gone, `teardown all` selects every remaining
profile directory as above; `all` itself remains a reserved name.

### Create a profile

Create an additional profile and bring up its network, policy, and
gateway live — the same commands create the second one or the fifth.
Normal install already created `main`.

Prerequisites: an account set up with a name of your choosing (the
examples use `egl-runner`; enter its shell with `sudo -iu egl-runner` —
[who-runs-what](who-runs-what.md)), the kit installed
([install](../setup/install.md)), and the shared example image
`localhost/egl-base:latest` built once per account
([egl-base](../../examples/egl-base/README.md#build)).

#### The steps

1. **Write the starter profile directory** — `init` writes
   `profiles/<name>/{profile.conf, proxy.allowlist, direct.allowlist}`
   with an empty proxy and direct allowlist (denies application
   connections; DNS to the bridge resolver is still allowed). It
   auto-picks a free /24 for
   the profile's own bridge network; pass `--subnet` only to avoid a
   range the host already uses or to keep a stable per-profile range —
   it does not change what the profile can reach:

   ```sh
   # the host, account shell: sudo -iu egl-runner
   # prompt: egl-runner@host:~$

   egresslock init dev
   ```

   If `init` exits non-zero, stop. Nothing was overwritten; the
   existing profile directory is preserved (`init` refuses an existing
   `profiles/<name>`). Choose another name, or archive the directory
   first ([Delete a profile](#delete-a-profile)). Never delete or reset
   an existing policy to continue.

2. **Build it** — `ensure` creates the network, starts the anchor and
   gateway, installs the policy, and verifies the result:

   ```sh
   # the host, account shell: sudo -iu egl-runner
   # prompt: egl-runner@host:~$

   egresslock ensure dev
   ```

   `ensure` also prints a `note:` pointing at the
   [operator obligations checklist](operator-obligations.md) — review
   it before starting a workload.

   If `ensure` exits non-zero, stop — do not launch. A failed attempt
   can leave the network up without enforcement. Re-run `ensure` to
   recover; nothing is deleted.

3. **Run a shell on it** — the empty allowlist denies application
   connections; DNS queries to the bridge resolver are still allowed
   and can carry data out ([threat model](threat-model.md)). The proxy
   env comes in as one env file:

   ```sh
   # the host, account shell: sudo -iu egl-runner
   # prompt: egl-runner@host:~$

   egresslock ensure dev \
    && podman run --rm -it --name probe \
        --cap-drop=all --security-opt=no-new-privileges \
        --network="$(egresslock network dev)" \
        --env-file="$(egresslock proxy-env dev --out)" \
        localhost/egl-base:latest \
        sh
   ```

   You land at the container's shell prompt (in-container root — not
   the host account). The env file injects the profile's six proxy
   vars in one go (what they are and why there are six:
   [proxy-clients](proxy-clients.md)). The bare `--out` is the
   recommended form: it writes the env file mode 0600 under your
   private runtime dir and prints its path. Use `--out=<path>` only as
   a backup when you need the file at a specific location; its
   directory must be writable only by your account (a group- or
   world-writable directory is refused), otherwise pass them to
   `podman run` with `--env KEY=value`.

4. **Grow it** — `egresslock list` shows the profile, and
   `egresslock allow dev HOST[:PORT]` adds proxy allowlist entries (see
   [allow-a-domain](../quickstart/allow-a-domain.md)). On disk you
   have one profile directory per profile (`profiles/<name>/`), and the
   profile is targetable by name: `egresslock network dev` and
   `egresslock proxy-env dev` need no extra arguments.

### Delete a profile

There is no `egresslock remove` — teardown does the
runtime half; archiving the files is a filesystem step:

1. **As the account**, teardown the profile's runtime state (keeps
   other profiles):
   ```sh
   /opt/egresslock/egresslock teardown NAME
   ```
   This stops `egresslock-gateway-<name>` / `egresslock-anchor-<name>`,
   removes the `egresslock-<name>` network, and removes the profile's
   `p_<name>` firewall chain (with `-` written as `_`). Only when it was
   the last profile, the network and firewall listings succeeded, no kit
   network remains, and the table delete succeeds does it also remove the
   shared `inet egresslock` table (`p_v6deny` included); a keep it reports
   names its cause (`kept egresslock-<name> (in use)`,
   `note: could not list …`, or `note: could not remove nft chain …`).
   A clean teardown also removes the profile's pin record
   (`~/.local/state/egresslock/profiles/<name>/pins`) and removes that
   state directory when it is empty. A present
   `revoke-pending` record is kept and named in a `note:` line — finish
   that revocation (`egresslock ensure NAME`) before deleting the
   profile's state.
2. **Archive the files** (safer than rm — reversible):
   ```sh
   mkdir -p ~/.config/egresslock/.bak
   mv ~/.config/egresslock/profiles/NAME ~/.config/egresslock/.bak/
   mv ~/.local/state/egresslock/profiles/NAME/revoke-pending ~/.config/egresslock/.bak/ 2>/dev/null || true   # absent unless an interrupted disallow --direct left one
   rmdir ~/.local/state/egresslock/profiles/NAME 2>/dev/null || true
   ```
3. **Confirm the firewall state is gone.** `teardown` already removed
   the profile's chain (and, as the last profile, the shared table).
   If it reported a network still in use, an unreadable listing, or a
   failed removal, fix that and re-run `egresslock teardown NAME` —
   it needs no conf, so archiving the files above does not block
   recovery. A leftover config-less chain reports `unexpected chain`
   (from `verify` and the 15-minute timer) until it is gone. `ensure`
   of any remaining profile removes it (it prints
   `ensure: removed unexpected chain '<name>'`):
   ```sh
   egresslock ensure REMAINING-PROFILE
   ```
   Or remove it by hand — flush first, because a rule-bearing chain
   cannot be deleted:
   ```sh
   podman unshare --rootless-netns nft list table inet egresslock
   podman unshare --rootless-netns nft flush chain inet egresslock p_NAME
   podman unshare --rootless-netns nft delete chain inet egresslock p_NAME
   ```
   Skip the last two commands when the listing does not show the chain.
   `verify` names the exact chain in its message if you are unsure of
   the spelling. If the teardown run reported a network still in use,
   an unreadable listing, or a failed table delete, the firewall state
   is still there and the run's note carries the manual recipe. A
   failed container removal does not keep the table; a failed chain
   delete leaves that chain (its note carries the removal command).
4. **Confirm nothing is left**: `list` on the remaining profiles; no
   `egresslock-<name>` in `podman network ls`; no `egresslock-anchor-<name>` /
   `egresslock-gateway-<name>` in `podman ps -a`.

Recreating the same profile name while runtime state from the archived
incarnation remains fails closed; see
[Policy and runtime state ownership](#policy-and-runtime-state-ownership).

### Policy and runtime state ownership

The kit separates **authoritative policy** (what the operator wants)
from **runtime state** (what the engine observed, installed, or still
owes). They live in different trees and have different loss
consequences; lifecycle operations preserve, refuse, or disclose them
accordingly.

| Category | Location | Loss consequence |
|---|---|---|
| **Authoritative policy** | `~/.config/egresslock/profiles/<name>/{profile.conf,proxy.allowlist,direct.allowlist}` | Operator intent; loss loses the desired policy. |
| **Enforcement records** | `~/.local/state/egresslock/profiles/<name>/pins` | Evidence of previously resolved and applied direct addresses; loss weakens drift detection and `disallow --direct` conntrack-flush targeting. |
| **Recovery obligations** | `~/.local/state/egresslock/profiles/<name>/revoke-pending` | Unfinished direct-revocation obligations from an interrupted `disallow --direct`; security-critical even though operators never edit it — loss means previously authorized connections could survive without `verify` flagging them. |
| **Disposable diagnostics** | `~/.local/state/egresslock/gateway-build.log`, lock/staging artifacts | Troubleshooting history only; loss reduces diagnostic visibility without weakening enforcement. |

**Lifecycle ownership matrix:**

| Operation | Authoritative policy | Enforcement records (`pins`) | Recovery obligations (`revoke-pending`) | Disposable diagnostics |
|---|---|---|---|---|
| `init` / fresh `import` / fresh `--init-conf` | Creates the new policy files only after a fail-closed runtime-state check; never overwrites an existing profile directory. | Refuses exit 1 if any `pins` entry exists under `~/.local/state/egresslock/profiles/<name>/` and names the exact path. | Refuses exit 1 if any `revoke-pending` entry exists; names the exact path and requires confirming prior workloads/flows are gone before archiving/removing it. | Leaves state and diagnostics untouched (an empty `profiles/<name>/` state directory is allowed). An idempotent `egresslock-setup init ACCOUNT --init-conf` run with `profile.conf` and `proxy.allowlist` already present still exits 0 untouched even with existing `pins`. |
| `ensure` | Reads the profile's policy files; never rewrites them. | Writes/refreshes the pin record for direct rules. | Drains a pending record (ends the recorded connections, then clears it) as part of the apply; `verify` reports unfinished revocation until then. | Uses transient locks; does not prune diagnostics. |
| `verify` | Reads the policy files; read-only. | Reads the pin record; fails closed when it is missing, unreadable, or diverges from the live chain. | Reads the pending record and reports `unfinished revocation` (exit 1) until `ensure` drains it. | Read-only (shares the account lock and proceeds lock-free rather than blocking the timer). |
| `import --force` | Replaces the three policy files in an existing profile directory via backup/rollback (allowlists first, `profile.conf` last). | Preserves `pins` byte-for-byte. | Preserves `revoke-pending` byte-for-byte; emits a `note:` naming a preserved non-empty or non-regular record and directing `egresslock ensure PROFILE` to apply the replaced policy and complete unfinished revocations. | Leaves state and diagnostics untouched. |
| `teardown <profile>` | Does not delete policy files. | Removes stale `pins` after a clean teardown and removes the profile state directory when it is empty. | Keeps a present `revoke-pending` and names it in a `note:` line — finish it with `ensure` before removing the profile state. | Does not remove `gateway-build.log`; cleans transient runtime objects only. |
| v0.15→v0.16 migration | Moves flat policy into `profiles/<name>/` after staging and validation; archives originals under `.bak-v0.15/` (never deletes). | Carries `*.pins` forward into `state/profiles/<name>/pins` via atomic synced copies recorded in the migration manifest. | Carries non-empty `*.revoke-pending` forward into `state/profiles/<name>/revoke-pending`; refuses conflicting or unresolvable pending records fail-closed. | Carries `gateway-build.log` forward into the state tree. |
| `--rollback` | Restores manifest-listed v0.15 flat policy files; moves migrated v0.16 policy aside under `.rollback-v0.16-<stamp>/` (never deletes). A crash-resume `.rollback-in-progress` marker reuses the same preservation stamp and interrupted-forward mode on re-run. | Reconciles migrated state from the manifest; preserves unrelated v0.16 profiles and state. | Refuses when a newer or modified non-empty `revoke-pending` exists (unless `--allow-post-migration-changes`, which still preserves it aside), so unfinished revocations are never silently detached. Drift/revocation checks run under the account engine lock. | Preserves migrated v0.16 state aside; removes only stale temp files. |
| `uninstall-kit.sh --purge-account-data` | Deletes `~/.config/egresslock` under the symlink-safe guard. | Deletes the state tree with `~/.local/state/egresslock`. | Before `rm -rf`, scans real non-symlink `profiles/*/revoke-pending` entries and warns on stderr for each present entry that is not an empty regular file (non-empty, symlink, directory, or zero-size non-regular entry such as a FIFO/Unix socket) that previously authorized connections may survive until torn down or rebooted. | Deletes the state tree including `gateway-build.log` and locks; a clean purge emits no revocation warning. |

**Same-name profile recreation rule:** deleting or archiving
`~/.config/egresslock/profiles/<name>/` leaves the runtime state tree
under `~/.local/state/egresslock/profiles/<name>/` untouched. Creating
a new profile with the same name — `egresslock init NAME`, a fresh
`egresslock-setup import` (with or without `--force`), or a fresh
`egresslock-setup init ACCOUNT --init-conf` when `profiles/main/` is
being created — fails closed (exit 1) if `revoke-pending` or stale
`pins` still exist for that name, or if the profile state path is a
symlink, non-directory, or unreadable, naming the exact path(s) and
changing nothing. Clean up leftover runtime objects and stale `pins`
with `egresslock teardown NAME`; resolve or explicitly archive/clear
any surviving `revoke-pending` only after confirming the previous
incarnation's workloads/flows are gone. An idempotent re-run of
`egresslock-setup init ACCOUNT --init-conf` with `profile.conf` and
`proxy.allowlist` already present still returns exit 0 untouched.

## The allowlist file

Both allowlist files use the same unified same-line `key=value` grammar,
one entry per line:

    <target> [key=value ...] [# free-form human comment]

- `#` outside double quotes starts a human comment to end of line; `#`
  inside a quoted value (`why="see #123"`) is part of the value. Blank
  lines are ignored.
- Token 0 is the target; a bare target with zero attributes is valid.
  Tokens are separated by ASCII space/tab.
- Attributes are `key=value` with `key` in `[a-z][a-z0-9_-]*`.
  Duplicate keys on one line and unknown keys fail closed. Values are
  unquoted non-empty `[A-Za-z0-9._:/+-]+`, or double-quoted with only
  `\"` and `\\` escapes (control bytes `< 0x20` and `0x7f` are refused
  inside quotes). Invalid active text fails closed and names the line.
- The closed metadata schema is:

  | Key | Accepted value | Meaning |
  |---|---|---|
  | `added` | strict calendar date `YYYY-MM-DD` (real month/day/leap-year validation) | date the entry was added |
  | `review_by` | strict calendar date `YYYY-MM-DD` (real month/day/leap-year validation) | advisory review date (metadata only; never auto-expires or affects enforcement) |
  | `project` | `[a-z0-9][a-z0-9._-]*`, 1..=64 bytes | project tag |
  | `why` | non-empty human string, 1..=256 bytes, trimmed non-empty | operator reason |

  Metadata attributes (`added`, `review_by`, `project`, `why`) are
  **accepted and validated today** but never affect enforcement and never
  enter compiled policy: only the target does. CLI verbs for setting or
  querying metadata are not shipped yet (planned). `until` is
  intentionally not accepted in `v0.16` (fail-closed rejected as an
  unknown attribute) until real expiration enforcement ships. Unknown or
  malformed attributes fail closed.

The `proxy.allowlist` target is `HOST` or `HOST:PORT`, matched by Squid
`dstdomain`; entries without a port form the 443 group, `host:port`
entries get their own port group. This file is the PROXY path: read it
with `egresslock allowlist PROFILE`, which renders the configured
entries' target spelling one per line in file order (comments, blank
lines, and same-line attributes are not shown; an explicit `:443` and
the entered spelling are preserved). An empty file prints a header with
`0 proxy entries`; an invalid entry fails the command closed and names
the line. The direct lane's configured entries live in
`direct.allowlist` under the same grammar with a `HOST:PORT` target —
see [Direct rules in detail](#direct-rules-in-detail).

`proxy.allowlist` is required; missing files fail `ensure` closed.
`egresslock-setup import`/`init` also refuse a profile with an invalid
allowlist entry before commit (rc 1, the engine error names the entry).
`direct.allowlist` is optional on read; absent means zero direct rules.

Entries are **hostnames only** — a literal IPv4 is rejected by
`allow`/`disallow` and fails `ensure` closed (use `allow … --direct`
for address pins). Missing or invalid allowlists fail `ensure` closed;
`egresslock-setup import`/`init` also refuse a profile with an invalid
entry before commit (rc 1, the engine error names the entry).

Entries are **bare names** — a trailing dot (`name.`) is rejected by
`allow`/`disallow` and fails `ensure` closed: the gateway's `dstdomain`
ACL compares host and entry from the string ends, so an entry carrying
the DNS root dot can never match. Request-side trailing dots
(`CONNECT name.:443`) are normalized by the gateway itself; the entry
does not need to carry one.

A **leading dot** makes the entry a dstdomain *suffix*: `.example.com`
(optionally `.example.com:8443`) matches the bare host **and every
subdomain**, within its port group only. Two consequences to weigh:

- a suffix entry is a wide grant — one line authorizes the whole
  subtree for that port group;
- a suffix entry has no single-pin equivalent on the direct path
  (there is no `--direct` rule that covers a name subtree), so the
  same width cannot be expressed there.

`denied` treats a suffix entry as covering the denials it matches:
hosts covered by a suffix entry stop appearing in the `denied`
output.

A numeric-host (IP-literal) CONNECT/GET through the proxy is denied even
when a PTR of that IP equals an allowlisted name: the generated
`dstdomain` ACLs carry `-n` (no reverse-DNS adoption), so the name
contract is exactly the allowlist. Address pins stay on the direct path.

The generated gateway config reserves `egresslock-probe.invalid`
(RFC 2606). A dest-only deny sits before every allow and answers with a
302 whose `Location` carries a token derived from the deployed config
and its allowlist groups; `verify` recomputes that token from the
deployed files and compares it with the one the running Squid returns
for a request to the reserved name. The deny wins over any allowlist
entry, so do not add the reserved name to an allowlist — it can never
be forwarded. The comparison covers those tokens only: `verify` does
not inspect the access rules the running Squid has loaded, so a running
instance that serves the token while enforcing a different policy is
not detected. The token is not a secret and grants no access, and it
carries no key: a green `verify` is a consistency check between the
deployed files and that one probe response, not a provenance check on
those files — a self-consistent swap of the deployed configuration and
its groups is not detected. `egresslock denied` omits the engine's own
probe requests for this exact host.

A changed allowlist is applied by reloading the gateway in place when
the reload can be confirmed, so established proxied sessions survive.
A `disallow` apply always restarts the gateway, as do the other restart
paths (a fallback restart, a first apply or bootstrap, an older config
path, `ensure --replace-gateway`); a restart drops the profile's
proxied sessions briefly — including other containers' sessions on the
same profile network.

## Direct rules in detail

The direct path (`egresslock allow PROFILE HOST:PORT --direct`)
compiles to a direct `ip daddr <ip> tcp dport <port> accept` rule
enforced independently of the HTTP gateway.

- **Inventory** — `egresslock allowlist PROFILE --direct` lists the
  configured entries from `profiles/<name>/direct.allowlist` (one
  canonical `host:port` per line, file order; absent file = zero direct
  rules), without resolving names and without reading the pin record;
  `egresslock allowlist-direct PROFILE` is the shortcut. This is the
  configured-entry view, not a witness of what is installed. Both views
  share the header shape:
  `profile '<name>' — <N> <lane> entries from the <source> (<resolution>)`.
  The direct header names its source as `direct.allowlist`; a profile
  with no direct entries prints `0 direct entries` and no rows. Inline
  comments and same-line metadata attributes are ignored for rule
  identity (the v1 parser's view): `host:22 why="ssh" # ssh` is one
  entry, and a fully commented-out line is not an entry. To see the
  compiled accept rules, use `egresslock rules PROFILE` (it re-resolves
  names fresh and fails closed if one no longer resolves); the pin
  record remains the ensure-time witness.
- **Hostname or IPv4 literal** — `allow … --direct` accepts a hostname
  or a literal IPv4 address (`host:port` always required; there is no
  default direct port). CIDR ranges are not accepted here (a
  whole-subnet allow is not expressible yet).
- **DNS drift** — the rule pins the host's A record set at
  `ensure` time (deduplicated, sorted; one accept per address; at most
  the first 16 distinct addresses — `DNS_SET_MAX` — with a named
  stderr note when a larger answer is truncated). A later
  DNS change does NOT update it; the 15-minute verify timer only
  **warns** (`drift: host ... policy pins ...`, on a set change — a
  resolver reorder of the same addresses is not a change), it never
  re-pins. Re-run `ensure` to refresh. Stale DNS looks like a hang to
  the new IP while the old IP still works.

  The pin is one `ensure` answer. A name whose DNS serves **one A per
  query from a rotating pool** (`github.com` over SSH is the common
  case) goes stale as soon as the answer moves on: a cycle that
  resolves another member fires `drift:`, and with only this pin active
  only the pinned member is reachable — a second active pin can keep
  another member reachable, because the live authorization is the union
  of the pins' accepts. Accepted risk
  [T13](threat-model.md#attacks-table). The replacements are the
  literal pool (one `<ip>:<port>` line per observed member in
  `direct.allowlist` — never drifts) or the gateway name path when the
  client can tunnel
  ([Rotating names](rotating-names.md)).
- **Tamper detection** — `ensure` records every installed pin address in
  `~/.local/state/egresslock/profiles/<profile>/pins`; `verify` compares
  the live chain's pin addresses against that record and fails closed
  (named error, rc 1)
  on divergence — an in-place chain edit cannot adopt its own addresses
  as the expected values. A missing record fails closed with a re-ensure
  hint (upgrade path: run `ensure` once after upgrading).
- **Revocation** — `disallow <profile> <host:port> --direct` is the
  kill-switch: it removes the `<host>:<port>` line from
  `direct.allowlist`, re-ensures (atomic ruleset swap), then ends every
  revoked flow it can observe — first right after
  the swap, then a confirmation pass after the policy is verified — and
  proves it — old
  DNS addresses, the peer-direction conntrack entry, and half-closed or
  still-starting flows — keeps connections another remaining rule still
  authorizes, and refuses with a named error instead of a bare `removed:`
  when it cannot prove severance. An inline `#` comment or same-line
  metadata attribute does not hide the rule: the whole configured line
  is removed (attributes and comment included, plus every equivalent
  port spelling), and `allow --direct` reports such a line as already
  present instead of adding a duplicate. The direct writers never
  rewrite `profile.conf`. One accepted
  gap behind a green
  `removed:`: a packet accepted just before the swap but recorded
  in conntrack only after the check runs is invisible to the check — in
  that sub-second window one flow can still finish behind a green
  `removed:`.
  An interrupted `disallow <profile> <host:port> --direct` — a crash,
  kill, or abrupt stop after the `direct.allowlist` line is removed and
  the ruleset swapped but before the connections are proven ended —
  leaves a durable
  pending-revocation record
  (`~/.local/state/egresslock/profiles/<profile>/revoke-pending`). The
  flow may keep going until the next `egresslock ensure
  PROFILE`, which finishes the revocation and clears the record; until
  then `verify <profile>` and the 15-minute timer fail with `verify:
  unfinished revocation …` (rc 1). A completed revocation, an ordinary
  `ensure`/refresh run, and a reboot (which empties conntrack) are
  unchanged.
  A failure in that first pass keeps the existing `conntrack not
  proven clean` disclosure. After the first pass the gateway apply runs
  and the policy is verified; only the confirmation pass that follows
  it can claim the kill or print `removed:`. A later failure still
  fails the command (no `removed:`) and discloses only what the run
  proved: before policy verification, that the policy was not verified
  and the rule may still be in the firewall; after verification but
  before the confirmation, that the rule is out and the policy is
  verified but the connections this run could observe were not proven
  ended; after the confirmation, that the rule is out, the connections
  this run could observe were ended, and the check is clean. Each
  carries the gateway fact — `gateway verified`, `gateway verified,
  then removed by this run's cleanup`, or `gateway not verified` — and
  names `egresslock ensure PROFILE` next. If a connection is believed to
  have survived — for example, because something else changed the
  firewall during the run — run that `ensure` first, then
  `egresslock drop-unauthorized PROFILE PORT`: it ends the
  connections on that port the policy no longer allows, for the
  connections this run could observe, and keeps the connections the
  policy still allows.
  A `disallow --direct` that cannot prove severance
  fails loudly with the state disclosed, and it requires the `conntrack`
  tool. When the profile's installed firewall rules cannot be read, or
  no longer match its pin record (a tampered or drifted profile),
  `disallow --direct` refuses before anything changes (exit code 1, nothing
  removed): run `egresslock ensure PROFILE`, then retry the command.
  That healing `ensure` re-resolves and re-installs every direct
  rule in the profile — the rule being revoked included, so it is
  enforced again (or stays enforced) until the retry removes it — and
  it keeps established direct flows; it is a separate run from the
  retry. If a name the profile uses no longer resolves, that `ensure`
  cannot heal the profile: use the manual recovery,
  [Revoking a rule whose name no longer resolves](../troubleshooting/revocation-name-gone.md).
- **What "direct" changes (and what it does not)** — a direct rule
  bypasses the Squid gateway but does NOT widen egress: the terminal
  scoped drop still applies and fail-closed is unchanged. What moves is
  the enforcement point and its visibility: identity is the pinned A
  set (at most the first 16 sorted distinct addresses — `DNS_SET_MAX`)
  rather than a per-request hostname, there is no hostname access log
  (`denied --direct` lists recent IPv4:port terminal TCP drops from a
  bounded in-kernel set — 24h idle expiry, 16384 entries; every
  successful `denied` view prints one shared caveat before the entries
  and a full record warns, so a short or empty list is not proof that
  nothing was denied), and DNS drift is a verify
  warning until you re-run
  `ensure` (a name that serves one rotating address per query re-pins
  only the one member it saw — see
  [Rotating names](rotating-names.md)).
  It exists because it is the only way to give proxy-unaware clients
  non-HTTP egress (e.g. git-over-SSH) — Squid carries HTTP(S) requests,
  and only a client that speaks HTTP CONNECT can tunnel another
  protocol through it — everything else should pass the gateway's
  allowlist. The failure
  signatures: [paths-and-signatures](paths-and-signatures.md).

### HTTP vs non-HTTP: gateway vs direct

| | gateway allowlist | `allow … --direct` |
|---|---|---|
| protocols | HTTP(S) CONNECT via Squid | any TCP port the rule names |
| identity | hostname at request time | A-set pinned at `ensure` (first 16 sorted distinct) |
| log / `denied` | Squid access.log; `denied` lists hostnames | no hostname log; `denied --direct` lists IPv4:port drops (bounded; a full record warns) |
| failure mode | 403 (visible in `denied`) | silent hang / timeout |

Non-HTTP denials therefore look like a **hang**, not a 403, and plain
`denied` never sees them (the gateway never saw the packet).
`denied PROFILE --direct` lists the IPv4 TCP destinations that hit the
profile's terminal drop, from a bounded set whose entries expire; it
prints the shared caveat before the entries, and a full record prints a
warning that later denials were dropped but are not listed. A short or
empty list does not prove that nothing else was denied. Other protocols
are not permitted for workload egress (DNS `:53` to the bridge gateway
excepted), so UDP/ICMP to other destinations are dropped, not merely
unlisted.
Confirm a direct allow with `rules` and a real client (e.g. `ssh -T
git@git.example.test`). This is a deliberate trade: Squid is the
HTTP(S) gateway; non-HTTP is *transparently* a direct nftables rule
(proxy-capable clients may instead tunnel a non-HTTP connection by
name through the gateway —
[Rotating names](rotating-names.md)).

### Combining with a gateway

- Gateway profiles: egress goes through the Squid gateway
  (allowlist-controlled); every profile's nftables chain permits the
  gateway IP:port. Use the allowlist / `allow` to grow it.
- A direct rule coexists with the gateway (direct
  destinations use the separate nftables-enforced path).

The same host:port may exist in both stores at once — `proxy.allowlist`
and `direct.allowlist`. `disallow` removes from one store only: without
`--direct` it removes from `proxy.allowlist`; with `--direct` it removes
from `direct.allowlist`. Removing one does not remove the other.
