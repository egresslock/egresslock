//! The per-command help topics (`cmd_help` / `help_topic`).
//!
//! Every page is the Rust source of truth and is asserted standalone
//! (non-empty, well-formed, ticket-ID-free). When
//! `EGRESSLOCK_BASH_ORACLE_DIR` points at an extracted
//! `v0.13.0-bash-final`, the pages that still intentionally match the
//! frozen engine are additionally pinned byte-exact against it; the
//! pages that intentionally diverge for the per-profile directory
//! layout (init, config, teardown, allowlist, allowlist-direct) are
//! asserted standalone only — this is the EGL-795 D10 divergence. All
//! text is operator UI: no ticket/process IDs on any surface. Help
//! never touches profile state: no root guard, no lock, no conf load.

use std::ffi::OsStr;
use std::io::{self, Write};

use crate::usage;
use egl_model::diag::ExitCode;

/// The frozen `help ensure` page, byte-exact.
const TOPIC_ENSURE: &str = r#"egresslock ensure [--replace-gateway] PROFILE, all [--yes]

Bring a profile to its enforced state: create its Podman network,
start the anchor container that keeps the profile's network alive
between runs, start the gateway container, install or
refresh its firewall rules (nftables), and verify the result. An
already-converged profile is left running: healthy containers are
kept and no session is cut.

With all (no profile argument) the command ensures every profile in
the default config folder, in conf-file order, and stops at the
first failure. When more than one profile resolves, it prints the
list and requires --yes or a terminal confirmation. A single profile
runs without a prompt, and a run without a terminal and without
--yes refuses with exit 1 and changes nothing. A profile already
converged is a no-op, so a retry is safe.

Arguments and flags:
  PROFILE                 profile to converge (required unless all)
  all                     ensure every profile named by the confdir
  --replace-gateway       same as ensure, but replace the running
                          gateway even when it is healthy (sessions
                          drop until the new container answers). Both
                          positions are legal for --replace-gateway
                          only; a duplicate flag is a usage error. A
                          missing or checkpoint-annotated target image
                          is refused before the old gateway container
                          is removed — earlier ensure steps (network /
                          anchor / nft / pins) are NOT undone; no
                          rollback.
  --yes                   after all only: skip the multi-profile
                          confirmation

Example:
  egresslock ensure main

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help verify` page, byte-exact.
const TOPIC_VERIFY: &str = r#"egresslock verify PROFILE, all, --ensured

Verify only: checks that the profile's network, anchor container, and
firewall rules are in place and healthy, plus the gateway container.
Exit 1 = fail closed —
do not start a workload against a profile that fails verify.

With all (no profile argument) the command checks every profile in
the default config folder. A profile that is not running is a
named failure, not a skip (the same lines as verify PROFILE).
The run continues after each failure and ends with a tally.

With --ensured (no profile argument) the check covers every profile
whose anchor is running, using the confs in the default config
folder. It does not verify a profile whose anchor is not running:
one with no network object, or one whose policy is still installed,
is skipped; a network left without its policy is named as a failure.
egresslock verify PROFILE checks one profile.

Arguments and flags:
  PROFILE      profile to verify (required without all or --ensured)
  all          check every profile named by the confdir
  --ensured    bare aggregate check over profiles with a running
               anchor; takes no profile argument

Example:
  egresslock verify main

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help network` page, byte-exact.
const TOPIC_NETWORK: &str = r#"egresslock network PROFILE

Print the profile's Podman network name.

Arguments and flags:
  PROFILE    profile to look up (required)

Example:
  egresslock network main

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help proxy-env` page, byte-exact.
const TOPIC_PROXY_ENV: &str = r#"egresslock proxy-env PROFILE [token]

Print proxy environment assignments for the profile. Tokens select a
single value: proxyip, proxyport, or noproxy.

The recommended way to write the env file is the bare --out form:
it writes the assignments to a file (mode 0600; default: the account
runtime dir) and prints the real path of that file (directory
symlinks are resolved). Use --out=PATH only as a backup when you
need the file at a specific location; its directory must be writable
only by this account (a group- or world-writable directory is
refused). If you cannot make the directory private,
pass them to podman run with --env KEY=value.

Arguments and flags:
  PROFILE              profile (required)
  token                proxyip, proxyport, or noproxy
  --out[=PATH]         write the env file and print its path

Example:
  egresslock proxy-env main

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help rules` page, byte-exact.
const TOPIC_RULES: &str = r#"egresslock rules PROFILE

Print the profile's firewall rules (nftables policy).

Arguments and flags:
  PROFILE    profile (required)

Example:
  egresslock rules main

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help allowlist` page, byte-exact.
const TOPIC_ALLOWLIST: &str = r#"egresslock allowlist [--direct] PROFILE

Print a profile's configured allowlist entries. With no flag, render
the proxy lane's entries from the profile's `proxy.allowlist` file:
comments and blank lines are stripped and each stored entry prints
once, in file order, under a header naming the lane, the entry count,
the source, and how the names are resolved. An empty file prints the
header with `0 proxy entries` and no rows. An invalid entry fails
closed and names the offending line. With --direct, list the
direct-lane entries configured in the profile's `direct.allowlist`
file (one host:port per line, in file order) under the same header
shape — a read-only view that does not resolve names or change
anything.

Arguments and flags:
  PROFILE      profile (required)
  --direct     list the configured direct-lane entries instead of the
               proxy-lane entries (before or after PROFILE);
               shortcut: egresslock allowlist-direct PROFILE

Examples:
  egresslock allowlist main
  egresslock allowlist main --direct

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error, or the profile conf cannot be loaded (the message
     names the cause)
"#;

/// The frozen `help allowlist-direct` page, byte-exact.
const TOPIC_ALLOWLIST_DIRECT: &str = r#"egresslock allowlist-direct PROFILE

Shortcut for `egresslock allowlist PROFILE --direct`: list the
direct-lane entries configured in the profile's `direct.allowlist`
file (one host:port per line, in file order). Read-only: it does not
resolve names and changes nothing.

Arguments and flags:
  PROFILE    profile (required)

Example:
  egresslock allowlist-direct main

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error, or the profile conf cannot be loaded (the message
     names the cause)
"#;

/// The frozen `help denied` page, byte-exact.
const TOPIC_DENIED: &str = r#"egresslock denied PROFILE [--all] [--days N]
egresslock denied [--direct] PROFILE

Show the hosts the gateway denied in the log window, or with --direct
the direct path's TCP drop record. --all shows the parsed,
de-duplicated proxy view without the allow-covered filter; --days N
limits the window (0 = full log, default 14 days).
--all and --days apply to the gateway log only.

Arguments and flags:
  PROFILE      profile (required)
  --all        proxy view without the allow-covered filter
  --days N     gateway-log window (0 = full log; default 14)
  --direct     read the direct-path nft drop record as IP:PORT;
               accepted before or after PROFILE

Every successful view prints one caveat line on stderr before the
entries: this view covers one lane and a short or empty list is not
proof nothing was denied. A full direct record also warns that later
denials were dropped but are not listed.

Gateway (proxy) limitations:
  - Squid access log only; no direct-lane entries.
  - Parsed and de-duplicated TCP_DENIED/403 destinations.
  - Default 14-day window; allow-covered entries omitted unless --all.
  - 32 MiB tail-biased read cap (EGRESSLOCK_DENIED_MAX_BYTES).
  - A stopped gateway or rotated log can look like no denials.
  - IPv4 literals are not allowlist hostnames: use
    egresslock allow PROFILE IP:PORT --direct, or add the IP to
    NO_PROXY (proxy-env includes direct IPv4 pins; recreate the
    workload).

--direct limitations:
  - Terminal direct-path drops only, IPv4 TCP IP:PORT.
  - Other protocols are not permitted for workload egress (DNS :53 to
    the bridge gateway excepted), so UDP/ICMP to other destinations
    are dropped, not merely unlisted.
  - No gateway/proxy, anti-spoof, IPv6, or pre-terminal drops.
  - Bounded to 16384 entries with a 24h idle expiry.
  - Later denials are not recorded once the record is full.

Examples:
  egresslock denied main
  egresslock denied --direct main

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help allow` page, byte-exact.
const TOPIC_ALLOW: &str = r#"egresslock allow [--direct] PROFILE HOST...

Allow a destination. A name, with or without a port, uses the proxy
path and lands in the gateway allowlist; a bare name means HTTPS/443.
--direct adds a firewall rule instead.

Arguments and flags:
  PROFILE      profile (required)
  HOST...      one or more destinations (proxy path), or exactly one
               host:port with --direct
  --direct     add a firewall rule instead of an allowlist entry; the
               flag is command-level and takes no port. Direct always
               needs host:port (there is no default port). An IPv4
               literal is refused on the proxy path and needs --direct.
               Shortcut: egresslock allow-direct PROFILE HOST:PORT

Every successful run prints one `path:` line naming the store it
changed. A proxy allow on a port other than 80/443 prints a stderr
note with the command to add a firewall rule as well.

Examples:
  egresslock allow main example.com
  egresslock allow main example.com:8443
  egresslock allow main git.example.test:2222 --direct

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help disallow` page, byte-exact.
const TOPIC_DISALLOW: &str = r#"egresslock disallow [--direct] PROFILE HOST...

Remove a destination from one path and re-ensure the profile.

Arguments and flags:
  PROFILE      profile (required)
  HOST...      one or more destinations (proxy path), or exactly one
               host:port with --direct
  --direct     remove the firewall rule instead of the allowlist
               entry; the flag is command-level. Removal is
               path-scoped: the same host:port may exist in both
               stores, and each removal needs its matching path.
               Removing a direct rule also ends the established
               flows it allowed, except flows to a destination the
               policy still allows on the same TCP port.
               Shortcut: egresslock disallow-direct PROFILE HOST:PORT

Every successful run prints one `path:` line naming the store it
changed.

Examples:
  egresslock disallow main example.com:443
  egresslock disallow main git.example.test:2222 --direct

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help allow-direct` page, byte-exact.
const TOPIC_ALLOW_DIRECT: &str = r#"egresslock allow-direct PROFILE HOST:PORT

Shortcut for `egresslock allow PROFILE HOST:PORT --direct`: add a
direct firewall rule for host:port (it does not change client proxy
settings).

Arguments and flags:
  PROFILE     profile (required)
  HOST:PORT   host and port to allow directly (port required)

Example:
  egresslock allow-direct main db.example.test:5432

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help disallow-direct` page, byte-exact.
const TOPIC_DISALLOW_DIRECT: &str = r#"egresslock disallow-direct PROFILE HOST:PORT

Shortcut for `egresslock disallow PROFILE HOST:PORT --direct`:
remove a direct firewall rule. Removing the rule also ends the
established direct flows it allowed, including flows to addresses the
rule allowed before a DNS refresh changed it, except flows to a
destination the policy still allows on the same TCP port.

Arguments and flags:
  PROFILE     profile (required)
  HOST:PORT   host and port to revoke (port required)

Example:
  egresslock disallow-direct main db.example.test:5432

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help allow-host` page, byte-exact.
const TOPIC_ALLOW_HOST: &str = r#"egresslock allow-host PROFILE HOST:PORT

Compatibility name for `egresslock allow PROFILE HOST:PORT --direct`
(kept so existing scripts keep working; expect removal in a later
release). Adds a direct firewall rule for host:port (it does not
change client proxy settings).

Arguments and flags:
  PROFILE     profile (required)
  HOST:PORT   host and port to allow directly (port required)

Example:
  egresslock allow-host main db.example.test:5432

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help disallow-host` page, byte-exact.
const TOPIC_DISALLOW_HOST: &str = r#"egresslock disallow-host PROFILE HOST:PORT

Compatibility name for
`egresslock disallow PROFILE HOST:PORT --direct` (kept so existing
scripts keep working; expect removal in a later release).

Remove a direct firewall rule. Removing the rule also ends the
established direct flows it allowed, including flows to addresses the
rule allowed before a DNS refresh changed it, except flows to a
destination the policy still allows on the same TCP port.

Arguments and flags:
  PROFILE     profile (required)
  HOST:PORT   host and port to revoke (port required)

Example:
  egresslock disallow-host main db.example.test:5432

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help drop-unauthorized` page, byte-exact.
const TOPIC_DROP_UNAUTHORIZED: &str = r#"egresslock drop-unauthorized PROFILE PORT

End connections on a port that the profile's policy no longer allows.

This is the recovery step printed when `disallow --direct` removes a
rule but cannot end the connections that used it. It reads the live
firewall rules, ends the connections on PORT that the policy no
longer allows (including connections to addresses the rule allowed
before a DNS refresh changed it), keeps the connections the policy
still allows, and reports success only after a fresh check finds none
left. Safe to run again.

Arguments and flags:
  PROFILE     profile (required)
  PORT        TCP port to check (1-65535)

Example:
  egresslock drop-unauthorized main 5432

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help init` page, byte-exact.
const TOPIC_INIT: &str = r#"egresslock init NAME [--subnet CIDR]

Write a new profile directory
(ACCOUNT_HOME/.config/egresslock/profiles/NAME/) containing a
starter profile.conf (schema = 1), an empty proxy.allowlist and an
empty direct.allowlist (both 0600). The starter routes application
traffic through the gateway only, so it denies every destination
until you add one with
`egresslock allow NAME HOST[:PORT]` (DNS to the bridge resolver
is still allowed). Then run `egresslock ensure NAME`. The profile
name comes from the directory name.

Arguments and flags:
  NAME               profile name (required)
  --subnet CIDR      private CIDR for the profile's own bridge
                     network — the range its containers get addresses
                     from; internal plumbing, not a LAN or access
                     grant. Optional; auto-picked if omitted. Pass
                     only to avoid clashing with a range your host
                     already uses, or to keep a stable per-profile
                     range; it does not change what the profile can
                     reach.
  --subnet=CIDR      same as --subnet CIDR

Examples:
  egresslock init work
  egresslock init work --subnet 10.199.1.0/24

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help list` page, byte-exact.
const TOPIC_LIST: &str = r#"egresslock list

List the profiles configured for this account.

Example:
  egresslock list

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help doctor` page, byte-exact.
const TOPIC_DOCTOR: &str = r#"egresslock doctor

Host environment probe: podman, netavark, nft, conntrack (the
container runtime, its network helper, the firewall tool, and
connection tracking), and unprivileged user namespaces.

Also printed:
  - advisory lines for the rootless network helper binaries found on
    PATH (the live helper holding the shared namespace is not
    probed), the rootless network namespace, bridge driver,
    gateway image base, and the optional egl-base image base
  - a `running gateway:` line naming profiles whose running gateway
    container image ID differs from the tagged image, with a
    replace-only or rebuild-first remedy; silent when no gateway
    runs, UNKNOWN when the comparison cannot be read
  - a `podman_cve:` line naming each known-vulnerable advisory that
    matches the Podman version — one line per matching advisory
  - a `workloads:` section (only with --workloads) reporting running
    containers in this account that are attached to an egresslock-*
    network, the host network, or a container namespace, with the
    launch-obligation checks that failed; to read capabilities and
    no-new-privileges it runs `cat /proc/1/status` inside each listed
    container (bounded, best effort; an unreadable read prints
    UNKNOWN). Without --workloads, doctor prints a `workloads:`
    pointer line and does not inspect or enter running containers.
    The workload and version lines are advisory: they never change
    the exit code, and the section never claims a check of a future
    launch.

Kit and AppArmor checks live in egresslock-setup (see
`egresslock-setup --help`).

Arguments and flags:
  --workloads  also scan running workload containers (advisory): list
               and inspect them, and read their capabilities and
               no-new-privileges state. Bare doctor is a fast host
               probe and prints only a pointer line.

Example:
  egresslock doctor
  egresslock doctor --workloads

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help build-gateway` page, byte-exact.
const TOPIC_BUILD_GATEWAY: &str = r#"egresslock build-gateway [--force]

Rebuild the gateway image into this account's Podman image store
from the gateway/ directory next to the engine. No profile config is
loaded. Without --force it skips the build when the image already
matches the base image pinned by the kit; --force rebuilds anyway,
without reusing cached layers.

Arguments and flags:
  --force    rebuild even when the image is already current

Example:
  egresslock build-gateway

Exit codes:
  0  success
  1  fail closed (the message names the cause)
  2  usage error
"#;

/// The frozen `help teardown` page, byte-exact.
const TOPIC_TEARDOWN: &str = r#"egresslock teardown PROFILE
egresslock teardown all [--yes]
egresslock teardown --orphans

Remove the profile's containers (the anchor and the gateway), its
network, and its firewall chain from the kit's nftables table. When
it was the last profile and no kit network is in use, the shared
table (with the shared p_v6deny chain) is removed too.
A network still in use, an unreadable listing, or a failed removal
keeps the firewall state; the run names why and the next step.

`teardown PROFILE` needs no config: it derives the object names
from the profile name, so shrinking a profile whose config is already
archived still works. A well-formed name with nothing left reports
the objects as not present and exits 0. `v6deny` is reserved for the
shared IPv6-deny chain, so `teardown v6deny` exits 2.

`teardown all` tears down every profile named by a directory in
the account config directory's `profiles/` tree
(profiles/NAME/; the directory names select; their contents are never
read). It prints the profile names first and, when
more than one profile resolves, requires `--yes` or an interactive
confirmation; a non-interactive run without `--yes` refuses and
removes nothing. Zero profile directories is a named error pointing at
`--orphans`. A legacy `all.conf` is refused.

`teardown --orphans` needs no config: it removes the kit containers,
networks, and profile chains that no remaining profile directory
owns (profiles/NAME/), then deletes the shared table when no config,
kit network, kit container, or kit chain is left. A live profile is
never touched; an unmigrated legacy `*.conf` (run
scripts/migrate-v015-to-v016.sh, see docs/setup/upgrade.md) or an
unreadable or damaged profile directory is kept and named. Ownership
is the `egresslock-` name prefix, not who created an object: an
`egresslock-*` container or network you created by hand is treated
as a kit object (an in-use network is kept and named; containers are
force-removed, and one that cannot be removed is named and keeps the
table), so rename it first if it must survive. A config directory that
exists but cannot be listed is a named refusal. Use it after archiving
a profile's config, or when uninstalling after `teardown all --yes`.
The retired `--runtime` form exits 2 and names these two commands.

Every listing is bounded at 5s. If one fails, the run names what it
could not see, prints `incomplete teardown` (or `incomplete sweep`),
and exits 1; a failed removal or a kept network still exits 0 with
its own note. The firewall table is kept when a kit network is kept
in use, a kit container could not be removed, or the network listing
failed (a workload may still be using one): remove the workload (or
the named container), or re-run once the listing succeeds, to delete
it.

Arguments and flags:
  PROFILE       tear down one profile; its config may already be gone
  all           every profile named by a `profiles/NAME/` directory
  --yes         after all only: skip the confirmation
                for a multi-profile run
  --orphans     sweep kit objects no remaining profile config owns

Examples:
  egresslock teardown main
  egresslock teardown all --yes
  egresslock teardown --orphans

Exit codes:
  0  success (including a kept object the run disclosed)
  1  incomplete listing, refused `all` confirmation, or fail closed
  2  usage error
"#;

/// The frozen `help config` page, byte-exact.
const TOPIC_CONFIG: &str = r#"Profile configuration

Profiles, rules, and gateways come from a strictly-validated
declarative config file. A config is REQUIRED: the engine has no
compiled-in profiles.

Location and shape:
  - One unix account has ONE config directory, always
    ACCOUNT_HOME/.config/egresslock (the home comes from the passwd
    database, not $HOME, so a changed HOME cannot move it).
  - Each profile lives in `profiles/<name>/` inside that directory
    (a 0700 directory), holding profile.conf (0600, the v1 INI
    format: schema = 1, [network] subnet/gateway_ip/gateway_port,
    optional [gateway] read_timeout guidance, [policy]),
    proxy.allowlist (0600, required), and direct.allowlist (0600,
    optional on read — absent means zero direct rules). The profile
    name comes from the directory name, never from the file.
  - An unmigrated legacy `*.conf` directly in the config directory
    (flat v0.15 layout) fails every profile-reading command closed
    with an exit 2 naming the legacy files and pointing at
    scripts/migrate-v015-to-v016.sh and docs/setup/upgrade.md; run
    the migration script before upgrading an existing account.

Resolution:
  - A profile subcommand without its profile directory exits 2 with
    `no profile config`.
  - `list` and `verify --ensured` aggregate every profile directory
    there; `teardown all` selects every profile directory by name.
  - `teardown PROFILE` / `teardown --orphans` load NO conf at all
    (they derive object names from the profile name or consult
    profile-directory presence only — the recovery paths when the
    config is already gone).
  - Every conf-resolving invocation prints exactly ONE stderr
    resolution line (every time, TTY-independent): `using config
    PATH` for a named profile, or `using configs in DIR (N
    profiles)` for a command that covers several profiles; teardown
    prints none.

See examples/profiles/main/ for a worked config example.

Which check answers which question — four commands, four layers:
  checks:
    egresslock doctor                      host env (podman/nft/userns)
    egresslock-setup doctor [ACCOUNT]      kit/account wiring
    egresslock-setup apparmor check        pasta AppArmor patch
    egresslock verify PROFILE            profile runtime (fail-closed)
"#;

/// The `help env` page. Byte-exact with the frozen page except the
/// `EGRESSLOCK_LOCK_WAIT` entry's one-year clamp (EGL-741 F5, EGL-756
/// D2), which the oracle test aligns via the entry anchor below.
const TOPIC_ENV: &str = r#"Environment overrides:
  NFT_BIN                absolute path to nft (default: $PATH first, then
                          /usr/sbin/nft)
  CONNTRACK_BIN          absolute path to conntrack (default: $PATH first,
                          then /usr/sbin/conntrack) — required
                          by `disallow --direct`'s revocation flush
  EGRESSLOCK_ALLOW_ROOT=1
                          allow running as root (NOT recommended — root's
                          Podman store and network namespace are
                          separate from every account's)
  EGRESSLOCK_GW_LOG_MAX_BYTES
                          gateway log rotation cap in bytes
                          (default 32 MiB; 0 = no cap)
  EGRESSLOCK_DENIED_MAX_BYTES
                          `denied` log-read cap in bytes — the newest
                          N bytes are read, partial first line dropped
                          (default 32 MiB; 0 = the full log)
  EGRESSLOCK_LOCK_WAIT   seconds to wait for the account lock before a
                          writer gives up (fail closed; default 30;
                          `verify` waits 5 and then proceeds without
                          it; 0 = don't wait; values above one year are
                          clamped to one year)
  EGRESSLOCK_GW_CLEANUP_GRACE
                          seconds an unreferenced gateway config file or
                          private stage directory is kept before a later
                          apply removes it (default 3600; 0 = eligible
                          immediately). Host-side
                          /tmp/egresslock-allowlist.* staging
                          directories are kept until they are 10 s older
                          than this window. That margin is age-based,
                          not a liveness check: applies that share the
                          account lock are serialized, but a stage older
                          than the margin is removable even if another
                          lock domain under the same uid is still using
                          it.

Every EGRESSLOCK_* variable in the process environment is checked at
startup. Unknown names are not read and print a warning on stderr;
retired names (EGRESSLOCK_CONF, EGRESSLOCK_LEGACY_PREFIX) print the
retired warning instead. The command continues with the same output
and exit code.

Test-harness overrides (not operator options) live in
`egresslock help env test`.
"#;

/// The frozen `help env test` page, byte-exact.
const TOPIC_ENV_TEST: &str = r#"Test-harness overrides (not operator options):

No shipped workflow tells an operator to set these; do not set them
for a production install. Overrides below marked `requires
EGRESSLOCK_KIT_ALLOW_NON_ROOT=1` are ignored without it: the
production default applies, and the engine warns when it ignores a
set override. The warning fires only where the command
resolves the override, not on every invocation. These names are
recognized by the startup EGRESSLOCK_* scan, so a harness environment
never triggers its unknown-name warning.

  EGRESSLOCK_KIT_ALLOW_NON_ROOT=1
                          allow non-root runs of the harness hooks;
                          test mode is off by default — only exactly
                          1 turns it on, and any other value (e.g.
                          true) warns and leaves test mode off
  EGRESSLOCK_ANCHOR_IMAGE
                          anchor image (default: the digest-pinned
                          alpine fallback; no local image is preferred;
                          requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_GW_IMAGE     gateway image (default:
                          localhost/egresslock-gateway:latest;
                          requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_SHARE        kit data directory override for the egl-base
                          example image (default: the engine's own
                          directory, else the .deb share;
                          requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_SKIP_NETNS_PROBE=1
                          skip the rootless network-namespace preflight
                          check
  EGRESSLOCK_USERNS_SYSCTL
                          `userns:` doctor row sysctl file (default:
                          the kernel's unprivileged-userns sysctl;
                          requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
"#;

/// `help_topic` (`egresslock:943-947`): the page bytes for one known
/// topic — the 20 dispatch verbs plus `config`, `env`, and the hidden
/// `env test` pair (EGL-410).
#[must_use]
pub fn topic_page(topic: &str) -> Option<&'static str> {
    let page = match topic {
        "ensure" => TOPIC_ENSURE,
        "verify" => TOPIC_VERIFY,
        "network" => TOPIC_NETWORK,
        "proxy-env" => TOPIC_PROXY_ENV,
        "rules" => TOPIC_RULES,
        "allowlist" => TOPIC_ALLOWLIST,
        "allowlist-direct" => TOPIC_ALLOWLIST_DIRECT,
        "denied" => TOPIC_DENIED,
        "allow" => TOPIC_ALLOW,
        "disallow" => TOPIC_DISALLOW,
        "allow-direct" => TOPIC_ALLOW_DIRECT,
        "disallow-direct" => TOPIC_DISALLOW_DIRECT,
        "allow-host" => TOPIC_ALLOW_HOST,
        "disallow-host" => TOPIC_DISALLOW_HOST,
        "drop-unauthorized" => TOPIC_DROP_UNAUTHORIZED,
        "init" => TOPIC_INIT,
        "list" => TOPIC_LIST,
        "doctor" => TOPIC_DOCTOR,
        "build-gateway" => TOPIC_BUILD_GATEWAY,
        "teardown" => TOPIC_TEARDOWN,
        "config" => TOPIC_CONFIG,
        "env" => TOPIC_ENV,
        _ => return None,
    };
    Some(page)
}

/// `usage_error_help` (`egresslock:124-128`): cause + the help usage
/// line + the command-list pointer; the caller exits 2.
fn usage_error_help(cause: &str, stderr: &mut dyn Write) -> io::Result<ExitCode> {
    writeln!(stderr, "Error: {cause}")?;
    writeln!(stderr, "usage: egresslock help [COMMAND or config or env]")?;
    writeln!(stderr, "run 'egresslock help' for the command list.")?;
    Ok(ExitCode::Usage)
}

/// `egresslock help [topic...]` (`cmd_help`, `egresslock:143-941`):
/// the hidden two-token `env test` pair (EGL-410) matches before the
/// one-topic check, more than one topic is a usage error, no topic
/// prints the full usage, a known topic prints its page (rc 0), and
/// anything else is a usage error (rc 2).
pub fn run_help(
    args: &[std::ffi::OsString],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    // EGL-410: match the `env test` pair first, so every other
    // multi-token input keeps the at-most-one message.
    if args.len() == 2 && args[0] == *OsStr::new("env") && args[1] == *OsStr::new("test") {
        write!(stdout, "{TOPIC_ENV_TEST}")?;
        return Ok(ExitCode::Ok);
    }
    if args.len() > 1 {
        return usage_error_help("egresslock help takes at most one topic.", stderr);
    }
    // No topic (or an empty one) prints the full usage (`cmd_help`'s
    // `-z "$topic"` arm), rc 0.
    let topic = match args.first() {
        None => {
            usage::full_usage(stdout)?;
            return Ok(ExitCode::Ok);
        }
        Some(first) => first.to_string_lossy().into_owned(),
    };
    if topic.is_empty() {
        usage::full_usage(stdout)?;
        return Ok(ExitCode::Ok);
    }
    if let Some(page) = topic_page(&topic) {
        write!(stdout, "{page}")?;
        return Ok(ExitCode::Ok);
    }
    usage_error_help(&format!("unknown help topic '{topic}'."), stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::process::Command;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn run(list: &[&str]) -> (ExitCode, String, String) {
        let mut stderr: Vec<u8> = Vec::new();
        let mut stdout: Vec<u8> = Vec::new();
        let code = run_help(&args(list), &mut stdout, &mut stderr).unwrap();
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    /// The anchor for the one recorded `help env` divergence (EGL-741
    /// F5 / EGL-756 D2): the frozen `v0.13.0-bash-final` tag predates
    /// the `EGRESSLOCK_LOCK_WAIT` one-year clamp, and the tag is
    /// immutable. When both pages carry the variable's entry,
    /// [`align_env_lock_wait_entry`] swaps the frozen entry for the
    /// port's entry; the wording stays owned by the `TOPIC_ENV` unit
    /// pin and is never duplicated here.
    const ENV_LOCK_WAIT_ANCHOR: &str = "EGRESSLOCK_LOCK_WAIT";

    /// Return the `EGRESSLOCK_LOCK_WAIT` entry — its variable line plus
    /// the indented continuation lines — or `None` when the anchor is
    /// absent.
    fn env_lock_wait_entry(page: &str) -> Option<&str> {
        let anchor = page.find(ENV_LOCK_WAIT_ANCHOR)?;
        let start = page[..anchor].rfind('\n').map_or(0, |i| i + 1);
        let mut offset = start;
        for line in page[start..].split_inclusive('\n') {
            let body = line.trim_end_matches('\n');
            if offset > start && body.starts_with("  ") && !body.starts_with("   ") {
                return Some(&page[start..offset]);
            }
            offset += line.len();
        }
        Some(&page[start..])
    }

    /// Align the frozen `EGRESSLOCK_LOCK_WAIT` entry to the port's
    /// entry. Only the first entry on each side is replaced, and only
    /// while both pages carry it; any other input is returned
    /// unchanged, so a missing anchor (on either side) falls back to
    /// the raw byte comparison and reds — fail-closed both ways.
    fn align_env_lock_wait_entry(frozen: &str, port: &str) -> String {
        let Some(port_entry) = env_lock_wait_entry(port) else {
            return frozen.to_owned();
        };
        let Some(frozen_entry) = env_lock_wait_entry(frozen) else {
            return frozen.to_owned();
        };
        frozen.replacen(frozen_entry, port_entry, 1)
    }

    #[test]
    fn no_topic_prints_the_full_usage() {
        let (code, stdout, stderr) = run(&[]);
        assert_eq!(code, ExitCode::Ok);
        assert!(stderr.is_empty());
        assert!(stdout.starts_with("Usage:\n  egresslock COMMAND [args...]"));
        assert!(stdout.contains("Commands:"));
        assert!(stdout.ends_with("kit stamp (or 'dev')\n"));
    }

    #[test]
    fn env_test_matches_before_the_one_topic_check() {
        let (code, stdout, stderr) = run(&["env", "test"]);
        assert_eq!(code, ExitCode::Ok);
        assert!(stderr.is_empty());
        assert!(stdout.starts_with("Test-harness overrides (not operator options):"));
    }

    #[test]
    fn multi_topic_and_unknown_topics_are_usage_errors() {
        let (code, stdout, stderr) = run(&["ensure", "verify"]);
        assert_eq!(code, ExitCode::Usage);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            concat!(
                "Error: egresslock help takes at most one topic.\n",
                "usage: egresslock help [COMMAND or config or env]\n",
                "run 'egresslock help' for the command list.\n",
            )
        );
        // A three-token env-shape is still the at-most-one error.
        let (code, _, stderr) = run(&["env", "test", "extra"]);
        assert_eq!(code, ExitCode::Usage);
        assert!(stderr.contains("takes at most one topic"));
        let (code, stdout, stderr) = run(&["bogus"]);
        assert_eq!(code, ExitCode::Usage);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            concat!(
                "Error: unknown help topic 'bogus'.\n",
                "usage: egresslock help [COMMAND or config or env]\n",
                "run 'egresslock help' for the command list.\n",
            )
        );
    }

    #[test]
    fn every_hidden_command_still_has_a_page() {
        // Hidden aliases are dispatch citizens with pages.
        for verb in [
            "allow-direct",
            "disallow-direct",
            "allow-host",
            "disallow-host",
            "allowlist-direct",
        ] {
            assert!(topic_page(verb).is_some(), "page for {verb}");
        }
    }

    #[test]
    fn the_env_lock_wait_alignment_is_entry_scoped_and_fail_closed() {
        let frozen = "head\n  EGRESSLOCK_LOCK_WAIT   old\n                          tail)\n  EGRESSLOCK_GW_CLEANUP_GRACE\n                          next\n";
        let port = "head\n  EGRESSLOCK_LOCK_WAIT   new\n                          tail; clamp)\n  EGRESSLOCK_GW_CLEANUP_GRACE\n                          next\n";
        assert_eq!(align_env_lock_wait_entry(frozen, port), port);

        // A missing anchor on either side leaves the frozen bytes
        // untouched, so the raw comparison still reds instead of
        // silently passing.
        assert_eq!(
            align_env_lock_wait_entry(frozen, "head\n  EGRESSLOCK_GW_CLEANUP_GRACE\n"),
            frozen
        );
        assert_eq!(
            align_env_lock_wait_entry("head\n  EGRESSLOCK_GW_CLEANUP_GRACE\n", port),
            "head\n  EGRESSLOCK_GW_CLEANUP_GRACE\n"
        );

        // Only the first entry moves; a second one stays frozen and
        // therefore still compares.
        assert_eq!(
            align_env_lock_wait_entry(&format!("{frozen}{frozen}"), &format!("{port}{port}")),
            format!("{port}{frozen}")
        );
    }

    /// EGL-704 D1: every help page is asserted standalone — present,
    /// non-empty, a newline-terminated `egresslock <topic>` synopsis
    /// block with no tabs and no process IDs — so `cargo test` is
    /// meaningful in the tag-less public snapshot.
    const DIVERGED_TOPICS: &[&str] = &[
        "init",
        "config",
        "teardown",
        "allowlist",
        "allowlist-direct",
    ];

    /// The full usage summary carries the v1 `init` index row while the
    /// other rows stay byte-identical to the frozen engine.
    const DIVERGED_FULL_USAGE_ANCHOR: &str =
        "egresslock init NAME [--subnet CIDR]              write a starter profile directory";

    /// Topics whose text intentionally diverges for the per-profile
    /// directory layout (EGL-795 D10). Each has a standalone v1
    /// assertion below; byte-parity against the frozen engine is
    /// retired for them.
    #[test]
    fn diverged_pages_carry_the_v1_layout() {
        for topic in DIVERGED_TOPICS {
            let page = topic_page(topic).expect("page exists");
            assert!(
                page.contains("profiles/")
                    || page.contains("proxy.allowlist")
                    || page.contains("direct.allowlist"),
                "{topic} page does not mention the v1 profile layout: {page}"
            );
        }
        let init = topic_page("init").unwrap();
        assert!(init.contains("profiles/NAME/"));
        assert!(!init.contains("NAME.conf"));
        let teardown = topic_page("teardown").unwrap();
        assert!(teardown.contains("profiles/"));
        let config = topic_page("config").unwrap();
        assert!(config.contains("profiles/<name>/"));
        assert!(config.contains("scripts/migrate-v015-to-v016.sh"));
        assert!(config.contains("docs/setup/upgrade.md"));
        assert!(config.contains("examples/profiles/main/"));
        let allowlist = topic_page("allowlist").unwrap();
        assert!(allowlist.contains("proxy.allowlist"));
        assert!(allowlist.contains("direct.allowlist"));
        let allowlist_direct = topic_page("allowlist-direct").unwrap();
        assert!(allowlist_direct.contains("direct.allowlist"));
        let mut full: Vec<u8> = Vec::new();
        usage::full_usage(&mut full).unwrap();
        let full = String::from_utf8(full).unwrap();
        assert!(
            full.contains(DIVERGED_FULL_USAGE_ANCHOR),
            "full usage omits the v1 init row:\n{full}"
        );
    }

    /// The frozen engine (opt-in) is pinned byte-for-byte for the
    /// topics that still intend to match it, except the one recorded
    /// `env` entry the alignment helper owns. Diverged topics are
    /// asserted standalone above.
    #[test]
    fn help_pages_are_well_formed_and_optionally_match_the_frozen_engine() {
        let topics: Vec<&str> = usage::ENGINE_COMMANDS
            .iter()
            .copied()
            .chain(["config", "env"])
            .collect();
        for topic in &topics {
            let page = topic_page(topic).unwrap_or_else(|| panic!("missing page for {topic}"));
            assert!(!page.is_empty(), "empty page for {topic}");
            if usage::ENGINE_COMMANDS.contains(topic) {
                assert!(
                    page.starts_with(&format!("egresslock {topic}")),
                    "page for {topic} does not start with its synopsis: {page:?}"
                );
            }
            assert!(
                page.ends_with('\n'),
                "page for {topic} is not newline-terminated"
            );
            assert!(!page.contains('\t'), "page for {topic} carries a tab");
            assert!(
                !page.contains("EGL-") && !page.contains("ARC-"),
                "page for {topic} leaks a process ID"
            );
        }
        assert!(TOPIC_ENV_TEST.starts_with("Test-harness overrides"));
        assert!(TOPIC_ENV_TEST.ends_with('\n'));
        // EGL-741 F5 / EGL-756 D2: the port's `help env` carries the
        // one-year clamp; the pre-clamp tail must not survive.
        let env_flat = TOPIC_ENV.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            env_flat.contains("values above one year are clamped to one year"),
            "help env is missing the EGRESSLOCK_LOCK_WAIT one-year clamp"
        );
        assert!(
            !TOPIC_ENV.contains("0 = don't wait)"),
            "help env still carries the pre-clamp EGRESSLOCK_LOCK_WAIT tail"
        );
        let mut ours: Vec<u8> = Vec::new();
        usage::full_usage(&mut ours).unwrap();
        let usage_text = String::from_utf8(ours).unwrap();
        assert!(usage_text.starts_with("Usage:\n  egresslock COMMAND [args...]"));
        for topic in usage::visible_commands() {
            assert!(
                usage_text.contains(&format!("egresslock {topic}")),
                "full usage omits {topic}"
            );
        }

        let Some(dir) = std::env::var_os("EGRESSLOCK_BASH_ORACLE_DIR") else {
            return;
        };
        let script = std::path::Path::new(&dir).join("egresslock");
        assert!(
            script.is_file(),
            "EGRESSLOCK_BASH_ORACLE_DIR is set but {} is not a file",
            script.display()
        );
        let frozen = |topic: &str| {
            Command::new("bash")
                .arg(&script)
                .arg("help")
                .args(topic.split(' ').filter(|t| !t.is_empty()))
                .output()
                .expect("frozen engine runs")
        };
        for topic in topics {
            if DIVERGED_TOPICS.contains(&topic) {
                continue;
            }
            let out = frozen(topic);
            let frozen_page = String::from_utf8_lossy(&out.stdout).into_owned();
            let ours = topic_page(topic).expect("page exists");
            let expected = if topic == "env" {
                align_env_lock_wait_entry(&frozen_page, ours)
            } else {
                frozen_page
            };
            assert_eq!(expected, ours, "page bytes for {topic}");
        }
        // The hidden two-token pair.
        let out = frozen("env test");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).into_owned(),
            TOPIC_ENV_TEST
        );
        // EGL-795 D10: the full usage summary's `init` row now names
        // the v1 profile directory, so its byte comparison against the
        // frozen summary is retired; the standalone pin above owns it.
    }
}
