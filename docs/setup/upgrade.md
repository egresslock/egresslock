# How to: upgrade the kit

Upgrade the installed kit to a new build. Accounts, allowlists, and
enabled timers are not touched — no re-setup needed. An account still
on the flat `v0.15` profile layout must run the one-shot migration in
[Migrating from v0.15 to v0.16](migrate-v015-to-v016.md) after
installing the new build and before re-ensuring profiles.

### 1. Check what is installed

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

dpkg -l egresslock      # the .deb channel's installed version
egresslock --version    # the deployed commit stamp
```

<details><summary>Expected output:</summary>
note the deployed commit — the next step reads the release notes
between this and the new build:

<pre>
$ dpkg -l egresslock
Desired=Unknown/Install/Remove/Purge/Hold
| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst
|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)
||/ Name           Version      Architecture Description
+++-==============-============-============-=================
ii  egresslock      <VERSION>    <ARCH>       egress lock kit
$ egresslock --version
version: <VERSION>
commit: <commit>
deployed: 2026-10-09T12:00:00Z
</pre>

Troubleshooting:
- prints `dev`: the bare command resolved to a checkout copy, not the
  installed kit; check `command -v egresslock` — the installed PATH
  wrapper is `/usr/local/bin/egresslock`.
</details>

<details><summary>Tarball (prefix) install instead?</summary>
`dpkg -l` shows nothing for the tarball install. Set `PREFIX` to the
existing install's absolute path, not a new destination. If you use
the PATH wrapper, `cat /usr/local/bin/egresslock` shows that path in
its `# egresslock-path-wrapper prefix=…` line; if wrappers were
skipped, use the path you installed to.

<pre>
$ PREFIX=/opt/egresslock                 # edit to match your existing prefix
$ cat "$PREFIX/VERSION"
version: <VERSION>
commit: <commit>
deployed: 2026-10-09T12:00:00Z
</pre>

Use this same `PREFIX` in step 3.
</details>

### 2. Read the release notes between the two versions

Open `CHANGELOG.md` — in the
[public repository](https://github.com/egresslock/egresslock/blob/master/CHANGELOG.md),
a source checkout, or a built tarball (the `.deb` does not ship it) —
and read the entries between your deployed commit (step 1) and the
version you are upgrading to.
Most upgrades have nothing special — you are looking for
**action-required** items (e.g. a conf format change), which come
with their instructions. The image rebuilds in step 4 are
plain commands: they no-op on their own when nothing changed.

### 3. Get and install the new build

Build the new `.deb` from a source checkout and install it. An upgrade
replaces the installed version ("preparing to replace"); account data,
allowlists, and enabled timers survive.

```sh
# your own user — no sudo needed to build
# prompt: $ (your own prompt)

ARCH="$(dpkg --print-architecture)"          # amd64 | arm64
rustup target add "$(uname -m)-unknown-linux-musl"   # once
[ -d ~/egresslock ] || git clone https://github.com/egresslock/egresslock ~/egresslock
cd ~/egresslock
git pull
rm -f ./packaging/egresslock_*.deb
./packaging/build-deb.sh        # → "packaging/egresslock_<VERSION>_<ARCH>.deb"
```

Requires Rust 1.85+ with the matching `musl` target, `git`, and
`dpkg-deb` ([install requirements](install.md#requirements)); zero
external crates, so the build is offline and `--locked`. An `arm64`
build on an `amd64` host needs `EGRESSLOCK_DEB_ARCH=arm64` (and the
aarch64 `musl` target).

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo dpkg -i ./packaging/egresslock_*_"${ARCH}".deb
```

<details><summary>Expected output:</summary>

<pre>
$ ./packaging/build-deb.sh
build-deb: version <VERSION>
build-deb: built packaging/egresslock_<VERSION>_<ARCH>.deb (version <VERSION>)
$ sudo dpkg -i ./packaging/egresslock_*_"${ARCH}".deb
(Reading database ... 118294 files and directories currently installed.)
Preparing to unpack .../egresslock_<VERSION>_<ARCH>.deb ...
Unpacking egresslock (<VERSION>) over (<OLD VERSION>) ...
Setting up egresslock (<VERSION>) ...
</pre>
</details>

Stabilized releases stamp the bare `<VERSION>`; dev-line builds
(those whose `VERSION_BASE` still carries `~dev`) stamp
`<VERSION>~dev+git<YYYYMMDDHHMMSS>.<short12>` (with `-dirty` on an
uncommitted tree).

<details><summary>Alternative: tarball (manual prefix) install</summary>
Build the tarball from the same checkout, unpack it outside the
checkout (the archive extracts to `egresslock/`), and deploy it to the
existing prefix (the `PREFIX` from step 1, not a new destination):

```sh
# your own user — no sudo needed to build
# prompt: $ (your own prompt)

cd ~/egresslock
rm -f ./packaging/egresslock_*.tar.gz
./packaging/build-tarball.sh
mkdir -p ~/egresslock-tarball
tar -xzf ./packaging/egresslock_*.tar.gz -C ~/egresslock-tarball
```

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

cd ~/egresslock-tarball
PREFIX=/opt/egresslock                 # edit to match your existing prefix
sudo ./egresslock/install-kit.sh --prefix "$PREFIX"
```

<pre>
$ ./packaging/build-tarball.sh
build-tarball: built packaging/egresslock_<VERSION>.tar.gz (version <VERSION>)
$ tar -xzf ./packaging/egresslock_*.tar.gz -C ~/egresslock-tarball
$ PREFIX=/opt/egresslock
$ sudo ./egresslock/install-kit.sh --prefix "$PREFIX"
PATH wrapper installed: /usr/local/bin/egresslock to /opt/egresslock/egresslock
PATH wrapper installed: /usr/local/sbin/egresslock-setup to /opt/egresslock/egresslock-setup

successfully installed! kit is at: /opt/egresslock
  version: <VERSION> commit: <full-sha> deployed: <UTC>
</pre>

(The same AppArmor advisory and next-step block as a first install
follows; accounts are not touched.)
</details>

### 4. Rebuild the images if the base moved

The gateway and example images are built from one Debian base pin.
When that pin moves, both images need a rebuild, and each profile
with a running gateway needs an explicit replace. If you have multiple
accounts it needs to be done for each one.  As the account —
switch into the account's shell:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo -iu ACCOUNT
```

<details><summary>Expected output:</summary>
the prompt changes — you are now the account:

<pre>
$ sudo -iu <account>
<account>@host:~$
</pre>
</details>

```sh
# account — you are in the account shell
# prompt: <account>@host:~$

egresslock doctor --workloads | grep -E 'gateway image|stale:|rebuild:|running gateway:|podman_cve:|workloads:|^  |egl-base image'    # does doctor flag an image rebuild, a podman advisory, or a workload?
```

<details><summary>Expected output:</summary>
a current image — nothing to rebuild:

<pre>
<account>@host:~$ egresslock doctor --workloads | grep -E 'gateway image|stale:|rebuild:|running gateway:|podman_cve:|workloads:|^  |egl-base image'
gateway image: present (localhost/egresslock-gateway:latest) — base <pin>, built 2026-11-05
egl-base image: present (localhost/egl-base:latest) — base <pin>, built 2026-11-05
</pre>

(The `egl-base image:` row appears only when that optional example
image exists.)

a `stale:` line — the base pin moved; rebuild (below):

<pre>
<account>@host:~$ egresslock doctor --workloads | grep -E 'gateway image|stale:|rebuild:|running gateway:|podman_cve:|workloads:|^  |egl-base image'
gateway image: present (localhost/egresslock-gateway:latest) — base <old-pin>, built 2026-09-01
  stale: base pin moved (image base <old-pin> != deployed pin <pin>) — rebuild in the account shell: egresslock build-gateway && egresslock ensure --replace-gateway <profile> per affected profile (see "The gateway image" reference page)
</pre>

a `rebuild:` line — the image predates the kit's security rebuild
floor or is more than 30 days old; rebuild (below). The age form says
`more than 30 days old` instead:

<pre>
<account>@host:~$ egresslock doctor --workloads | grep -E 'gateway image|stale:|rebuild:|running gateway:|podman_cve:|workloads:|^  |egl-base image'
gateway image: present (localhost/egresslock-gateway:latest) — base <pin>, built 2026-10-25
  rebuild: gateway image built 2026-10-25 is older than the kit's security rebuild floor 2026-11-04 — rebuild in the account shell: egresslock build-gateway --force && egresslock ensure --replace-gateway <profile> per affected profile (see "The gateway image" reference page)
</pre>

a `running gateway:` line — the image row is clean but a running
gateway still uses a different image (the forgotten replace); replace
that profile (below):

<pre>
<account>@host:~$ egresslock doctor --workloads | grep -E 'gateway image|stale:|rebuild:|running gateway:|podman_cve:|workloads:|^  |egl-base image'
gateway image: present (localhost/egresslock-gateway:latest) — base <pin>, built 2026-11-05
running gateway: work runs a different image — replace only, once per listed profile: run as <account>: egresslock ensure --replace-gateway <profile>
</pre>

When the image row also printed `stale:` or `rebuild:`, the
`running gateway:` remedy says `rebuild first (above), then replace
these profiles` instead. A `running gateway: UNKNOWN — …` line means
the comparison could not be read; it is not a clean verdict.

The check calls `egresslock doctor --workloads`, so the workload rows
are included; bare `egresslock doctor` prints only a `workloads:`
pointer line and does not scan running containers. The `|^  |`
alternative keeps the two-space-indented per-container lines (a
`workloads:` finding names its container on its own line), so a
flagged workload is not reduced to the section header.
</details>

**If the check said `stale:`, `rebuild:`, or `missing` — rebuild both images:**

```sh
# account — you are in the account shell
# prompt: <account>@host:~$

egresslock build-gateway
/usr/share/egresslock/examples/egl-base/build-egl-base
```

Prefix installs: `$PREFIX/examples/egl-base/build-egl-base`.

<details><summary>Expected output:</summary>
each command rebuilds and streams its podman build log (STEP lines,
apt output, layer commits) between the `Building …` line and the
end; `build-gateway` prints no separate success line, `build-egl-base`
ends with `Done: …`. A re-run on an already-current image prints
`already built from deployed pin <pin> — use --force to rebuild`
instead.

<pre>
<account>@host:~$ egresslock build-gateway
Building localhost/egresslock-gateway:latest FROM <pin>
...
<account>@host:~$ /usr/share/egresslock/examples/egl-base/build-egl-base
egl-base image: stale: base pin moved (image <old-pin> != deployed pin <pin>)
Building localhost/egl-base:latest FROM <pin>
...
Done: localhost/egl-base:latest
</pre>

A moved base and a floor `rebuild:` line are refreshed by these plain
builds (below the floor, both helpers pass `--no-cache`). If the only
line was the **age** `rebuild:` (more than 30 days old), age does not
trigger either helper — run the same two commands with `--force`:

<pre>
<account>@host:~$ egresslock build-gateway --force
Building localhost/egresslock-gateway:latest FROM <pin>
...
<account>@host:~$ /usr/share/egresslock/examples/egl-base/build-egl-base --force
Building localhost/egl-base:latest FROM <pin>
...
Done: localhost/egl-base:latest
</pre>
</details>

After a successful image build, replace the running gateways — a
rebuild does not replace them (doctor's `running gateway:` row names
any profile still on the old image), and the replace restarts each
gateway, so that profile's proxied sessions drop briefly:

```sh
# account — you are in the account shell
# prompt: <account>@host:~$

egresslock ensure --replace-gateway all
```

<details><summary>Expected output:</summary>

<pre>
<account>@host:~$ egresslock ensure --replace-gateway all
using configs in /home/<account>/.config/egresslock/profiles (2 profiles: main, staging)
ensure all will ensure every profile listed above; continue? [y/N] y
gateway 'egresslock-gateway-main' --replace-gateway — replacing the running container (profile sessions will drop)
gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)
profile 'main' ready (network egresslock-main, policy verified)
note: egresslock protects the policy, not the workload's launch settings — before starting a workload, review the operator obligations checklist: /usr/share/egresslock/docs/reference/operator-obligations.md
gateway 'egresslock-gateway-staging' --replace-gateway — replacing the running container (profile sessions will drop)
gateway 'egresslock-gateway-staging' ready (allowlist applied, health verified)
profile 'staging' ready (network egresslock-staging, policy verified)
ensure all: 2 profiles ensured
</pre>

For a single named profile (doctor's row names it), run the named
form: `egresslock ensure --replace-gateway PROFILE`.

Background: [The gateway image](../reference/gateway-image.md).
</details>

### 5. Re-ensure every profile

Profiles replaced in step 4 are already running the new image. Run the
re-ensure for every profile even when nothing else changed: `ensure` is
idempotent and rewrites each profile's firewall chain from the current
conf, so a changed allowlist is applied here.

Chains last ensured before `0.12.0` are the one case that verifies
red first: `0.12.0` added the direct-path denial record behind
`denied PROFILE --direct` (New features in the `0.12.0` release
notes), so until such a profile is re-ensured every verify of it —
`verify --ensured`, `verify all`, and the verify timer — fails with
`policy chain p_PROFILE does not match the expected ruleset`. For a
chain ensured on `0.12.0` or later the record is already present and
verify stays green. The re-ensure below repairs the older chains;
fail-closed enforcement is unchanged before, during, and after:

```sh
# account — you are in the account shell
# prompt: <account>@host:~$

egresslock ensure all
egresslock verify all
```

<details><summary>Expected output:</summary>
`ensure all` names the profiles it found and, for more than one, asks
before it starts. An unchanged profile re-ensures without a restart
when the in-place reload is confirmed — established proxied sessions
then stay; if the reload cannot be confirmed the engine prints one
warning and restarts the gateway, which drops established proxied
sessions. When a profile's allowlist changed, this run applies it the
same way. `ensure all` stops at the first failing profile (a retry
converges the rest); `verify all` continues past per-profile failures
and ends in one tally:

<pre>
<account>@host:~$ egresslock ensure all
using configs in /home/<account>/.config/egresslock/profiles (2 profiles: main, staging)
ensure all will ensure every profile listed above; continue? [y/N] y
gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)
profile 'main' ready (network egresslock-main, policy verified)
note: egresslock protects the policy, not the workload's launch settings — before starting a workload, review the operator obligations checklist: /usr/share/egresslock/docs/reference/operator-obligations.md
gateway 'egresslock-gateway-staging' ready (allowlist applied, health verified)
profile 'staging' ready (network egresslock-staging, policy verified)
note: egresslock protects the policy, not the workload's launch settings — before starting a workload, review the operator obligations checklist: /usr/share/egresslock/docs/reference/operator-obligations.md
ensure all: 2 profiles ensured
<account>@host:~$ egresslock verify all
profile 'main' policy and gateway verified
profile 'staging' policy and gateway verified
verify all: 2 profiles verified
</pre>

Troubleshooting:
- full per-layer health checks:
  [check-everything](../reference/check-everything.md).
</details>

## Downgrading

Schema compatibility and downgrade rules are part of the policy contract:
[Schema compatibility and downgrades](../reference/policy-reference.md#schema-compatibility-and-downgrades).
`profile.conf`'s `schema = <N>` governs `profile.conf`,
`proxy.allowlist`, and `direct.allowlist` collectively; an older engine
refuses a newer schema fail closed, and forward-compatible syntax is
limited to additive keys or attributes that the older engine already
refuses. For restoring the pre-v0.16 flat layout before running a
`v0.15` binary, follow
[Roll back a successful migration or downgrade to v0.15](migrate-v015-to-v016.md#5-roll-back-a-successful-migration-or-downgrade-to-v015).

Do **not** run a `v0.15` binary against a migrated account without
rolling back first: `v0.15` only scans flat `*.conf`, sees zero
profiles, and its `teardown --orphans` can tear down live migrated
networks and gateways.

## Next

- [Check everything is working](../reference/check-everything.md) —
  the post-upgrade health check.
