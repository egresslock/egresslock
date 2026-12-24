# How to: install the kit

Install the kit on a host, set up a runner account, and verify the
install. One flow below — the `.deb` install is recommended; the
tarball alternative appears inline where it differs.

**On this page:** [Requirements](#requirements) · [Install the kit](#install-the-kit) ·
[Files installed](#files-installed)

Commands run as **root via `sudo` from your own shell** (no separate
admin account — root's prompt looks like your own) unless a block is
tagged otherwise (`account`, `your own user`); every block carries
its world tag and prompt on separate comment lines. Root for the kit
is **interactive only** — do **not** grant `install-kit.sh`,
`uninstall-kit.sh`, or `egresslock-setup` passwordless sudo
(`NOPASSWD`); why:
[who runs what](../reference/who-runs-what.md#root-sudo-and-nopasswd-no-passwordless-root).

## Requirements

1. **A Linux host or VM** 
   * **systemd**
   * which permits unprivileged user, network, and mount namespace creation (the kit drives rootless Podman, but is not itself
   supported running nested inside a restricted container.)
   * up-to-date with security patches

2. **Debian packages** (install as root):

   ```sh
   # root — via sudo from your own shell
   # prompt: $ (your own prompt)

   sudo apt-get update
   sudo apt-get install -y podman netavark nftables conntrack
   ```

   <details><summary>Expected output:</summary>
   standard apt resolution; package versions vary by distro — the four
   names are what matters.

   <pre>
   $ sudo apt-get update
   Get:1 file:/etc/apt/mirrors/debian.list Mirrorlist [30 B]
   Get:2 file:/etc/apt/mirrors/debian-security.list Mirrorlist [39 B]
   Hit:3 https://deb.debian.org/debian trixie InRelease
   ...
   $ sudo apt-get install -y podman netavark nftables conntrack
   Reading package lists... Done
   Building dependency tree... Done
   Reading state information... Done
   The following NEW packages will be installed:
     conntrack netavark nftables podman
   0 upgraded, 4 newly installed, 0 to remove and 0 not upgraded.
   ...
   Setting up podman (5.4.2) ...
   </pre>
   </details>

   <details><summary>Why each dependency</summary>

   | Package | What it is / why |
   |---|---|
   | **podman** | runs the workload containers, the anchor, and the Squid gateway (validated on 5.4.2) |
   | **netavark** | Podman's rootless network backend; creates the profile bridge networks (validated on 1.14.0) |
   | **nftables** | the enforcement engine — the kit installs a fail-closed policy in the account's rootless netns (1.0+; `nft` at `/usr/sbin/nft` or set `NFT_BIN`) |
   | **conntrack** | required by `disallow --direct`'s revocation flush (the kit's `Depends:`) |

   </details>

3. **One or more dedicated unprivileged `<account>`s** to own the
   policies — the kit never runs policy jobs as root. **Create a new
   account specifically for this**, not your user account:

   ```sh
   # root — via sudo from your own shell
   # prompt: $ (your own prompt)

   sudo adduser --disabled-password --gecos "egresslock runner" ACCOUNT
   ```

   <details><summary>Expected output:</summary>
   no password prompt — `--disabled-password` leaves login locked;
   uid/gid numbers vary.

   <pre>
   $ sudo adduser --disabled-password --gecos "egresslock runner" <account>
   Adding user `<account>' ...
   Adding new group `<account>' (1001) ...
   Adding new user `<account>' (1001) with group `<account>' ...
   Creating home directory `/home/<account>' ...
   Copying files from `/etc/skel' ...
   </pre>
   </details>

   - `--disabled-password` gives the account no password login —
     it is a service account, reached with `sudo -iu ACCOUNT` or
     SSH keys.
   - Linger (required by the verify timer) is armed by
     `egresslock-setup --enable` in install step 4 — no manual
     `loginctl` needed.
   - `egresslock-setup` does **not** create the account — this step
     is the only account-creation step.

4. **Rust 1.85+ with the matching `musl` target**, `git` (to get the
   source checkout), and `dpkg-deb` (any Debian with dpkg >= 1.19) to
   build the `.deb` from source.
   The workspace has zero external crates, so the build runs
   `--offline --locked` and downloads no crates.
   **Install the Rust toolchain (Ubuntu/Debian):** a fresh host needs it
   before the source build in [step 1](#1-get-the-kit). Other distros:
   install `git`, `curl`, and a C toolchain (`gcc`/`make`) with the
   distro's package manager, then run the `rustup` block below.

   ```sh
   # root — via sudo from your own shell
   # prompt: $ (your own prompt)

   sudo apt-get update
   sudo apt-get install -y curl build-essential git musl-tools
   ```

   ```sh
   # your own user — no sudo needed to build
   # prompt: $ (your own prompt)

   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
   . "$HOME/.cargo/env"
   rustup target add "$(uname -m)-unknown-linux-musl"   # once
   ```

   <details><summary>Expected output:</summary>
   package versions vary by distro — the four names are what matters.
   The `rustup` installer fetches the stable toolchain into
   `$HOME/.cargo` and `$HOME/.rustup`; sourcing its `env` file makes
   this shell find `rustup`/`cargo`. The target line is the one-time
   musl target: `uname -m` maps `x86_64` ->
   `x86_64-unknown-linux-musl` on `amd64` and `aarch64` ->
   `aarch64-unknown-linux-musl` on `arm64`; the host tuple and
   versions vary, and later `rustup` versions word these lines
   differently. `rustc --version` proves a 1.85+ toolchain.

   <pre>
   $ sudo apt-get update
   Get:1 file:/etc/apt/mirrors/debian.list Mirrorlist [30 B]
   Get:2 file:/etc/apt/mirrors/debian-security.list Mirrorlist [39 B]
   Hit:3 https://deb.debian.org/debian trixie InRelease
   ...
   $ sudo apt-get install -y curl build-essential git musl-tools
   ...
   Setting up build-essential (12.12) ...
   Setting up git (2.43.0) ...
   Setting up musl-tools (1.2.5-3.1~deb13u1) ...
   $ curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
   info: downloading installer
   info: profile set to default
   info: default host tuple is x86_64-unknown-linux-gnu
   info: syncing channel updates for 'stable-x86_64-unknown-linux-gnu'
   info: latest update on <date> for version <VERSION> (<hash> <date>)
   info: downloading 6 components
   info: default toolchain set to stable-x86_64-unknown-linux-gnu

     stable-x86_64-unknown-linux-gnu installed - rustc <VERSION> (<hash> <date>)

   Rust is installed now. Great!

   To get started you may need to restart your current shell.
   This would reload your PATH environment variable to include
   Cargo's bin directory ($HOME/.cargo/bin).

   To configure your current shell, you need to source the
   corresponding env file under $HOME/.cargo.

   Consider running the right command for your shell (note the leading DOT):
   . "$HOME/.cargo/env" # For sh/ash/dash/pdksh

   $ . "$HOME/.cargo/env"
   $ rustup target add "$(uname -m)-unknown-linux-musl"
   info: downloading component rust-std
   $ rustc --version
   rustc <VERSION> (<hash> <date>)
   </pre>
   </details>

## Install the kit

The `.deb` install is recommended. Alternative methods (the tarball
prefix deploy) appear inline in collapsed blocks where they differ.
To switch install methods later, uninstall the current one first
([Uninstall](uninstall.md)) — never install both: the `.deb` postinst
refuses the install (exit 1) if `/opt/egresslock/egresslock` exists.
The prefix installer applies the same rule from its side: it refuses
(exit 1) when the `.deb` (or another prefix's PATH wrapper) is
present, and a refused install writes no kit files — remove the
conflicting channel and re-run.

### 1. Get the kit

Clone the repository and build the per-architecture `.deb` on the host.
The workspace has no external crates, so the build is offline and
`--locked`; a built `.deb` installs on another host with no Rust
toolchain. In your own shell (building needs no root), get the
checkout (cloned only if missing; `git pull` updates a re-run) and
build the `.deb` (the packaging guide, `packaging/README.md` in the
checkout, has the build details):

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

`build-deb.sh` runs `cargo build --release --locked --offline --target
<arch>-unknown-linux-musl`; no registry access or external crates are
needed. An `arm64` build on an `amd64` host needs
`EGRESSLOCK_DEB_ARCH=arm64` (and the aarch64 `musl` target).

<details><summary>Expected output:</summary>
first run: clone noise, then the build's last line names the built
`.deb`; re-runs skip the clone and show a `git pull` summary instead.

<pre>
$ [ -d ~/egresslock ] || git clone https://github.com/egresslock/egresslock ~/egresslock
Cloning into 'egresslock'...
remote: Enumerating objects: 9124, done.
Receiving objects: 100% (9124/9124), 2.10 MiB | 8.20 MiB/s, done.
Resolving deltas: 100% (6410/6410), done.
$ cd ~/egresslock
$ git pull
Already up to date.
$ ./packaging/build-deb.sh
build-deb: version <VERSION>
build-deb: built packaging/egresslock_<VERSION>_<ARCH>.deb (version <VERSION>)
</pre>
</details>

Stabilized releases stamp the bare `<VERSION>`; dev-line builds
(those whose `VERSION_BASE` still carries `~dev`) stamp
`<VERSION>~dev+git<YYYYMMDDHHMMSS>.<short12>` (with `-dirty` on an
uncommitted tree).

<details><summary>Alternative: build the tarball instead</summary>
From the same checkout, build the self-contained tarball and unpack it
outside the checkout (the archive's top directory is `egresslock/`;
the tarball carries the static engine, so the host you deploy to needs
no Rust toolchain):

```sh
# your own user — no sudo needed to build
# prompt: $ (your own prompt)

cd ~/egresslock
rm -f ./packaging/egresslock_*.tar.gz
./packaging/build-tarball.sh
mkdir -p ~/egresslock-tarball
tar -xzf ./packaging/egresslock_*.tar.gz -C ~/egresslock-tarball
```

<pre>
$ ./packaging/build-tarball.sh
build-tarball: built packaging/egresslock_<VERSION>.tar.gz (version <VERSION>)
$ tar -xzf ./packaging/egresslock_*.tar.gz -C ~/egresslock-tarball
</pre>
</details>

### 2. Install the package

`dpkg -i` the built `.deb`. Run it from the checkout root — the build
wrote it under `packaging/`:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo dpkg -i ./packaging/egresslock_*_"${ARCH}".deb
```

<details><summary>Expected output:</summary>

<pre>
$ sudo dpkg -i ./packaging/egresslock_*_"${ARCH}".deb
Selecting previously unselected package egresslock.
(Reading database ... 118294 files and directories currently installed.)
Preparing to unpack .../egresslock_<VERSION>_<ARCH>.deb ...
Unpacking egresslock (<VERSION>) ...
Setting up egresslock (<VERSION>) ...
</pre>

Troubleshooting:
- a `FAIL: a prefix kit is still installed` postinst error means the
  tarball install is present — uninstall it first (one install
  method per host), then finish with `sudo dpkg --configure egresslock`.
</details>

<details><summary>Alternative: tarball (manual prefix) install</summary>
Unpack the tarball built in step 1 if you have not already — it
extracts to `egresslock/` in the target directory, so keep that
outside the checkout (the archive is under `~/egresslock/packaging/`):

```sh
# your own user — no sudo needed
# prompt: $ (your own prompt)

mkdir -p ~/egresslock-tarball
[ -d ~/egresslock-tarball/egresslock ] || \
    tar -xzf ~/egresslock/packaging/egresslock_*.tar.gz -C ~/egresslock-tarball
```

Deploys the kit to a shared, root-owned prefix and the unit templates
to `/etc/systemd/system/` (changing the prefix later means re-running
`install-kit.sh`; re-running is a safe idempotent upgrade). PATH
wrappers are installed so the bare commands in the rest of this page
work identically; if `/usr/local/…` is unwritable the install warns
and skips them — call the full path (`$PREFIX/egresslock`) instead.

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

cd ~/egresslock-tarball
PREFIX=/opt/egresslock
sudo ./egresslock/install-kit.sh --prefix "$PREFIX"
```

<pre>
$ PREFIX=/opt/egresslock
$ sudo ./egresslock/install-kit.sh --prefix "$PREFIX"
PATH wrapper installed: /usr/local/bin/egresslock to /opt/egresslock/egresslock
PATH wrapper installed: /usr/local/sbin/egresslock-setup to /opt/egresslock/egresslock-setup

successfully installed! kit is at: /opt/egresslock
  version: <VERSION> commit: <full-sha> deployed: <UTC>

AppArmor: podman labeled; confirm pasta compatibility: sudo /opt/egresslock/egresslock-setup apparmor check

next step — per-account setup (from the installed kit):
  sudo /opt/egresslock/egresslock-setup init <acct> --init-conf --enable
  (or --from PROFILE_DIR to import a profile directory; import never overwrites a
  differing/torn destination — use import --force deliberately; the starter
  ships from examples/ only when the dest profile directory is missing)

or try the engine directly:  /opt/egresslock/egresslock --help
</pre>

The AppArmor line depends on the host: an AppArmor-confined podman
gets the `podman labeled; confirm pasta compatibility` advisory above;
an unlabeled host gets a `not confined by AppArmor … no action needed`
line; the script is silent only when the AppArmor listing is unreadable
(UNKNOWN). If `/usr/local/…` is unwritable the install prints a WARNING
and skips that wrapper — the kit itself is already deployed, call the
full path.

Set `PREFIX` to the chosen absolute path; `/opt/egresslock` above is
the default. Keep that same path for upgrades and uninstall.
</details>

### 3. Check the pasta policy (only some hosts need it)

A few hosts (pasta enforced **and** podman under an AppArmor label —
Ubuntu >= 25.10 by default) need a one-rule AppArmor amendment before
the first `ensure`. Check; act on the `Summary:` verdict (the
`pasta amendment:` line gives the reason; why: the
[pasta/AppArmor blocker](../troubleshooting/pasta-apparmor.md) —
decision tree and affected-OS matrix;
[apparmor/README.md](../../apparmor/README.md) has the
apply/verify/unapply steps):

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo egresslock-setup apparmor check | grep -E 'pasta amendment|Summary'
```

<details><summary>Expected output (not needed):</summary>
most hosts; nothing to do — continue with step 4. The parenthetical
reason varies — `pasta not enforced`, `podman unlabeled`, `no
AppArmor on this host` (Fedora/RHEL: no AppArmor module), or
`AppArmor not enabled`.

<pre>
$ sudo egresslock-setup apparmor check | grep -E 'pasta amendment|Summary'
pasta amendment: not required on this host (pasta not enforced)
Summary: CHECK OK (AppArmor patch not needed)
</pre>
</details>

<details><summary>Expected output (no AppArmor on this host):</summary>
Fedora/RHEL and other hosts whose kernel has no AppArmor module (or
has it switched off): the check states the fact and exits 0 — there
is nothing to patch, so continue with step 4. `apparmor add` skips
the same hosts at rc 0.

<pre>
$ sudo egresslock-setup apparmor check | grep -E 'AppArmor:|pasta amendment|Summary'
AppArmor: not installed (no AppArmor in this kernel)
pasta amendment: not required on this host (no AppArmor on this host)
Summary: CHECK OK (AppArmor patch not needed)
</pre>
</details>

<details><summary>Expected output (needed):</summary>
affected host — apply the amendment before the first `ensure`
(step 7; it fails without it):

<pre>
$ sudo egresslock-setup apparmor check | grep -E 'pasta amendment|Summary'
pasta amendment: required on this host
Summary: CHECK FAILED (AppArmor patch needed)
</pre>
</details>

<details><summary>If affected: apply the amendment</summary>
One command, idempotent; the full apply/verify/unapply steps live in
[apparmor/README.md](../../apparmor/README.md).

<pre>
$ sudo egresslock-setup apparmor add
AppArmor: pasta profile reloaded (/etc/apparmor.d/usr.bin.pasta). Confirm with: sudo egresslock-setup apparmor check
</pre>
</details>

### 4. Set up and enable the account

`egresslock-setup` (root) is the one-command per-account bootstrap. It:

- ships the starter profile directory
  (`profiles/main/{profile.conf, proxy.allowlist, direct.allowlist}`)
  when missing; on a fresh account the empty proxy/direct allowlists
  deny application connections,
- builds the gateway image,
- arms the 15-minute verify timer and enables linger (`--enable`).

Existing profiles and allowlists are preserved, not reset — the
starter is shipped only when the profile's `profile.conf` is missing.
DNS queries to the bridge resolver remain allowed even with an empty
allowlist and can carry data out — see the
[threat model](../reference/threat-model.md).

Every flag and the step-by-step run map: the
[scripts and environment reference](../reference/scripts-and-environment.md#egresslock-setup--per-account-bootstrap).

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo egresslock-setup init ACCOUNT --init-conf --enable
```

<details><summary>Expected output:</summary>
the five-step run map — each step `OK`, then the next-step block (the
gateway build stream goes to the account's
`~/.local/state/egresslock/gateway-build.log`; details below):

<pre>
$ sudo egresslock-setup init <account> --init-conf --enable
egresslock-setup: --init-conf: wrote starter /home/<account>/.config/egresslock/profiles/main/profile.conf (+ /home/<account>/.config/egresslock/profiles/main/proxy.allowlist and /home/<account>/.config/egresslock/profiles/main/direct.allowlist)
1) validate conf … OK
enabling linger for <account>
2) linger … OK
3) user manager … OK
egresslock-setup: building the gateway image — first run downloads the base image and packages; a few minutes. Build log: /home/<account>/.local/state/egresslock/gateway-build.log
4) gateway image … OK
enabling verify timer for <account> (egresslock-verify@<account>.timer)
5) timer … OK
egresslock-setup: the scheduled check will verify every profile whose anchor is running
egresslock-setup: account '<account>' is ready — it can ensure profiles now
next steps (as the account):
  sudo -iu <account>
  egresslock ensure main
  egresslock verify main
read more: egresslock-setup help
</pre>

- `FAIL` is always the last printed step (the run stops there,
  nothing after it executed).
- re-runs are quieter still: steps not needed print `SKIP`.

Troubleshooting:
- `hint: the podman network helper (pasta) is confined by AppArmor`
  on a host whose check said "not needed": the label can return;
  re-run [step 3](#3-check-the-pasta-policy-only-some-hosts-need-it).
</details>

<details><summary>Prefer to watch the gateway build instead?</summary>
The build stream (image pull, package installs, `debconf` lines) goes to
the account's `~/.local/state/egresslock/gateway-build.log`; the terminal
shows one `building the gateway image` line. Follow the build live:

<pre>
$ tail -f /home/<account>/.local/state/egresslock/gateway-build.log
</pre>

If the build fails, the last 20 lines are shown on the terminal and the
full stream stays in the log.
</details>

<details><summary>Alternative: bring your own conf with <code>import</code></summary>
Accounts that must not edit their own conf get a pre-made conf
distributed by deploy tooling — same bundle, no starter shipped:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo egresslock-setup import ACCOUNT --from /srv/egress/ci-profile
sudo egresslock-setup init ACCOUNT --enable
```

`import` copies the profile directory (`profile.conf`, required
`proxy.allowlist`, optional `direct.allowlist`) into the account's
`~/.config/egresslock/profiles/<name>/` and stops; the destination
name defaults to the `--from` directory basename and can be overridden
with `--profile NAME`. `init` then validates it as the account and
prints the same five-step map. A destination profile that differs from
the source, or is torn, is refused unless you pass `--force`, which
replaces only regular files in the existing profile directory — a
destination directory, symbolic link, or special file is refused
(rc 1, nothing changed) even with it; the exhaustive rules are in the
[scripts and environment reference](../reference/scripts-and-environment.md#egresslock-setup--per-account-bootstrap).

This is the form for service accounts (CI runners, per-service
daemons) — see [the CI runner recipe](../../examples/recipes/ci-runner.md).
For the same form at fleet scale — one profile directory pushed to N
hosts, plus the account-side `ensure` a re-pin needs — see
[the fleet deploy recipe](../../examples/recipes/fleet-deploy.md).
</details>

### 5. Confirm what was installed (root)

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

dpkg -L egresslock                          # the .deb layout
systemctl list-timers 'egresslock-verify@*' # templates + timers present
egresslock --version                        # the deployed commit stamp
```

<details><summary>Expected output:</summary>
three checks; the timer line appears per account once `--enable` ran
(system scope — before that, only the unloaded templates show).

<pre>
$ dpkg -L egresslock
/usr
/usr/bin
/usr/bin/egresslock
/usr/sbin
/usr/sbin/egresslock-setup
/usr/lib/systemd/system/egresslock-verify@.service
/usr/lib/systemd/system/egresslock-verify@.timer
/usr/share/egresslock
/usr/share/egresslock/README.md
/usr/share/egresslock/SECURITY.md
/usr/share/egresslock/LICENSE
/usr/share/egresslock/docs/README.md
...
$ systemctl list-timers 'egresslock-verify@*'
NEXT                       LEFT     LAST PASSED UNIT                                  ACTIVATES
Tue 2026-10-09 14:00:00 UTC  14min  -    -      egresslock-verify@<account>.timer      egresslock-verify@<account>.service

1 timers listed.
$ egresslock --version
version: <VERSION>
commit: <commit>
deployed: 2026-10-09T12:00:00Z
</pre>

Troubleshooting:
- `--version` prints `dev` when run from a checkout instead of an
  installed kit — that is the checkout's stamp, not a failure.
</details>

<details><summary>Alternative: tarball install — confirm what was installed</summary>
Same checks, different listing: `ls "$PREFIX"` (`egresslock`,
`gateway/`, `examples/`, `docs/`, `README.md`, `SECURITY.md`, `LICENSE`,
`VERSION`) instead of `dpkg -L`. The bare
`egresslock`/`egresslock-setup` commands work via the PATH wrappers
(`/usr/local/...`) — full path (`$PREFIX/egresslock`) if the
wrappers were skipped.
</details>

> [!NOTE]
> **The verify timer is a system unit**
>
> Installed by the kit and enabled per-account by `egresslock-setup
> --enable` — it appears under `systemctl list-timers`, NOT
> `systemctl --user list-timers`.

### 6. Become the account

The kit never runs policy jobs as root — everything from here runs
in the account's own shell (`sudo -iu` = "substitute user, login
shell": a complete login as that account, home directory and all;
you stay in it until you type `exit`):

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo -iu ACCOUNT
```

<details><summary>Expected output:</summary>
the prompt changes — you are now the account, in its home directory:

<pre>
$ sudo -iu <account>
<account>@host:~$
</pre>

You are in a different world here: everything until you type `exit`
runs as `<account>`, and its prompt (`<account>@host:~$`) is how you
tell.
</details>

### 7. Build the policy

`ensure` creates the profile network, starts the anchor (and
gateway), installs the nftables policy, and verifies the result:

```sh
# account — you are now in the account shell
# prompt: <account>@host:~$

egresslock ensure main                # or your profile name
```

<details><summary>Expected output:</summary>
the first `ensure` creates the network, starts the anchor and
gateway, and installs the policy; re-runs are idempotent and report the
same `allowlist applied, health verified` line while reloading a warm
gateway in place.

<pre>
<account>@host:~$ egresslock ensure main
created network egresslock-main (10.199.0.0/24)
started anchor egresslock-anchor-main
gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)
profile 'main' ready (network egresslock-main, policy verified)
note: egresslock protects the policy, not the workload's launch settings — before starting a workload, review the operator obligations checklist: /usr/share/egresslock/docs/reference/operator-obligations.md
</pre>

Troubleshooting:
- `rootless netns: kill network process: permission denied` — check
  whether this host needs the AppArmor amendment:
  `sudo egresslock-setup apparmor check`; apply it only when the check
  reports `pasta amendment: required on this host` (see
  [pasta/AppArmor blocker](../troubleshooting/pasta-apparmor.md)).
</details>

### 8. Confirm the policy is up

```sh
# account — you are still in the account shell
# prompt: <account>@host:~$

podman network ls                     # egresslock-main
podman ps -a                          # egresslock-anchor-main, egresslock-gateway-main
egresslock list                       # profiles: name, network, subnet
egresslock verify main                # read-only drift check
```

<details><summary>Expected output:</summary>

<pre>
<account>@host:~$ podman network ls
NETWORK ID    NAME              DRIVER
<id>          egresslock-main   bridge
<account>@host:~$ podman ps -a
CONTAINER ID  IMAGE                                          STATUS        NAMES
<id>          docker.io/library/alpine:3.22@sha256:<digest>  Up 2 minutes  egresslock-anchor-main
<id>          localhost/egresslock-gateway:latest            Up 2 minutes  egresslock-gateway-main
<account>@host:~$ egresslock list
NAME           NETWORK                SUBNET
main           egresslock-main        10.199.0.0/24
<account>@host:~$ egresslock verify main
profile 'main' policy and gateway verified
</pre>
</details>

### 9. (Optional) Look at the profile files

```sh
# account — you are still in the account shell
# prompt: <account>@host:~$

ls -la ~/.config/egresslock/profiles/main/  # profile.conf, proxy.allowlist, direct.allowlist
```

<details><summary>Expected output:</summary>

<pre>
<account>@host:~$ ls -la ~/.config/egresslock/profiles/main/
total 12
drwx------ 2 <account> <account> 4096 Oct  9 12:00 .
drwx------ 3 <account> <account> 4096 Oct  9 12:00 ..
-rw------- 1 <account> <account>    0 Oct  9 12:00 direct.allowlist
-rw------- 1 <account> <account> 1065 Oct  9 12:00 profile.conf
-rw------- 1 <account> <account>    0 Oct  9 12:00 proxy.allowlist
</pre>
</details>

The gateway build log lives with the account's engine state under
`~/.local/state/egresslock/` (`gateway-build.log`; profile pin and
pending-revocation records are in `profiles/<name>/`).

What these files mean and the profile conf grammar: the
[scripts and environment reference](../reference/scripts-and-environment.md)
and the [Policy reference](../reference/policy-reference.md).

## Files installed

What the kit puts on the host (`.deb` layout, prefix layout, unit
templates) and what a checkout contains: the
[files-installed reference](../reference/files-installed.md).

## Next

- [Quick start guides](../../README.md#quick-start-guides) — the
  first tasks on the installed kit.
