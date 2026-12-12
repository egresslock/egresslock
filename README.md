# egresslock — fail-closed network access for untrusted containers

## What it is

Assume the container is hostile. Give it no network. Then explicitly
construct the network it is allowed to have.

`egresslock` provides fail-closed IP egress control for rootless Podman
containers. A profile creates a private bridge network, installs an nftables
policy in the account's rootless network namespace, and drops traffic by
default. Profiles then grant only the destinations and services they declare.
For HTTP(S), a profile can require traffic to pass through a Squid gateway
whose hostname allowlist is refreshed from policy. No privileged runtime
daemon is required.

The policy is established and verified before a workload starts. A long-lived
anchor keeps the rootless network namespace and its policy alive between
workloads, and a systemd timer re-verifies the live ruleset every 15 minutes.

Designed for AI agents, CI runners, build environments, and other
semi-trusted workloads. See `CHANGELOG.md` in the source tree for what
changed between releases — the public repository ships without
history, so the changelog is that record.

> **Alpha software:** egresslock is early and evolving — CLI flags,
> file layout, and behavior may change between releases.

> **Fresh Rust rewrite (`v0.14.0` MVP):** `v0.14.0` replaces the legacy
> ~18,000-line Bash scripts (`egresslock`, `egresslock-setup`,
> `egresslock-verify`, `egresslock-start`) with a single zero-dependency
> static `musl` Rust multicall binary (`amd64` / `arm64`). Core
> fail-closed enforcement invariants, CLI contracts, and the QEMU VM +
> adversarial test batteries pass against the Rust engine, **but this
> rewrite is brand new — edge-case bugs may exist, and significant
> internal refactoring or module rewrites are expected in upcoming
> `0.15+` releases.** Please test in staging before production cutover
> and report any security discrepancy via [SECURITY.md](SECURITY.md).

> **No security guarantee:** egresslock is provided without a warranty or
> guarantee that a workload is secure, contained, or unable to escape. It
> reduces the permitted IP egress surface under its documented deployment
> assumptions (non-IP socket families are outside the nftables policy — see
> the threat model's non-IP channels bullet); it is not a general
> container-escape prevention mechanism, sandbox, host-isolation boundary,
> or substitute for defense in depth. Read
> the [threat model](docs/reference/threat-model.md) before relying on it.
> Found a bypass or a behavior worse than a documented accepted risk?
> Report it privately — see [SECURITY.md](SECURITY.md).

It was extracted from a real multi-account deployment and is consumed
by two production accounts on the same host. This directory is the
relocatable engine tree; site-specific consumers live elsewhere.

```
workload container
                          (agent / CI / build)
                                   │
                                   ▼
                         rootless profile network
                              DEFAULT: DENY
                                   │
                       ┌───────────┴───────────┐
                       │                       │
                       ▼                       ▼
                explicit direct          Squid gateway
                    allows                 HTTP / HTTPS
                e.g. Git SSH                   │
                       │                       │
                       ▼                       ▼
                 allowed service         allowed hosts
                                               │
                                               ▼
                                            Internet
```

**More information:** [Overview — how egresslock
works](docs/reference/overview.md) (the problem it addresses,
enforcement architecture, fail-closed behavior, security model
summary) and the [threat model](docs/reference/threat-model.md) (the
normative security claims and their limits).

## Install and first run

### Requirements

1. **A Linux host or VM** 
   * **systemd**
   * which permits unprivileged user, network, and mount namespace creation
   * up-to-date with security patches
   * **Rust 1.85+ with the matching `musl` target**, `git`, and `dpkg-deb`
     (any Debian with dpkg >= 1.19), to build the `.deb` from source
     (zero external crates, so the build is offline and `--locked`)
     ([install requirements](docs/setup/install.md#requirements))

### One-step install

One-step install in a paste-able block (idempotent): build the `.deb`
from a source checkout, install it, then set up the account. If you
prefer one step at a time: [Install the kit](docs/setup/install.md).

```sh
# your own user — sudo elevates where marked
# prompt: $ (your own prompt)

# --- install dependencies (root) ----------------------------------------
sudo apt-get update
sudo apt-get install -y podman netavark nftables conntrack
sudo apt-get install -y curl build-essential git musl-tools   # Rust build toolchain + git

# --- create a dedicated account (root) — edit the name if you like -----
# the quickstart examples use `egl-runner`; any dedicated unprivileged
# account name works
ACCOUNT=egl-runner
id "$ACCOUNT" >/dev/null 2>&1 || sudo adduser --disabled-password \
    --gecos "egresslock runner" "$ACCOUNT"

# --- install the Rust toolchain, once (your own user) -------------------
# the build needs Rust 1.85+ with the matching musl target; a host that
# already has it can skip these two lines
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"

# --- clone and build the kit from source (no root needed to build) -----
ARCH="$(dpkg --print-architecture)"          # amd64 | arm64
rustup target add "$(uname -m)-unknown-linux-musl"   # once
[ -d ~/egresslock ] || git clone https://github.com/egresslock/egresslock ~/egresslock
cd ~/egresslock
git pull
rm -f ./packaging/egresslock_*.deb
./packaging/build-deb.sh

# --- install the package (root) -----------------------------------------
sudo dpkg -i ./packaging/egresslock_*_"${ARCH}".deb

# --- apply the AppArmor pasta policy only if needed (root) --------------
sudo egresslock-setup apparmor check | grep Summary
sudo egresslock-setup apparmor check | grep -q "CHECK FAILED" && sudo egresslock-setup apparmor add

# --- set up the account: starter conf + drift timer + linger (root) ------
# the run is quiet: the five-step map is what matters; the gateway image
# build stream goes to the account's ~/.config/egresslock/gateway-build.log
sudo egresslock-setup init "$ACCOUNT" --init-conf --enable

# --- build the policy and the shared example image (as the account) -----
sudo -iu "$ACCOUNT" -- egresslock ensure main
sudo -iu "$ACCOUNT" -- /usr/share/egresslock/examples/egl-base/build-egl-base
```

The build needs Rust 1.85+ with the matching `musl` target and
`dpkg-deb` (any Debian with dpkg >= 1.19); the workspace has zero
external crates, so the build is offline and `--locked`. [Install step
1](docs/setup/install.md#1-get-the-kit) covers the build, [step
2](docs/setup/install.md#2-install-the-package) the install, with the
tarball/prefix alternative collapsed where it differs.

<details><summary>Expected output (the lines that matter):</summary>

<pre>
$ sudo egresslock-setup init egl-runner --init-conf --enable
egresslock-setup: --init-conf: wrote starter /home/egl-runner/.config/egresslock/main.conf (+ /home/egl-runner/.config/egresslock/main-allowlist)
1) validate conf … OK
enabling linger for egl-runner
2) linger … OK
3) user manager … OK
egresslock-setup: building the gateway image — first run downloads the base image and packages; a few minutes. Build log: /home/egl-runner/.config/egresslock/gateway-build.log
4) gateway image … OK
enabling verify timer for egl-runner (egresslock-verify@egl-runner.timer)
5) timer … OK
egresslock-setup: the scheduled check will verify every profile whose anchor is running
egresslock-setup: account 'egl-runner' is ready — it can ensure profiles now
next steps (as the account):
  sudo -iu egl-runner
  egresslock ensure main
  egresslock verify main
read more: egresslock-setup help
$ sudo -iu egl-runner -- egresslock ensure main
created network egresslock-main (10.199.0.0/24)
started anchor egresslock-anchor-main
gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)
profile 'main' ready (network egresslock-main, policy verified)
note: egresslock protects the policy, not the workload's launch settings — before starting a workload, review the operator obligations checklist: /usr/share/egresslock/docs/reference/operator-obligations.md
$ sudo -iu egl-runner -- /usr/share/egresslock/examples/egl-base/build-egl-base
Building localhost/egl-base:latest FROM 8aa5a7bf5a19
Done: localhost/egl-base:latest
</pre>
</details>

What you now have:

- on a fresh account, a starter policy (`profile main`, empty
  allowlist) that denies application connections; DNS queries to the
  bridge resolver are still allowed and can carry data out
- the anchor and gateway containers running
- the 15-minute drift check timer enabled
- the `egl-base` example image, ready for the quickstarts

Re-running preserves existing confs and allowlists — it does not reset
your policy to deny-all. The [threat model](docs/reference/threat-model.md)
explains the DNS exception and other limits.

### (Optional) Launch a container on the locked network

```sh
# your own user — sudo elevates; edit ACCOUNT if you changed it above
# prompt: $ (your own prompt)

ACCOUNT=egl-runner
# the quoted command is one single line on purpose — a multi-line
# sh -c payload breaks if a paste collapses the newlines
sudo -iu "$ACCOUNT" -- sh -c 'egresslock ensure main && podman run --rm -it --cap-drop=all --security-opt=no-new-privileges --network="$(egresslock network main)" --env-file="$(egresslock proxy-env main --out)" localhost/egl-base:latest sh'
```

A shell in an `egl-base` container on the profile network. The launch
runs only if `ensure` succeeds; application connections follow your
existing policy (denied by the fresh starter, apart from DNS above).
(`--env-file="$(egresslock proxy-env main --out)"` uses the
recommended bare `--out` form: it regenerates the env file mode 0600
under the account's private runtime dir on every run.)

<details><summary>Expected output:</summary>
the container's shell prompt — you are inside the locked network:

<pre>
$ sudo -iu egl-runner -- sh -c 'egresslock ensure main && podman run … sh'
gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)
profile 'main' ready (network egresslock-main, policy verified)
note: egresslock protects the policy, not the workload's launch settings — before starting a workload, review the operator obligations checklist: /usr/share/egresslock/docs/reference/operator-obligations.md
root@9badc0ffee67:/#
</pre>

`root@…` is the container's own root (rootless Podman maps it to the
account — NOT host root); the hostname is the container's. `exit`
returns to the account's one-off shell.
</details>

Next: [Allow a
domain](docs/quickstart/allow-a-domain.md) — probe the deny-all,
then allow one destination.

The kit enforces the policy; the [operator obligations
checklist](docs/reference/operator-obligations.md) is the one-screen
list of the steps that keep it effective (hardening, `ensure`/`verify`,
and what to avoid).

## Quick start guides

Brief, task-oriented guides (as the account, unless noted). Profile
name `main` in the examples is just that — an example; use your
profile's name. The [Reference](#reference) section holds the
detailed material; [troubleshooting](docs/troubleshooting.md) is the
"I'm facing X" index.

Creating an additional profile (beyond the starter `main`) is
optional — [Create a profile](docs/reference/policy-reference.md#profile-lifecycle).

1. [Allow a domain (and see what's blocked)](docs/quickstart/allow-a-domain.md) <span style="color:#6a737d">(<1 minute)</span> — run a workload, 403 → `allow example.com` → re-run → `denied` → remove an entry.
2. [Allow non-HTTP egress](docs/quickstart/allow-non-http.md) <span style="color:#6a737d">(<1 minute)</span> — `allow … --direct` for git-over-SSH and raw IPs, and the fail-closed proofs.
3. [First-run checks](docs/quickstart/first-run-checks.md) <span style="color:#6a737d">(<1 minute)</span> — the things that commonly go wrong right after initial setup.

## Recipes

Every recipe's `podman run` block carries the same hardening baseline
(cap-drop + no-new-privileges always; keep-id + a read-only rootfs
where the recipe bind-mounts a host dir and the rootfs is disposable;
exceptions stated, never silent):
[container hardening baseline](docs/reference/container-hardening.md).

### Archetypes

- [Agent in a custom container](examples/recipes/agentic-tool-opencode.md) <span style="color:#6a737d">(3 minutes)</span> — turn-key: opencode baked into a custom image, persistent workspace, built on the default network.
- [Supply-chain-safe build (compilation lockdown)](examples/recipes/supply-chain-safe-build.md) — constrain compilers/builders to a tiny allowlist.
- [Malware analysis](examples/recipes/malware-analysis.md) — detonate samples in an isolated container with a deny-all profile, allow only the C2/sinkhole hosts you choose.
- [CI runner (forgejo-runner)](examples/recipes/ci-runner.md) — restricted runner profile; job containers attached to the profile network with the generated gateway proxy, and no container runtime mounted into a job.
- [Fleet deploy (one pair, many hosts)](examples/recipes/fleet-deploy.md) — push one conf+allowlist pair to N matching hosts with `egresslock-setup import` + `init`; the account-side `ensure` that makes a re-pin take effect.

### Specific program or configuration

- [Install opencode via npm](examples/recipes/opencode-npm-install.md) — tested path: apt + npm inside a `debian:13-slim` container reaching exactly deb.debian.org / registry.npmjs.org / github.com / openrouter.ai.
- [Install hermes via curl | bash](examples/recipes/hermes-curl-install.md) — tested path: hermes (Nous Research) inside a `debian:13-slim` container reaching its install chain (Astral/uv, PyPI CDN, github.com).
- [Local LLM (Ollama, etc.)](examples/recipes/local-llm.md) — reach an LLM server on the host or LAN from a container: the localhost patterns, raw-IP direct pins (`allow … --direct`), and the long-request timeout knob.
- [GitHub from a container](examples/recipes/github.md) — GitHub when `github.com`'s addresses rotate: clone/push over HTTPS through the gateway (no pin at all), or SSH via a name tunnel (`ssh.github.com:443`) or a pinned IPv4 pool.

## Reference

### Setup (install / upgrade / uninstall)

- **[Install the kit](docs/setup/install.md)** — full install steps, every
  setting, both install methods (`.deb` and tarball prefix), AppArmor
  prerequisite, verify, files installed. The quick start above is the
  condensed `.deb` version.
- **[Upgrade the kit](docs/setup/upgrade.md)** — re-running install-kit.sh
  with the same prefix, the VERSION stamp, and the post-upgrade checks.
- **[Uninstall the kit](docs/setup/uninstall.md)** — account teardown first,
  kit removal, the AppArmor revert, and the verify-it's-fully-gone
  checklist.
- **Packaging** — building the `.deb` and `tar.gz` artifacts, package
  layout, and the never-co-install rule (the guide, `packaging/README.md`,
  lives in the repository checkout).

### Reference docs

- **[Who runs what](docs/reference/who-runs-what.md)** — root, the
  container-owner account, and the workload: who runs which command
  where.
- **[Container hardening baseline](docs/reference/container-hardening.md)**
  — the `podman run` flag layers for example launchers: always-on
  cap-drop/no-new-privileges, keep-id + passwd-entry on bind-mount
  recipes, read-only where the rootfs is disposable, and the stated
  exceptions.
- **[Operator obligations checklist](docs/reference/operator-obligations.md)**
  — the one-screen do / do-not list for keeping workload traffic
  protected: the hardening baseline, `ensure`/`verify` before
  workloads (including after a reboot), host patching, and the launch
  modes, mounts, and resolver-input writes to avoid.
- **[The gateway image](docs/reference/gateway-image.md)** — when to
  rebuild the kit-built gateway, what the doctor's `stale:` means, and
  the rebuild/replace steps.
- **[Overview](docs/reference/overview.md)** — how it works: the
  problem it addresses, the enforcement architecture, fail-closed
  behavior, and the security model summary.
- **[Policy reference](docs/reference/policy-reference.md)** — the full
  profile-conf grammar, the allowlist format, the destination →
  mechanism decision table, direct-path details, and the profile
  lifecycle (create / verify / teardown / delete).
- **[Paths and signatures](docs/reference/paths-and-signatures.md)** —
  why a request 403s, hangs, or gets refused: the two-path model, the
  failure signatures, live counters, and the same-host pasta patterns.
- **[Check everything (full catalog)](docs/reference/check-everything.md)**
  — the per-layer health-check and inspection commands.
- **[Proxy clients](docs/reference/proxy-clients.md)** — pointing
  proxy-unaware tools (Gradle, Maven, npm, ...) at the gateway.
- **[Rotating names](docs/reference/rotating-names.md)** — a name whose
  DNS serves one rotating address per query (`github.com` over SSH): why
  the pin never stabilizes, how to find the pool's addresses, and the
  ways out (`allow` by name, literals, or a tunnel).
- **[Engine, scripts, and environment](docs/reference/scripts-and-environment.md)**
  — engine env overrides, config resolution, and script defaults.
- **[File locations](docs/reference/file-locations.md)** — where
  egresslock keeps the account's files: profile confs and allowlists,
  `<profile>.pins`, the engine lock, the proxy env file, and the temp
  files a killed run can leave behind (mode, lifecycle, backup/cleanup).

### Troubleshooting

See [`docs/troubleshooting.md`](docs/troubleshooting.md) — the
symptom index ("I'm facing X") linking one page per issue: the
pasta/AppArmor netns blocker, session tangles, proxied-vs-direct
triage (403 vs hang vs instant refusal), gateway (Squid) log reading,
the verify-timer signals, and the missing-profile-network podman
error.

### Development / contributing

- Version branches: `master` (the default branch) carries stabilized
  releases; branches named `vX.Y.Z-dev` are development previews and are
  **not stable** — they may carry edge-case bugs or deferred polish.
- The test battery is `bash tests/run.sh`, run from the repository
  root; it runs every `tests/test-*.sh` suite with no root, Podman, or
  nftables required. The engine harness shards across a few processes
  by default (weights in `tests/shard-weights.tsv`) and still prints one
  `RESULTS TOTAL`; `--serial` restores the one-process path and
  `--shard N/M` runs a single shard for debugging. A whole-set run ends
  with one `BATTERY TOTAL` line — the sum of the per-harness
  `RESULTS TOTAL` lines, with a `run.sh: subtotal — <harness>: …` row
  above it for each harness — so the battery's failed count is the last
  numeric line. For a quicker iteration loop, `bash tests/run.sh
  --track fast` skips the registered slow sections (named `SKIP:` lines
  keep the `RESULTS TOTAL` exact; `bash tests/run.sh` — the default —
  still runs everything). Per-push CI uses `--track lite` (the core
  engine sections plus kit and docs; the merged `RESULTS TOTAL` names
  the deferred sections), while the full battery stays the handoff,
  nightly, and release gate.
- Found a vulnerability or a bypass? Report it privately — see
  [SECURITY.md](SECURITY.md). Do not open a public issue for it.
- Other bug reports and changes go through public issues and pull
  requests on the project's public repository. For behavior or design
  changes, open an issue first so the security implications can be
  discussed against the [threat model](docs/reference/threat-model.md)
  before code lands.
- Docs layout: quickstart guides in `docs/quickstart/`; reference docs
  in `docs/reference/` and `docs/setup/`; troubleshooting in
  `docs/troubleshooting.md` + `docs/troubleshooting/`. See
  [docs/README.md](docs/README.md) for the docs map.

### License

Apache-2.0 — see [`LICENSE`](LICENSE) (`Copyright 2026 the egresslock
authors`).
