# Recipe: mitigating supply-chain risk by shackling code compilation

Goal: build/compile untrusted (or supply-chain-attacked) code on a dev
machine while constraining it to a tiny, reviewable egress — a
malicious dependency can't phone home (HTTP(S) attempts that honor the
proxy env show up in `denied`; direct attempts are dropped silently,
and DNS to the bridge resolver is allowed and unaudited — see the
[threat model](../../docs/reference/threat-model.md)).

## What you end up with

```
# ~/.config/egresslock/profiles/build/profile.conf  (created by `init build`)
schema = 1

[network]
subnet = 10.199.<auto>.0/24
gateway_ip = 10.199.<auto>.2
gateway_port = 3128

# ~/.config/egresslock/profiles/build/proxy.allowlist   (example below)
# ~/.config/egresslock/profiles/build/direct.allowlist  (empty)

# ~/work/build/                              persistent folder on the host;
#                                            you deliver the code here
```

## 1. Create the profile and allow only what the build needs

Run as the dedicated `<account>` (a dedicated account for builds is
worth the isolation — profiles are per-account):

```sh
sudo -iu <account>
```

```sh
egresslock init build
```

Allow only the registries/mirrors the build actually needs — the
example below is a Node/Python build; adjust to your toolchain.
Everything else stays denied: no telemetry, no callbacks, no exfil.

```sh
egresslock allow build registry.npmjs.org:443
egresslock allow build pypi.org:443
egresslock allow build files.pythonhosted.org:443
egresslock allow build api.github.com:443
```

(`files.pythonhosted.org` is easy to miss: pip resolves metadata on
`pypi.org` but always downloads the wheels/sdists from PyPI's CDN —
allowing only `pypi.org` leaves pip stuck; same pattern as the
[hermes recipe](hermes-curl-install.md).)

Then build the network + policy:

```sh
egresslock ensure build
```

`egresslock denied build` after a failed step tells you which host the
build's proxy-honoring tooling tried to reach (direct attempts are
dropped silently — see the goal paragraph) — the "learn what it needs,
then pin" loop.

## 2. Deliver the code through the persistent folder

The container is disposable; the code arrives via a persistent folder
on the host (your checkout/workdir, where build outputs survive too):

```sh
mkdir -p "$HOME/work/build"
# put the source tree you want to build into ~/work/build now
```

## 3. Run the build container

```sh
# fail-closed preflight (the assert after the step-1 ensure):
# hardening baseline: layer 1 + layer 2 (bind mount) + layer 3
# (disposable rootfs) — see the container hardening baseline
egresslock ensure build \
 && egresslock verify build \
 && podman run --rm -it --name safe-build \
    --network="$(egresslock network build)" \
    --env-file="$(egresslock proxy-env build --out)" \
    --cap-drop=all --security-opt=no-new-privileges \
    --userns=keep-id \
    --passwd-entry="$USER:x:$(id -u):$(id -g)::/tmp/home:/bin/sh" \
    --env HOME=/tmp/home \
    --read-only --tmpfs /tmp --tmpfs /run \
    -v "$HOME/work/build:/workspace:rw" \
    <build image> \
    sh -c 'cd /workspace && make'
```

Replace `<build image>` / `make` with your toolchain (e.g.
`debian:13-slim` + `npm ci && npm run build`); scratch writes land on
the `/tmp` tmpfs. The hardening flags are the
[container hardening baseline](../../docs/reference/container-hardening.md).
The profile's policy applies at runtime — the build can reach only the
allowlisted registries, nothing else. After a host reboot, re-run
`egresslock ensure build` (or `egresslock-start`) before this
`podman run` — the network object survives reboot without its policy
([after-a-reboot](../../docs/troubleshooting/after-a-reboot.md)).
