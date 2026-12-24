# Recipe: local LLM (Ollama, etc.) from a container

Goal: let a container on a profile network talk to an LLM server that
is **not a cloud API** — one running on the host itself or on the
LAN — without the gateway cutting off slow requests. Assumes the kit
is installed and the profile exists; run commands as the dedicated
`<account>` (`sudo -iu <account>`) and ensure the profile first
(`egresslock ensure <profile>`).

The gateway speaks hostnames, so where the server lives decides which
pattern you need:

## Server on the host (localhost)

The container cannot reach the host's own addresses directly (pasta
hairpin). Two supported patterns — proxied by name, or direct by
literal — are worked out in [reach a service on the host from a
container](../../docs/troubleshooting/cannot-reach-host-service.md). Example,
proxied HTTP server on the host:

```sh
egresslock allow main host.containers.internal:11434
```

## Server on the LAN (by IP)

The direct path (`allow … --direct`) pins a raw IP literal as a
firewall rule — e.g. a LAN Ollama:

```sh
egresslock allow main 192.0.2.24:11434 --direct
```

The full walkthrough, including why IP literals bypass the proxy
automatically, is [allow non-HTTP
egress](../../docs/quickstart/allow-non-http.md).

## Slow requests time out

The gateway cuts a non-streaming request whose origin stays silent for
the profile's `[gateway] read_timeout` (default 900 s) — a slow local
model that thinks for longer will be cut. Set it in `profile.conf` —
use your profile's existing `[network]` values — then re-ensure:

```ini
# ~/.config/egresslock/profiles/main/profile.conf
schema = 1

[network]
subnet = 10.199.0.0/24
gateway_ip = 10.199.0.2
gateway_port = 3128

[gateway]
read_timeout = 3600
```

The LAN server's direct rule lives beside it in `direct.allowlist`:

```text
# ~/.config/egresslock/profiles/main/direct.allowlist
192.0.2.24:11434
```

```sh
egresslock ensure <profile>
```

Details and the other things this is not: [long request dies at
exactly 15 minutes](../../docs/troubleshooting/long-request-15m.md).

## Run your program

Allow changes are baked into the proxy env at container start, so
start (or restart) the container after the `allow` above. Fail closed:
converge the profile and assert it is live before the run:

```sh
egresslock ensure <profile> \
 && egresslock verify <profile> \
 && podman run --rm -it \
    --network="$(egresslock network <profile>)" \
    --env-file="$(egresslock proxy-env <profile> --out)" \
    --cap-drop=all --security-opt=no-new-privileges \
    docker.io/library/debian:13-slim \
    sh
```

**Stated exception** (the one rule of the
[container hardening baseline](../../docs/reference/container-hardening.md)):
this is a bare eval shell, so it carries **no** `--userns=keep-id` and
**no** `--read-only` — there is no host bind mount for keep-id to
serve, and an interactive shell may install into the container rootfs.

Then point the client at the address from the pattern you used
(`host.containers.internal` for a host server, the server's LAN IP for
an IP rule). A full end-to-end setup for a specific program (e.g. an
agentic tool) is in the [Recipes section](../../README.md#recipes) of
the README.