# Recipe: CI runner under a restricted profile

Goal: run a CI runner whose job containers reach the VCS host and the
package registries they need — nothing else.

> **Before you start**
>
> 1. the kit is installed — [install the kit](../../docs/setup/install.md)
> 2. a service account exists — the examples use `egl-runner`;
>    `sudo adduser --disabled-password --gecos "egresslock runner" egl-runner`
>    creates it (any account name works)
> 3. the account's rootless podman service is available — as the
>    account, `systemctl --user enable --now podman.socket` (step 2's
>    `--enable` arms linger so it starts at boot)
> 4. the runner identity already exists — the Forgejo instance has
>    issued a `uuid` and token before the unit starts. Forgejo v15, for
>    example, creates the runner in the web UI or API and prints the
>    values to copy into `server.connections`; the method varies by
>    version and deployment
>    ([runner registration docs](https://forgejo.org/docs/latest/admin/actions/registration/))

The examples use account `egl-runner`, profile `runner`, the unused
subnet `10.199.3.0/24` with gateway `10.199.3.2`, domains
`vcs.example.test` and `git.example.test`, and uid `1000`; replace them
with your own (`id -u egl-runner` for the uid).

## 1. Create the profile directory

As the account, create `~/.config/egresslock/profiles/runner/` with its
`profile.conf` and empty `proxy.allowlist`/`direct.allowlist` (the
`allow` commands below fill the proxy allowlist):

```sh
# account — run as the dedicated account: sudo -iu egl-runner
# prompt: egl-runner@host:~$

install -d -m 0700 ~/.config/egresslock ~/.config/egresslock/profiles \
    ~/.config/egresslock/profiles/runner
cat > ~/.config/egresslock/profiles/runner/profile.conf <<'EOF'
# egresslock v1 profile configuration (schema = 1).
schema = 1

[network]
subnet = 10.199.3.0/24
gateway_ip = 10.199.3.2
gateway_port = 3128
EOF
: > ~/.config/egresslock/profiles/runner/proxy.allowlist
: > ~/.config/egresslock/profiles/runner/direct.allowlist
chmod 0600 ~/.config/egresslock/profiles/runner/{profile.conf,proxy.allowlist,direct.allowlist}
```

<details><summary>Expected output:</summary>
none — the commands create the profile directory and its three files.

<pre>
egl-runner@host:~$ install -d -m 0700 ~/.config/egresslock ~/.config/egresslock/profiles \
    ~/.config/egresslock/profiles/runner
egl-runner@host:~$ cat > ~/.config/egresslock/profiles/runner/profile.conf <<'EOF'
# egresslock v1 profile configuration (schema = 1).
schema = 1

[network]
subnet = 10.199.3.0/24
gateway_ip = 10.199.3.2
gateway_port = 3128
EOF
egl-runner@host:~$ : > ~/.config/egresslock/profiles/runner/proxy.allowlist
egl-runner@host:~$ : > ~/.config/egresslock/profiles/runner/direct.allowlist
egl-runner@host:~$ chmod 0600 ~/.config/egresslock/profiles/runner/{profile.conf,proxy.allowlist,direct.allowlist}
</pre>
</details>

## 2. Wire the account

As root from your own shell, `egresslock-setup` validates the profile,
builds the gateway image, and arms linger and the verify timer:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo egresslock-setup init egl-runner --enable
```

<details><summary>Expected output:</summary>
first run builds the gateway image (a few minutes; the stream is in
`/home/egl-runner/.local/state/egresslock/gateway-build.log`); re-runs print
`SKIP` for steps already done. `FAIL` is always the last line if a step
fails. The `next steps` block names the first profile in the account's
list — on a fresh account that is `runner`, as shown; with an existing
starter `main` it fits that profile, so continue with step 3's
`egresslock ensure runner`.

<pre>
$ sudo egresslock-setup init egl-runner --enable
1) validate conf … OK
enabling linger for egl-runner
2) linger … OK
3) user manager … OK
egresslock-setup: building the gateway image — first run downloads the base image and packages; a few minutes. Build log: /home/egl-runner/.local/state/egresslock/gateway-build.log
4) gateway image … OK
enabling verify timer for egl-runner (egresslock-verify@egl-runner.timer)
5) timer … OK
egresslock-setup: the scheduled check will verify every profile whose anchor is running
egresslock-setup: account 'egl-runner' is ready — it can ensure profiles now
next steps (as the account):
  sudo -iu egl-runner
  egresslock ensure runner
  egresslock verify runner
read more: egresslock-setup help
</pre>
</details>

> [!TIP]
> **Deploy tooling can import the profile directory**
>
> When deploy tooling distributes a pre-made profile directory (for example
> `/srv/egl-runner/runner-profile/` containing `profile.conf`,
> `proxy.allowlist`, and optional `direct.allowlist`), use the `init
> --from` form:
> `sudo egresslock-setup init egl-runner --from /srv/egl-runner/runner-profile --profile runner --enable`.
> The destination profile name defaults to the source directory basename
> (`runner-profile` here) unless `--profile runner` overrides it. It
> imports the profile directory first, then validates and wires it; the
> expected output is the same five-step map.

## 3. Ensure the profile and allow the VCS host

As the account:

```sh
# account — run as the dedicated account: sudo -iu egl-runner
# prompt: egl-runner@host:~$

egresslock ensure runner
```

<details><summary>Expected output:</summary>
first run creates the network, anchor and gateway; re-runs print the
same ready lines.

<pre>
egl-runner@host:~$ egresslock ensure runner
using config /home/egl-runner/.config/egresslock/profiles/runner/profile.conf
created network egresslock-runner (10.199.3.0/24)
started anchor egresslock-anchor-runner
gateway 'egresslock-gateway-runner' ready (allowlist applied, health verified)
profile 'runner' ready (network egresslock-runner, policy verified)
note: egresslock protects the policy, not the workload's launch settings — before starting a workload, review the operator-obligations checklist: /usr/share/egresslock/docs/reference/operator-obligations.md
</pre>
</details>

Allow the control-plane hosts the jobs use for fetch/report and checkout:

```sh
# account — run as the dedicated account: sudo -iu egl-runner
# prompt: egl-runner@host:~$

egresslock allow runner vcs.example.test:443 git.example.test:443
```

<details><summary>Expected output:</summary>
one `added:` line per entry; `allow` applies the change with a re-ensure.
An entry already present prints `entry already present:` instead.

<pre>
egl-runner@host:~$ egresslock allow runner vcs.example.test:443 git.example.test:443
using config /home/egl-runner/.config/egresslock/profiles/runner/profile.conf
path: proxy — gateway allowlist /home/egl-runner/.config/egresslock/profiles/runner/proxy.allowlist
added: vcs.example.test:443 to /home/egl-runner/.config/egresslock/profiles/runner/proxy.allowlist
added: git.example.test:443 to /home/egl-runner/.config/egresslock/profiles/runner/proxy.allowlist
re-ensuring profile 'runner' ...
gateway 'egresslock-gateway-runner' ready (allowlist applied, health verified)
profile 'runner' ready (network egresslock-runner, policy verified)
</pre>
</details>

Confirm the network name the runner config will use:

```sh
# account — run as the dedicated account: sudo -iu egl-runner
# prompt: egl-runner@host:~$

egresslock network runner
```

<details><summary>Expected output:</summary>

<pre>
egl-runner@host:~$ egresslock network runner
using config /home/egl-runner/.config/egresslock/profiles/runner/profile.conf
egresslock-runner
</pre>
</details>

## 4. Install the runner config

Save [example config.yml](#files) as
`~/.config/forgejo-runner/config.yml`, and create the token file it
names with the token the instance printed:

```sh
# account — run as the dedicated account: sudo -iu egl-runner
# prompt: egl-runner@host:~$

install -d -m 0700 ~/.config/forgejo-runner
printf '%s\n' 'TOKEN_FROM_FORGEJO' > ~/.config/forgejo-runner/token
chmod 0600 ~/.config/forgejo-runner/token
```

<details><summary>Expected output:</summary>
none — the commands create the directory and the 0600 token file.

<pre>
egl-runner@host:~$ install -d -m 0700 ~/.config/forgejo-runner
egl-runner@host:~$ printf '%s\n' 'TOKEN_FROM_FORGEJO' > ~/.config/forgejo-runner/token
egl-runner@host:~$ chmod 0600 ~/.config/forgejo-runner/token
</pre>
</details>

The config's `uuid:` and `token_url:` are the identity from Before you
start; `token` and `token_url` are mutually exclusive, and the token
stays out of the config.

### Tool-chain specific

JVM build tools read proxy system properties, not `HTTP(S)_PROXY` — the
`example config.yml` sets Gradle's proxy options in `runner.envs`.

<details><summary>Java / Gradle</summary>

The `envs:` entry carries `-Dhttp(s).proxyHost`/`-Dhttp(s).proxyPort`
at the profile gateway, and `-Dhttp.nonProxyHosts=localhost|127.0.0.1`
mirrors the generated `NO_PROXY`. `MAVEN_OPTS` and `JAVA_TOOL_OPTIONS`
take the same properties for those tools. The properties point at the
gateway, not at a destination — the allowlist still decides.
</details>

## 5. Install and start the unit

As root from your own shell, save [example forgejo-runner.service](#files)
as `/etc/systemd/system/forgejo-runner.service`, then load and start it:

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo systemctl daemon-reload
sudo systemctl enable --now forgejo-runner.service
```

<details><summary>Expected output:</summary>
`daemon-reload` is silent; `enable --now` links the unit and starts it.

<pre>
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now forgejo-runner.service
Created symlink /etc/systemd/system/multi-user.target.wants/forgejo-runner.service → /etc/systemd/system/forgejo-runner.service.
</pre>

Troubleshooting: `Job for forgejo-runner.service failed` — read the
first failing line with
`sudo journalctl -u forgejo-runner.service -n 40 --no-pager`: `ensure`
or the proxy-env generation failed, or the config is missing its
identity.
</details>

```sh
# root — via sudo from your own shell
# prompt: $ (your own prompt)

sudo systemctl status forgejo-runner.service --no-pager
```

<details><summary>Expected output (shape):</summary>
the start is asynchronous; values (PID, timestamps, host) vary. The
success line is `Active: active (running)`.

<pre>
$ sudo systemctl status forgejo-runner.service --no-pager
● forgejo-runner.service - Forgejo runner (restricted egress, runner profile)
     Loaded: loaded (/etc/systemd/system/forgejo-runner.service; enabled; preset: enabled)
     Active: active (running) since ...
   Main PID: ... (forgejo-runner)
</pre>

`activating` means `ensure` or the proxy-env generation has not finished;
`failed` means one of them exited non-zero — the unit's restart policy
retries every 5 seconds, so read the journal instead of waiting.
</details>

## 6. Watch it work

- `egresslock denied runner` shows what the gateway blocked during a
  job run; jobs that need an extra host → `egresslock allow runner
  <host>` and re-run.
- The verify timer re-checks the live policy every 15 minutes; see
  [troubleshooting](../../docs/troubleshooting.md) if a check fails.

## Files

The uid appears in three places — `XDG_RUNTIME_DIR`, `DOCKER_HOST` and
the config's `env_file` — and must be the same number; use
`id -u egl-runner`.

`example profile.conf` — the profile's INI config; its proxy allowlist
is built by the `allow` commands above:

```ini
# ~/.config/egresslock/profiles/runner/profile.conf
schema = 1

[network]
subnet = 10.199.3.0/24
gateway_ip = 10.199.3.2
gateway_port = 3128
```

`example config.yml` — only the keys this recipe sets;
`UUID_FROM_FORGEJO` is the uuid the instance printed, and the token is
the 0600 file from step 4:

```yaml
runner:
  envs:
    # example values — they point at the profile gateway, not a destination
    GRADLE_OPTS: >-
      -Dhttp.proxyHost=10.199.3.2
      -Dhttp.proxyPort=3128
      -Dhttps.proxyHost=10.199.3.2
      -Dhttps.proxyPort=3128
      -Dhttp.nonProxyHosts=localhost|127.0.0.1
  env_file: /run/user/1000/egresslock-proxy-runner.env

container:
  network: egresslock-runner
  docker_host: "-"
  valid_volumes: []
  options: "--cap-drop=all --security-opt=no-new-privileges"

server:
  connections:
    forgejo:
      url: https://vcs.example.test/
      uuid: UUID_FROM_FORGEJO
      token_url: file:///home/egl-runner/.config/forgejo-runner/token
```

`example forgejo-runner.service` — complete; site glue such as
`ExecStartPost` stays out. `RUNNER_BIN` names the runner executable —
adjust it if yours is elsewhere. The `.deb` paths are shown; a prefix
(`install-kit.sh`) install uses `/opt/egresslock/egresslock` and
`/opt/egresslock/egresslock-start`:

```ini
[Unit]
Description=Forgejo runner (restricted egress, runner profile)
After=network-online.target
Wants=network-online.target

[Service]
User=egl-runner
Group=egl-runner
Environment=XDG_RUNTIME_DIR=/run/user/1000
Environment=DOCKER_HOST=unix:///run/user/1000/podman/podman.sock
Environment=EGRESSLOCK_PROFILE=runner
Environment=RUNNER_BIN=/usr/local/bin/forgejo-runner
ExecStart=/bin/sh -c 'set -eu; /usr/lib/egresslock/egresslock proxy-env "$$EGRESSLOCK_PROFILE" --out >/dev/null; exec /usr/lib/egresslock/egresslock-start daemon -c /home/egl-runner/.config/forgejo-runner/config.yml'
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

With `XDG_RUNTIME_DIR=/run/user/1000`, the unit's bare `proxy-env --out`
writes `/run/user/1000/egresslock-proxy-runner.env` — the same path
`env_file` names in the config.

## Why these controls

<details>
<summary>No runtime socket in a job</summary>

act_runner mounts the host it uses at `/var/run/docker.sock` inside
every job. With rootless Podman, container root is the socket's owner:
a nested `--network=host` container would leave the profile chain, and
the same job could read `~/.config/egresslock/`
([I5](../../docs/reference/threat-model.md#invariants)). The runner
config's `docker_host` set to `-` keeps the socket out of jobs; the
daemon still gets its engine endpoint from the unit's `DOCKER_HOST`,
which is never copied into a job.
</details>

<details>
<summary>The generated job proxy env</summary>

The daemon runs in the host network namespace and goes direct; the
gateway exists only inside the account's rootless namespace, so handing
the daemon the gateway proxy breaks its own fetch/report path. The unit
generates the file at every start, before it execs the wrapper, and
`runner.env_file` names it for job steps. act_runner silently ignores a
missing `env_file`, so the generation step is the control: `set -eu`
stops the start if it fails — no `|| true`, no fallback.
</details>

<details>
<summary>Hardening flags in the runner config</summary>

`container.options` is applied by the runner when it starts a job. A
workflow's own `container.options` cannot add the flags: the Forgejo
act fork merges only `--volume`, `--tmpfs` and `--hostname` from
job-level options. `--read-only` is deliberately not carried into the
runner lane — a job needs a writable workspace. The flags are the
Layer-1 baseline in
[container hardening](../../docs/reference/container-hardening.md).
</details>

<details>
<summary>The mount ceiling, and its one exception</summary>

`valid_volumes` is empty, which refuses every volume mount. The job's
own workspace from `workdir_parent` still exists; nothing else — not the
account home, not the confdir — can be bind-mounted into a job
([I5](../../docs/reference/threat-model.md#invariants)).
</details>

<details>
<summary>What is gated — and what is not</summary>

Only job containers on the profile bridge are gated. The VCS host is
always needed for job-side traffic (checkout and API calls). A registry
entry is for a job step that fetches from one: the runner's own image
pull goes through the host-netns podman service and is outside the
profile, and a pinned local image (`docker://localhost/...` with
`force_pull: false`) needs no registry entry. Leave the Actions cache
off unless its host and ports are pinned (`cache.enabled: false`) — its
random port and auto-selected host cannot be allowed by a fixed-subnet
policy. The daemon's own egress (registration, job fetch/report, image
pulls) is host-netns direct and is not profile-enforced.
</details>

<details>
<summary>The registration identity and the token file</summary>

The unit does not start usefully before the Forgejo instance has issued
an identity. The method varies by version and deployment (web UI or API,
server-side offline/IaC, legacy CLI); v15, for example, creates the
runner in the UI or API and prints the `uuid` and token for
`server.connections`. Keep the token out of the config: `token_url:`
reads a 0600 file and is mutually exclusive with `token:`.
</details>

<details>
<summary>Running more than one runner</summary>

One account can carry several profiles and daemons — for example a
second profile for a different build lane. Give each instance its own
profile directory, runner config, unit, generated env path, and its own
identity from the Forgejo instance; repeat this recipe's steps per
instance. The verify timer covers every profile with a running anchor.
</details>

## Next

- [Troubleshooting](../../docs/troubleshooting.md) — the symptom index
  when a job cannot reach a host.
