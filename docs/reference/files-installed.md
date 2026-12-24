# Files the kit installs (and what a checkout contains)

This page answers: **"what did the kit put on my host, and what is in
the source tree?"** The install procedure that produces these files:
[Install the kit](../setup/install.md). Where the kit's per-account
files live (profile conf, allowlists, pin record, lock, temp files):
[File locations](file-locations.md).

## The `.deb` layout

The `.deb` installs FHS-layout, engine on `PATH` — `dpkg -L
egresslock` lists the real thing:

- `/usr/bin/egresslock` — wrapper → `/usr/lib/egresslock/egresslock`
- `/usr/sbin/egresslock-setup` — wrapper → `/usr/lib/egresslock/egresslock-setup`
- `/usr/lib/egresslock/` — the engine, `egresslock-setup`,
  `egresslock-start`, `egresslock-verify`, `gateway/`, and `VERSION`
- `/usr/lib/systemd/system/egresslock-verify@.{service,timer}` — the
  verify unit templates
- `/usr/share/egresslock/` — shipped support files: `README.md`,
  `SECURITY.md`, `LICENSE`, and the docs tree under `docs/`

## Deployed kit (manual prefix install)

The kit is deployed ROOT-owned to `--prefix` (default
`/opt/egresslock`):

| File / dir | What it is |
|---|---|
| `egresslock` | the engine CLI (`ensure` (`<profile>`, `all [--yes]`), `verify`, `list`, `network`, `rules`, `allowlist` (`--direct`), `denied`, `allow`/`disallow` (`--direct`), `drop-unauthorized`, `init`, `doctor`, `teardown` (`<profile>`, `all [--yes]`, `--orphans`), ...) |
| `egresslock-start` | daemon-start wrapper: `ensure` the profile, then exec the daemon — not a workload launcher |
| `egresslock-verify` | entry point for the verify timer (`verify --ensured`: profiles with a running anchor) |
| `egresslock-setup` | per-account bootstrap: import a profile directory or ship the starter profile, validate the fixed confdir, build gateway, enable timer |
| `gateway/` | build context for the Squid gateway image (`Containerfile`, `squid.conf`, entrypoint) |
| `apparmor/` | pasta AppArmor snippet + profiles shipped root-owned with the prefix (distribution only — applying stays the explicit `egresslock-setup apparmor add`; see `apparmor/README.md`) |
| `examples/` | starter `profiles/main/` directory (`profile.conf` + empty proxy/direct allowlists) for `egresslock-setup --init-conf`; `recipes/` deployed so accounts build from the prefix; `egl-base/` so accounts build the shared example image from the prefix (includes the `build-egl-base` helper) |
| `docs/` | the shipped docs pages (regular `.md` files, structure preserved; `tickets/` and the generated `BOARD.md` are not copied) — the installed copy the engine and verify messages point at, so a pointer still resolves after the checkout/tarball is gone |
| `README.md`, `SECURITY.md`, `LICENSE` | the repository front page, security policy, and license — deployed beside `docs/` so the shipped pages' root links resolve |
| `VERSION` | `commit:` SHA + `deployed:` UTC date (+ `-dirty` marker) of what is installed |
| `PATH wrappers` | `egresslock` at `/usr/local/bin/egresslock` and `egresslock-setup` at `/usr/local/sbin/egresslock-setup` — small sh wrappers that exec the prefix copies (the `.deb` ships `/usr/bin` / `/usr/sbin` instead) |

Unit templates installed to `/etc/systemd/system/`:

| Unit | What it is |
|---|---|
| `egresslock-verify@.service` | runs `egresslock-verify` as the account (instance = account) |
| `egresslock-verify@.timer` | 15-min drift signal, `Persistent=true` |

Enabling the timer (`egresslock-setup --enable`) adds the systemd
enablement symlink
`/etc/systemd/system/timers.target.wants/egresslock-verify@<account>.timer`
next to the unit directory above; uninstalling removes it.

## Source tree (what a checkout contains)

The **deployed** kit is a subset of this. Paths are relative to the
repository root:

| Path | What it is |
|---|---|
| `egresslock` | The engine CLI: `ensure` (`<profile>`, `all [--yes]`), `verify` (incl. `--ensured`), `list`, `network`, `proxy-env` (tokens: `proxyip`/`proxyport`/`noproxy`; `--out[=<path>]` — the bare `--out` (recommended) writes the env file mode 0600, default under the account's private runtime dir; `--out=<path>` is a backup for a specific location and is refused if its directory is group- or world-writable (use a directory only your account can write to, or pass them to `podman run` with `--env KEY=value`), `rules`, `allowlist` (bare = the configured proxy entries from the allowlist file; `--direct` lists the configured direct-path entries), `denied` (gateway log: `--all`, `--days N`; `--direct` reads the direct-path nft drop record), `allow`/`disallow` (`--direct` selects the direct path), `drop-unauthorized`, `init`, `doctor`, `build-gateway` (incl. `--force`), `teardown` (`<profile>`, `all [--yes]`, `--orphans`), `--version` |
| `install-kit.sh` | (root) Deploy the kit to a prefix and install the instanced verify unit templates (no account changes) |
| `egresslock-setup` | (root) One-command per-account setup: import a profile directory with `import --from` or ship the starter profile with `init --init-conf`, validate the fixed confdir, build the gateway image, optionally enable the timer |
| `uninstall-kit.sh` | (root) Remove the kit; account data is preserved unless `--purge-account-data` |
| `egresslock-start` | Wrapper for daemon services: `ensure $EGRESSLOCK_PROFILE` (fail closed), then exec the daemon; not a workload launcher |
| `egresslock-verify` | Entry point for the verify timer: `verify --ensured` over profiles with a running anchor |
| `gateway/` | Build context for the Squid gateway image (`Containerfile`, `squid.conf`, entrypoint) |
| `examples/` | Starter `profiles/main/` directory (`profile.conf` + empty proxy/direct allowlists) shipped by `install-kit.sh` for `egresslock-setup --init-conf`; recipes under `recipes/`; `egl-base/` (shared example image) (includes `build-egl-base`) |
| `tests/` | Mock battery: `bash tests/run.sh` runs every `tests/test-*.sh` harness (`test-engine.sh`, `test-kit.sh`, `test-docs.sh`, …; no root/Podman needed; `--track fast` skips the registered slow sections — `bash tests/run.sh` still runs everything) |
| `packaging/` | `build-deb.sh` (FHS `.deb`, thin `dpkg-deb` build) and `build-tarball.sh` (self-contained manual-install tar.gz incl. `uninstall-kit.sh`); `README.md` (the packaging guide). Builds stage in `/tmp/egresslock-deb.XXXXXX` / `/tmp/egresslock-tarball.XXXXXX` and clean the stage on exit |
| `docs/` | the shipped docs tree (quickstart / setup / reference / troubleshooting; see the [docs map](../README.md)) |

## Other paths on the host

- **AppArmor** — `egresslock-setup apparmor add` resolves the distro
  pasta profile (`/etc/apparmor.d/usr.bin.pasta` or
  `/etc/apparmor.d/pasta`) and writes the amendment into its local
  fragment (`/etc/apparmor.d/local/usr.bin.pasta`, or
  `.../local/pasta` — the include that profile names, else the
  `usr.bin.pasta` default). A profile with no local include gets a
  marked compatibility-patch include added first; that path also
  backs the profile up to a dot-hidden sibling
  (`.usr.bin.pasta.egresslock-bak`; directory load skips dot
  files), so the backup exists only on that path. `apparmor
  remove` strips the patch and drops the backup. Details and the
  manual fallback: `apparmor/README.md`. A killed `apparmor
  add|remove` can leave a `.pasta.*.XXXXXX` temp beside the
  profile — inert, safe to delete.

