# Inspecting the shared rootless netns (and the engine-ran-as-root trap)

## The model

The engine (`egresslock`) applies its nftables policy inside the
user's **shared rootless netns**. Podman gives each user exactly ONE
shared rootless netns, held open by a helper process (`pasta` on
podman >= 5.0 — the rootless default since 5.0, per the [podman 5.0
release notes](https://github.com/containers/podman/blob/v5.0.0/RELEASE_NOTES.md) —
`slirp4netns` on older). All of the user's podman
networks live inside it; the nftables chains apply to every network
in it at once — that is the single enforcement point.

Per-container `--network=slirp4netns` (a per-container network-mode
override a container starter can set — not one of the kit's profile
bridge networks) creates a SEPARATE private netns per container and
does not touch the shared one. That is why those containers keep
working when the shared netns breaks.

## Inspection

```sh
# The probe: does the shared netns work at all?
podman unshare --rootless-netns true; echo "rc=$?"

# On podman 4.x the shared rootless netns is the rootless-netns-<hash>
# file in this directory (held by slirp4netns); other netns-<uuid>
# entries may sit beside it, so do not pick the shared one by name. On
# podman 5.x these entries are per-container netns: the shared netns
# lives under the runroot, e.g.
# /tmp/storage-run-<uid>/containers/networks/rootless-netns/rootless-netns
# — the path the holder's --netns argument names:
ls -la /run/user/$(id -u)/netns/

# Live counters and rules (see paths-and-signatures for reading them).
# nft is /usr/sbin/nft — a non-root PATH often omits /usr/sbin:
podman unshare --rootless-netns /usr/sbin/nft list ruleset
```

The unprivileged `podman unshare --rootless-netns` form enters the
shared netns directly — no root step and no PID to find. `pasta` (or
`slirp4netns` on podman < 5) only holds that netns open (its `--netns`
argument names the file); the helper process itself stays in the host
netns, so `nsenter` into one of its pids shows the host, not the
policy. Use the `podman unshare --rootless-netns` form; it does not
need the holder's PID.

A bare `podman unshare` inherits the caller's working directory, so run
it as the account from a directory the account can traverse; the engine
and the timer wrapper run their own probes from `/` and are not affected.

> **Live note (2026-11-25, Ubuntu 24.04.5, podman 4.9.3, slirp4netns
> 1.2.1).** The shared netns was
> `/run/user/1001/netns/rootless-netns-<hash>` — named in slirp4netns's
> `--netns-type=path` argument and shown by `podman unshare
> --rootless-netns ip -brief addr` as `tap0` plus the profile bridge
> `podman1`; the probe returned rc 0. Podman's runroot was
> `/tmp/containers-user-1001/containers` (`podman info --format json`,
> `.store.runRoot`), and
> `/tmp/storage-run-1001/containers/networks/` did not exist. On this
> 4.9 host the shared netns is the `rootless-netns-*` file, not the
> `netns-<uuid>` entries beside it; on podman 5.x the listing holds
> only per-container namespaces.

## Symptom: a root run leaked into the account's netns

Root-owned files under `/run/user/<uid>/netns/` are a leak signature
only on podman 4.x, where that directory holds the shared netns; clean
them as root. On podman 5.x the directory holds only per-container
namespaces by design, so root-owned entries there are not a leak
signature — the shared netns lives under the runroot, and the
inspection block above names its path.

## Cause

`egresslock` profile commands build policy in the RUNNING USER's
rootless store/netns. Running them as root builds it in ROOT's store —
a separate world nothing else uses. Always:

```sh
sudo -iu ACCOUNT
```

## Related

- [paths-and-signatures](../reference/paths-and-signatures.md) —
  reading the live counters and rules you just listed.
- [pasta-apparmor](pasta-apparmor.md) — when the probe itself fails
  with `kill network process: permission denied`.
- [who-runs-what](../reference/who-runs-what.md) — the three levels
  and why root must never run the engine.

## Links

- Back to the [symptom index](../troubleshooting.md).
- [paths-and-signatures](../reference/paths-and-signatures.md) —
  reading the live counters and rules you just listed.
- [pasta-apparmor](pasta-apparmor.md) — when the probe itself fails
  with `kill network process: permission denied`.
- [who-runs-what](../reference/who-runs-what.md) — the three levels
  and why root must never run the engine.
