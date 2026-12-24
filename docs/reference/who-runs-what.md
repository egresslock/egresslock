# Who runs what — root, the container-owner account, the workload

This page answers: **"who is supposed to run which command?"** Three
levels, three separate worlds.

## 1. root — install and forget

Root's standing jobs, once per host / once per account — plus a
one-time `apparmor add` only where the check's `pasta amendment:`
line says `required on this host`. It never runs the
engine, never starts workloads, never edits policy:

```sh
sudo dpkg -i "./egresslock_<VERSION>_$(dpkg --print-architecture).deb"  # once per host
sudo egresslock-setup init ACCOUNT --init-conf --enable   # once per account
# only where the check says `pasta amendment: required on this host`:
# sudo egresslock-setup apparmor add
```

`egresslock-setup` is real host root: run it with `sudo` from the host,
not from inside a restricted container and not through container-mapped
root. Root-mode `import` / `init --from` validates the staged profile
directory in a private mount namespace, so root must be able to create
one (`unshare -m` succeeds). A setup wrapper that blocks it
(`RestrictNamespaces=`/`PrivateMounts=`) or a container that cannot run
`unshare -m` makes the import path refuse; the destination is untouched.
Pathless `init`, `init --init-conf`, and `doctor` do not need a mount
namespace.

## 2. the container-owner account — everything else

The dedicated unprivileged account (`<account>`) owns the policies
and the containers. Every `egresslock` command and every workload
container start runs here:

```sh
sudo -iu ACCOUNT      # ... then: egresslock ensure main
```

The engine refuses to run as root — a root run builds policy in
ROOT's store, a separate world nothing else uses
([netns-inspection](../troubleshooting/netns-inspection.md)).

## 3. the workload — inside the container

The workload itself (`curl`, `git`, your app) runs inside the
container. It has no policy knowledge and needs none: egress is
enforced by nftables and the gateway regardless of what the workload
does (removing proxy env does not bypass anything).

### Network modes the kit assumes

Workloads must run on the profile network only. Launching a workload
with `--network=host`, with `--network=container:<gateway>` (sharing
the gateway's network namespace), or dual-homed onto a second network
takes it outside the profile's guarantees: host networking and
shared-gateway-netns both grant raw direct egress past the policy (no
Squid), and a dual-homed container keys as an ordinary profile workload
on its profile leg. The kit does not reject these launch modes — they
are operator obligations, listed with the others in the
[operator obligations checklist](operator-obligations.md).

## The tilde trap (one gotcha worth knowing)

For a one-off from your own shell, `sudo -iu` switches to the
account's home. Profile commands take only a profile name — there is no
conf path to `~`-expand, because the engine always reads
`<account-home>/.config/egresslock/profiles/<profile>/profile.conf`:

```sh
sudo -iu ACCOUNT -- egresslock ensure main
```

## Root, sudo, and NOPASSWD (no passwordless root)

The three root-running kit entry points — `install-kit.sh`,
`uninstall-kit.sh`, and `egresslock-setup` — are **interactive root**
tools. Do **not** grant them passwordless sudo (`NOPASSWD` in
sudoers): their arguments are deliberately free-form (`--prefix`, the
account operand, `--from`), and `egresslock-setup` runs as the
target account via `runuser` — so a `NOPASSWD` rule on any of these
binaries without an exact-argv restriction is **equivalent to full root**.

The engine itself never runs as root (the root guard) and does not
need sudo at all; only distribution of the shared kit (install/
uninstall) and the per-account bootstrap touch root.

## Next

- [Allow a domain](../quickstart/allow-a-domain.md) — the first
  real task at level 2.
