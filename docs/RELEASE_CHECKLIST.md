# Release checklist

**Audience: maintainers cutting a release.** This is the public gates
list, not an operator how-to, and not a pentest claim.

> A push to a `-dev` development branch is a development preview, not a
> release — it does not go through this process. Everything below applies
> to stabilized releases.

egresslock is a security-sensitive networking tool. A release is a
**file-allowlist snapshot** of product files (no git history, no
process tickets). Review it against the primary invariant:

> A workload on a profile network must not reach destinations outside
> that profile's nftables policy and, for HTTP(S), the Squid allowlist.

Read the [threat model](reference/threat-model.md) first. Documented
accepted risks (same-profile L2, allowlisted
name rebind through the gateway, not a sandbox) are **not** release
blockers unless the behavior is worse than documented.

## Review depth

Review depth is chosen from the **product delta since the last full
review** (the last published snapshot's review), not from the version
number alone:

* **Full review** — the initial public release; any later cut whose
  product delta touches core enforcement, parsing, privilege
  boundaries, gateway policy, DNS behavior, packaging security, or
  other trust-boundary code; or a major version. Instrument: a
  private pre-release review brief (not part of the public
  distribution); the review areas below summarize its shape.
* **Focused review** — point/patch releases **and** 0.x snapshot
  refreshes whose product delta does **not** hit that list. Inspect
  the diff and the security boundaries it touches; re-run the publish
  gates; do not re-execute the full 17-section brief unless a finding
  forces escalation. A focused cut may rely on the last full review
  for untouched surfaces, and says so on its release ticket.
* **Escalate to full** whenever the change set hits the list above,
  regardless of version number.

This tree does **not** ship a workload launcher. Missing
`--cap-drop=all` on an operator's `podman run` is an operator
obligation; the kit-built **gateway and anchor** must drop
capabilities — and the kit asserts the pair is live on both. A
checkpoint image cannot become a kit container: the kit refuses one
carrying the checkpoint annotation. On the operator's side, a real
checkpoint payload restores the checkpoint's recorded configuration
— a `--cap-drop=all --security-opt=no-new-privileges` requested on
`podman run` is silently discarded — while a benign image that only
carries the annotation fails at the restore import (CVE-2026-94603,
in the advisory range; the fixed floor is per the advisory). A fixed
Podman plus annotation rejection is the operator side of the
workaround.

## Publish gates

All of these must hold on the snapshot tree (not the private
development history):

- [ ] `bash tests/run.sh` is green on the snapshot sources: run it
      with no track flag — `fast` and `lite` skip sections; the
      release gate runs everything.
- [ ] `cargo test --workspace --locked --offline` is green on the
      snapshot sources (the bash battery builds the engine ELF but
      does not invoke the Rust workspace unit/integration tests).
- [ ] Revocation-walk pairing: if the delta under review touches the
      policy compiler's accept emitters, the accepted-set walk, or the
      reversed-orig walk, the paired walk change is present and the
      revocation drift tripwire is green in the full battery. A new
      accept shape that joins only one walk can mis-flush an accepted
      address or miss a flow.
- [ ] Gateway live-config truth: if the delta under review touches
      `gw_generate_config`'s probe block/token, `gw_live_token` /
      `gw_live_probe`, or `verify_gateway`'s deployed-vs-live
      comparison, the delta carries the dedicated gateway live-config
      battery result. A
      deployed config the running Squid never loaded is invisible to a
      parse-only verify.
- [ ] Threat model matches the tree: no site launchers, accepted
      risks stated, no claim of sandbox or “any rootless Podman”.
- [ ] README and setup docs match CLI names:
      `egresslock-setup apparmor check` (AppArmor),
      `egresslock-setup doctor` (kit/account state),
      `egresslock doctor` (host environment), if those commands exist
      at this tag.
- [ ] Full or focused review (below) ended **READY** or **READY WITH
      MINOR FIXES**, with blockers fixed or explicitly deferred in
      the threat model.

## Review areas (full review)

Confirm fail-closed policy. Ordinary workloads must not obtain
general egress by ignoring proxy env, using raw sockets, talking
direct IPs the profile did not allow, using another DNS resolver,
using IPv6, attaching another network, hitting extra gateway ports,
or changing nft/routes with capabilities the kit leaves available.
Same-bridge L2 to siblings is accepted (threat model), not a bypass.

Also cover: nftables generation and lifecycle (failed install must
not open traffic); profile/allowlist parsing as hostile input
(injection into shell/nft/Squid); privilege split (root distributes,
account executes; no NOPASSWD); gateway cap-drop and CONNECT policy;
DNS pin vs `verify` drift-warn; AppArmor pasta amendment (narrow,
conditional, removable, `apparmor check`); both install channels;
ShellCheck plus a manual pass on profile-fed commands; docs vs
implementation; secrets/hygiene on the **snapshot file set**.

Gateway and install failures should preserve or reduce connectivity,
never silently broaden it.

## Finding classes

* **BLOCKER** — undocumented path around the invariant, unsafe
  install/remove, secrets in the snapshot, or a security-model lie.
* **HIGH** — fix before announcing unless the threat model already
  accepts it.
* **MEDIUM** — acceptable for an early `0.x` if documented.
* **LOW** — polish.
* **FUTURE** — enhancement; not a delay.

Do not turn feature requests into blockers.

## Release decision

* **READY**
* **READY WITH MINOR FIXES**
* **NOT READY**
