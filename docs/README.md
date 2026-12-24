# egresslock docs — organization and map

Four tiers. Every doc belongs to exactly one.

## The tiers

| Tier | Answers | Lives in |
|---|---|---|
| **Quick start guides** | "How do I do X?" — brief, task-oriented recipes | `docs/quickstart/` |
| **Setup** | "How do I install/upgrade/uninstall the kit and accounts?" | `docs/setup/` |
| **Reference** | "How does it work? What are the details?" — explanations, tables, catalogs | `docs/reference/` |
| **Troubleshooting** | "I'm facing X — what now?" | `docs/troubleshooting.md` (symptom index) + `docs/troubleshooting/` (one page per issue) |

Recipes (worked end-to-end examples) live in `examples/recipes/` and
keep their own tier.

## The map

```
docs/
  README.md              this file
  quickstart/
    allow-a-domain.md        the 403 -> allow -> confirm loop
    allow-non-http.md        direct-path recipes (git-over-SSH example,
                             raw IPs) + the fail-closed proofs
    first-run-checks.md      brief checks right after initial setup
  setup/
    install.md               kit install, account setup, host validation
    migrate-v015-to-v016.md  v0.15 -> v0.16 profile migration + rollback
    upgrade.md               upgrade procedure + checks
    uninstall.md             teardown + kit removal
  RELEASE_CHECKLIST.md       maintainer publish gates + review depth
                             (not a how-to; not troubleshooting)
  reference/
    overview.md              how it works: problem, architecture,
                             fail-closed behavior, security summary
    who-runs-what.md         root / account / inside-container: who runs what
    container-hardening.md   podman run hardening baseline for example
                             launchers: always-on flags, keep-id /
                             read-only layers, stated exceptions
    operator-obligations.md  the do / do-not list that keeps protection
                             in place: hardening baseline, ensure/verify
                             before workloads, host patching, and the
                             launch modes and mounts to avoid
    gateway-image.md         kit-built gateway: when to rebuild,
                             stale:, running gateway:, recipe
    policy-reference.md      conf grammar, allowlist format,
                             destination -> mechanism decision table,
                             profile lifecycle (create / verify /
                             teardown / delete)
    paths-and-signatures.md  two-path model, failure signatures,
                             counters, same-host pasta patterns
    proxy-clients.md         pointing proxy-unaware tools at the gateway;
                             what the six proxy vars are for
    rotating-names.md        a name whose DNS serves one rotating A per
                             query (`github.com` SSH): why a direct pin
                             can never be stable; the ways out
                             (`allow` by name, literals, tunnel)
    check-everything.md      full per-layer health/inspection catalog
    scripts-and-environment.md  engine env overrides, config resolution,
                             script defaults
    files-installed.md       what the kit installs (.deb / prefix layout,
                             unit templates) + what a checkout contains
    file-locations.md        where the account's files live on the host:
                             conf, allowlist, pins, lock, proxy env
                             file, temp leftovers — modes, lifecycle,
                             backup/cleanup
    threat-model.md          assets, boundaries, threats, accepted risks
  troubleshooting.md         symptom index (ONLY entry point)
  troubleshooting/           one page per issue:
    which-check.md               which doctor/check command answers which
                                 question (four commands, four layers)
    pasta-apparmor.md            kill network process: permission denied
                                 (check whether the amendment is needed)
    session-tangles.md           pause process / migrate / degraded session
    proxied-or-direct.md         403 vs hang vs instant refusal
    cannot-reach-host-service.md container can't reach a service on
                                 the host / localhost (pasta hairpin)
    netns-inspection.md          shared netns inspection; root-run leak
    gateway-logs.md              Squid access.log / cache.log / denied
    denied-log-cap.md            denied misses older denials (log read cap)
    verify-timer-signals.md      verified / FAILED / drift lines
    network-not-found.md         unable to find network ... network not found
    after-a-reboot.md            network looks fine after a reboot but
                                 workloads are unprotected (no policy)
    revocation-name-gone.md      revoking a rule whose name no longer resolves (manual recovery)
    torn-conf-pair.md            a profile directory is missing proxy.allowlist or profile.conf (torn conf pair)
    long-request-15m.md          a long request dies at exactly 15m00 (squid read_timeout)
    concurrent-commands.md       another egresslock command is running (account lock)
    disk-full.md                 No space left on device / named write failures
```

Component-local docs stay beside their component (`apparmor/README.md`,
`packaging/README.md`, `gateway/`). The root [README](../README.md) is
the front door: Quick start guides, Recipes, Reference, and the
troubleshooting entrance.
