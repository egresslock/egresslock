#!/usr/bin/env bash
#
# lib-version.sh — the one version-string generator for the artifact
# producers (EGL-714-D7/F5). Sourced by packaging/build-deb.sh,
# packaging/build-tarball.sh, and install-kit.sh; it ships with the kit
# next to VERSION_BASE. Never duplicate these rules in a producer.
#
# Version grammar:
#   stable base   N.N.N       -> artifact version N.N.N (bare)
#   dev-line base N.N.N~dev   -> N.N.N~dev+git<stamp>.<commit>
#
# `~` is the Debian pre-release separator, so the bare dev base already
# sorts below the release (unlike the rejected `N.N.N-dev`, a Debian
# revision that sorts above it). Branch names keep the `-dev` spelling
# because `~` is illegal in git refnames — the one documented separator
# mismatch.
#
# The `+git` tail on a dev artifact is the dpkg ordering key: the UTC
# second-resolution stamp is monotonic across rebuilds and the short
# commit is identification only (EGL-27-D1). A stable artifact ships
# bare so operators see the clean released N.N.N.
#
# Only version_stamp's `date` boundary is not unit-tested; the EGL-27
# real-build assert exercises it through the producers.

# make_version <base> <stamp> <commit> — print the artifact version;
# rc 1 when any input is malformed (fail closed: callers must not build
# a versionless or mislabeled artifact).
make_version() {
    local base="${1-}" stamp="${2-}" commit="${3-}" dev=0

    if [[ "$base" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        dev=0
    elif [[ "$base" =~ ^[0-9]+\.[0-9]+\.[0-9]+~dev$ ]]; then
        dev=1
    else
        return 1
    fi
    [[ "$stamp" =~ ^[0-9]{14}$ ]] || return 1
    [[ "$commit" =~ ^([0-9a-f]{12}(-dirty)?|unknown(-dirty)?)$ ]] || return 1

    if (( dev )); then
        printf '%s+git%s.%s\n' "$base" "$stamp" "$commit"
    else
        printf '%s\n' "$base"
    fi
}

# version_stamp — print the single UTC second-resolution ordering key.
version_stamp() {
    date -u '+%Y%m%d%H%M%S'
}
