#!/usr/bin/env bash
#
# tests/test-docs.sh — public docs ship-gate (EGL-163): every relative
# link in the shipped markdown set must resolve to an existing file.
# Broken links are a ship gate, so this runs in the default battery
# (`test-*.sh` glob) and via `tests/run.sh --harness docs`.
#
# Scope (EGL-163-D2, first cut): exactly the markdown the public snapshot
# stages — README.md, SECURITY.md, CHANGELOG.md, packaging/README.md,
# apparmor/README.md, docs/** and examples/**. The ticket flow and board
# live outside the shipped set (not staged, not link-checked), and the
# excluded correspondence text files are not markdown (do not widen).
# A link is an inline `](target)` or reference definition `]: target`
# whose target is RELATIVE — no scheme, leading `/`, or bare `#anchor`;
# `.md` and non-md targets both. Validation is file existence with
# `#fragment` stripped (no heading parsing); a lexically normalized
# target outside `$TREE_ROOT` FAILs. Fenced or 4-space/tab-indented text
# is literal and never swept.
# The self-test runs the extractor on a synthetic tree, including the
# EGL-160 trailing-`)` defect (`sed 's/](//'` made every check fail); the
# `[^)]*` capture cannot stick a `)` to a target.
# Sourcing tests/lib.sh reuses the shared counters/check/skip/tree-tag
# boilerplate (EGL-163-D3); its mock env is inert here. Run:
#   bash tests/test-docs.sh   (or tests/run.sh --harness docs)

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
# EGL-352: capture this harness process's own fd 2; the tail assert below
# fails a green run that wrote to it (docs counts through docs_fail).
harness_stderr_guard_init

docs_root="$TREE_ROOT"   # scan root: the repo root (cwd-independent)
# EGL-746-D3: a deployed-tree leg names its tree in every FAIL, so a red
# says which artifact is broken. Empty for the checkout sweep (the
# self-test pins the original FAIL wording byte-for-byte).
docs_ctx=""

# Link regexes live in variables: unquoted in [[ =~ ]] is a syntax error;
# quoted would match literally.
docs_re_inline='\]\(([^)]*)\)'
docs_re_refdef='^[[:space:]]*\[[^]]+\]:[[:space:]]*([^[:space:]]+)'
docs_re_scheme='^[A-Za-z][A-Za-z0-9+.-]*:'

# --- link validation ----------------------------------------------------
docs_norm=""
# docs_normalize <absolute-path>: lexical collapse of `.` and `seg/..`
# (an above-`/` pop cannot leave the `out=("")` sentinel; docs_norm stays
# empty). Containment is the caller's prefix test against docs_root — no
# realpath, no symlink following; existence is checked afterwards.
docs_normalize() {
    local seg
    local -a segs=() out=("")
    local IFS='/'
    read -ra segs <<< "$1"
    for seg in "${segs[@]}"; do
        case "$seg" in
            ""|".") ;;
            "..")
                if (( ${#out[@]} > 1 )); then
                    out=("${out[@]:0:${#out[@]}-1}")
                fi
                ;;
            *) out+=("$seg") ;;
        esac
    done
    docs_norm="$(IFS=/; echo "${out[*]}")"
}

docs_pass=0
docs_fail=0

# docs_check_target <source-file> <raw-target> — validate one occurrence.
# A broken target prints one FAIL naming the source and original target;
# the sweep continues. Out-of-cut shapes (empty, bare anchor, absolute
# `/…`, scheme'd) skip, not FAIL (D2).
docs_check_target() {
    local f="$1" t="$2" t2 dir
    t="${t#"${t%%[![:space:]]*}"}"    # ltrim (an inline capture may hold spaces)
    t="${t%"${t##*[![:space:]]}"}"    # rtrim
    if [[ "$t" == \<* && "$t" == *\> ]]; then t="${t#<}"; t="${t%>}"; fi
    if [[ -z "$t" || "$t" == \#* || "$t" == /* ]]; then return; fi
    if [[ "$t" =~ $docs_re_scheme ]]; then return; fi
    t2="${t%%#*}"                     # fragment stripped; file existence only
    [[ -z "$t2" ]] && return
    dir="${f%/*}"; [[ "$dir" == "$f" ]] && dir="."
    docs_normalize "$docs_root/$dir/$t2"
    # Containment bar: inside-or-equal the scan root only (`"$docs_root"/*`,
    # never a bare prefix); empty docs_norm is outside. The D2 FAIL wording
    # covers both escape shapes.
    if [[ -z "$docs_norm" || ( "$docs_norm" != "$docs_root" && "$docs_norm" != "$docs_root"/* ) ]]; then
        docs_fail=$(( docs_fail + 1 ))
        echo "FAIL: ${docs_ctx:+$docs_ctx: }$f: relative link '$t' resolves outside the repository root"
    elif [[ ! -e "$docs_norm" ]]; then
        docs_fail=$(( docs_fail + 1 ))
        echo "FAIL: ${docs_ctx:+$docs_ctx: }$f: relative link '$t' does not resolve (want $docs_norm)"
    else
        docs_pass=$(( docs_pass + 1 ))
    fi
}

# docs_sweep <file>... — paths relative to docs_root. Resolved
# occurrences increment docs_pass; broken ones print FAIL and increment
# docs_fail. Call directly (counters live); under command substitution the
# counters are lost, so the self-test asserts on captured output.
docs_sweep() {
    local f line rest t occ
    local infence
    for f in "$@"; do
        [[ -f "$docs_root/$f" ]] || continue
        infence=0
        while IFS= read -r line || [[ -n "$line" ]]; do
            case "$line" in
                '```'*|'~~~'*|'    '*|'	'*)
                    # fence boundary or literal (code-block) line: never a link
                    case "$line" in '```'*|'~~~'*) infence=$(( 1 - infence ));; esac
                    continue
                    ;;
            esac
            (( infence )) && continue
            rest="$line"
            while [[ "$rest" =~ $docs_re_inline ]]; do
                occ="${BASH_REMATCH[0]}"
                t="${BASH_REMATCH[1]}"
                rest="${rest#*"$occ"}"
                docs_check_target "$f" "$t"
            done
            if [[ "$line" =~ $docs_re_refdef ]]; then
                docs_check_target "$f" "${BASH_REMATCH[1]}"
            fi
        done < "$docs_root/$f"
    done
}

# EGL-517: runnable docs examples are paste-inert. A bare `<...>` on a
# command line in an `sh` fence, or in a command-shaped inline span, is a
# shell input redirect (its `>` also redirects the next word). Single- and
# double-quoted text is one literal word and is stripped first. Comments,
# non-`sh` fences, W6 prose identities, and non-command spans stay out of
# scope (D2); examples/**, packaging/README.md and CHANGELOG.md are the
# recorded out-of-scope residual.
docs_paste_bad=0
docs_paste_checked=0
# A command line may carry env assignments and an absolute path prefix
# (`EGRESSLOCK_DENIED_MAX_BYTES=0 egresslock …`,
# `/opt/egresslock/egresslock teardown …`) — R-EGL-517-5 F12.
docs_paste_cmd_re='^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+)*((/[^[:space:]]+/)?(sudo|podman|systemctl|journalctl|loginctl|userdel|adduser|dpkg|nft|conntrack|mv|rm|grep|sed|tr|getent|cut|echo|printf|egresslock-setup|egresslock))[[:space:]]'

docs_paste_check() { # <file> <lineno> <text>
    local s
    # Single-quoted text is one literal word. Double quotes do NOT protect
    # the inside of a command substitution: `"$(egresslock network
    # <profile>)"` re-parses `<profile>` as a redirect in the subshell
    # (R-EGL-517-5 F12), so check `$(...)` bodies before stripping quotes.
    s="$(sed -E "s/'[^']*'//g" <<<"$3")"
    docs_paste_checked=$(( docs_paste_checked + 1 ))
    if [[ "$s" =~ \$\([^\)]*\< ]]; then
        docs_paste_bad=$(( docs_paste_bad + 1 ))
        echo "FAIL: $1:$2: command line carries an unquoted '<': $3"
        return
    fi
    s="$(sed -E "s/\"[^\"]*\"//g" <<<"$s")"
    if [[ "$s" == *'<'* ]]; then
        docs_paste_bad=$(( docs_paste_bad + 1 ))
        echo "FAIL: $1:$2: command line carries an unquoted '<': $3"
    fi
}

docs_paste_sweep() { # <file>...
    local f line fence_line infence tag n bt rest span
    local span_active span_acc span_line
    bt='`'
    for f in "$@"; do
        [[ -f "$docs_root/$f" ]] || continue
        infence=0; tag=""; n=0
        span_active=0; span_acc=""; span_line=0
        while IFS= read -r line || [[ -n "$line" ]]; do
            n=$(( n + 1 ))
            if (( span_active )); then
                if [[ "$line" == *"$bt"* ]]; then
                    span_acc+=$'\n'"${line%%"$bt"*}"
                    if [[ "$span_acc" =~ $docs_paste_cmd_re ]]; then
                        docs_paste_check "$f" "$span_line" "$span_acc"
                    fi
                    span_active=0; span_acc=""
                    line="${line#*"$bt"}"
                else
                    span_acc+=$'\n'"$line"
                    continue
                fi
            fi
            # R-EGL-517-5 F12: a fence indented inside a list item is still
            # a fence (the old column-0 match scanned it as prose).
            fence_line="${line#"${line%%[![:space:]]*}"}"
            if [[ "$fence_line" == '```'* || "$fence_line" == '~~~'* ]]; then
                if (( infence )); then
                    infence=0; tag=""
                else
                    infence=1; tag="${fence_line:3}"; tag="${tag%% *}"
                fi
                continue
            fi
            if (( infence )); then
                [[ "$tag" == sh || "$tag" == bash ]] || continue
                [[ "$line" =~ ^[[:space:]]*# ]] && continue
                [[ -z "${line//[[:space:]]/}" ]] && continue
                docs_paste_check "$f" "$n" "$line"
            else
                rest="$line"
                while [[ "$rest" == *"$bt"*"$bt"* ]]; do
                    rest="${rest#*"$bt"}"
                    span="${rest%%"$bt"*}"
                    rest="${rest#*"$bt"}"
                    if [[ "$span" =~ $docs_paste_cmd_re ]]; then
                        docs_paste_check "$f" "$n" "$span"
                    fi
                done
                if [[ "$rest" == *"$bt"* ]]; then
                    span_active=1; span_line="$n"; span_acc="${rest#*"$bt"}"
                fi
            fi
        done < "$docs_root/$f"
        if (( span_active )); then
            if [[ "$span_acc" =~ $docs_paste_cmd_re ]]; then
                docs_paste_check "$f" "$span_line" "$span_acc"
            fi
        fi
    done
}

# docs_require_nonempty — fail closed when the shipped-file list is empty
# (EGL-194 item 3): a failed `find` used to yield a vacuous green sweep.
# The FAIL line + increment is the signal; the final docs_fail check is rc 1.
docs_require_nonempty() {
    if (( ${#docs_files[@]} == 0 )); then
        docs_fail=$(( docs_fail + 1 ))
        echo "FAIL: docs ship-gate file list is empty (docs_root=$docs_root)"
        return 1
    fi
    return 0
}

# --- deployed-tree legs (EGL-746-D3) -----------------------------------
# The checkout sweep above proves the sources; these legs sweep the three
# trees an operator actually reads, staged through the real producers:
# the install-kit prefix, the .deb share tree (build-deb keep-stage), and
# the manual-install tarball (build-tarball extraction).
# docs_sweep_tree <label> <tree-root> [payload]: the same extractor over
# every regular `*.md` under the staged tree, with that tree as the
# containment bar. An empty file list is a FAIL (vacuity), never a vacuous
# green. `payload` restricts the walk to the manual-install tarball's
# documented operator-facing paths (root pages + the kit trees): a tarball
# built from a private checkout also carries non-payload material (the
# accepted EGL-483-D1 consequence re-affirmed by EGL-772-D5), which is not
# operator-facing and never appears in a public build.
docs_sweep_tree() {
    local label="$1" tree="$2" scope="${3:-all}" f
    local -a tree_files=()
    while IFS= read -r f; do
        tree_files+=("$f")
    done < <( cd "$tree" 2>/dev/null && {
        if [[ "$scope" == payload ]]; then
            find . -maxdepth 1 -type f -name '*.md' -printf '%P\n'
            find docs examples gateway apparmor systemd \
                -type f -name '*.md' -printf '%p\n' 2>/dev/null
        else
            find . -type f -name '*.md' -printf '%P\n' 2>/dev/null
        fi
    } | sort )
    if (( ${#tree_files[@]} == 0 )); then
        docs_fail=$(( docs_fail + 1 ))
        echo "FAIL: $label: deployed-tree file list is empty (tree=$tree)"
        return 1
    fi
    local root_saved="$docs_root" ctx_saved="$docs_ctx"
    docs_root="$tree"
    docs_ctx="$label"
    docs_sweep ${tree_files[@]+"${tree_files[@]}"}
    docs_root="$root_saved"
    docs_ctx="$ctx_saved"
    return 0
}

# docs_deploy_leg <label> <tree-root> <producer...>: run the producer and
# sweep its tree. A present-but-nonzero producer is a counted FAIL, never
# a skip (R3); the caller skips only when the producer file is absent.
docs_deploy_leg() {
    local label="$1" tree="$2" out rc
    shift 2
    out="$( "$@" 2>&1 )"; rc=$?
    if (( rc != 0 )); then
        docs_fail=$(( docs_fail + 1 ))
        echo "FAIL: $label: producer exited rc=$rc (expected 0): $out"
        return 1
    fi
    docs_sweep_tree "$label" "$tree"
}

# --- self-test (EGL-163-D2): synthetic tree; proves the EGL-160 defect
# class and out-of-cut skips before the real sweep. Asserts read captured
# output (the sweep runs in a command substitution; shared counters unused).
sd="$TESTROOT/docs-selftest"
mkdir -p "$sd/sub"
printf 'see [ok](real.md). trailing prose stays outside the target\n' > "$sd/page.md"
: > "$sd/real.md"
printf 'broken: [b](missing.md)\n' > "$sd/broken.md"
printf 'fenced:\n```sh\n[f](fence-only.md)\n```\n' > "$sd/fenced.md"
printf 'skips: [a](#anchor) [s](https://example.test/x.md) [u](/etc/hosts)\n' > "$sd/skips.md"
printf '[refdef]: missing-ref.md\nusage [refdef] only\n' > "$sd/ref.md"
printf 'escape: [e](../../../../../outside.md)\n' > "$sd/escape.md"
: > "$TESTROOT/outside.md"
printf 'climb: [c](../outside.md)\n' > "$sd/climb.md"

a_docs() { if [[ "$1" == pass ]]; then docs_pass=$((docs_pass+1)); else docs_fail=$((docs_fail+1)); echo "FAIL: $2"; fi; }

docs_root_saved="$docs_root"
docs_root="$sd"

st_out="$(docs_sweep page.md)"
if [[ -z "$st_out" ]]; then
    a_docs pass "self-test: [ok](real.md) resolves with trailing prose — no EGL-160 trailing-) defect"
else
    a_docs fail "self-test: [ok](real.md) did not resolve: $st_out"
fi
st_broken="$(docs_sweep broken.md)"
if printf '%s\n' "$st_broken" | grep -qF "FAIL: broken.md: relative link 'missing.md' does not resolve"; then
    a_docs pass "self-test: broken target flagged naming source + original target"
else
    a_docs fail "self-test: broken.md link not flagged: $st_broken"
fi
st_fence="$(docs_sweep fenced.md)"
if [[ -z "$st_fence" ]]; then
    a_docs pass "self-test: link-shaped text inside a code fence is not swept"
else
    a_docs fail "self-test: fence content swept as links: $st_fence"
fi
st_skips="$(docs_sweep skips.md)"
if [[ -z "$st_skips" ]]; then
    a_docs pass "self-test: bare anchor, scheme'd URL and absolute /… targets skipped"
else
    a_docs fail "self-test: out-of-cut targets not skipped: $st_skips"
fi
st_ref="$(docs_sweep ref.md)"
if printf '%s\n' "$st_ref" | grep -qF "FAIL: ref.md: relative link 'missing-ref.md' does not resolve"; then
    a_docs pass "self-test: reference definition target validated"
else
    a_docs fail "self-test: reference definition not validated: $st_ref"
fi
st_esc="$(docs_sweep escape.md)"
if printf '%s\n' "$st_esc" | grep -qF "FAIL: escape.md: relative link '../../../../../outside.md' resolves outside the repository root"; then
    a_docs pass "self-test: target escaping the repository root is a FAIL"
else
    a_docs fail "self-test: outside-root escape not flagged: $st_esc"
fi
st_climb="$(docs_sweep climb.md)"
if printf '%s\n' "$st_climb" | grep -qF "FAIL: climb.md: relative link '../outside.md' resolves outside the repository root"; then
    a_docs pass "self-test: target climbing out of TREE_ROOT to an existing file is a FAIL"
else
    a_docs fail "self-test: climb-out-of-TREE_ROOT escape not flagged: $st_climb"
fi

# EGL-194 item 3 self-test: an empty shipped-file list fails closed. Do
# not wrap the helper in $() — the subshell would drop the docs_fail
# increment; counters are restored after the observation either way.
docs_fail_saved=$docs_fail
docs_files=()
docs_require_nonempty >"$sd/empty.out" || true
if [[ "$docs_fail" -eq $((docs_fail_saved + 1)) ]] \
   && grep -qF "FAIL: docs ship-gate file list is empty" "$sd/empty.out"; then
    docs_fail=$docs_fail_saved
    a_docs pass "self-test: empty shipped-file list is fail-closed"
else
    docs_fail=$docs_fail_saved
    a_docs fail "self-test: empty shipped-file list did not fail-closed: $(cat "$sd/empty.out")"
fi
docs_root="$docs_root_saved"

# EGL-746-D3 self-tests: a present-but-nonzero producer books a counted
# FAIL (never a skip), and an empty staged tree is a vacuity FAIL.
docs_stub_producer() { echo "stub producer failed" >&2; return 3; }
docs_fail_saved=$docs_fail
docs_deploy_leg "self-test producer" "$sd" docs_stub_producer >"$sd/leg-producer.out" 2>&1 || true
if [[ "$docs_fail" -eq $((docs_fail_saved + 1)) ]] \
   && grep -qF "FAIL: self-test producer: producer exited rc=3 (expected 0): stub producer failed" "$sd/leg-producer.out"; then
    docs_fail=$docs_fail_saved
    a_docs pass "self-test: a present-but-nonzero producer leg is a FAIL, not a skip"
else
    docs_fail=$docs_fail_saved
    a_docs fail "self-test: producer-rc leg did not fail-closed: $(cat "$sd/leg-producer.out")"
fi

sd_empty="$TESTROOT/docs-empty-tree"; mkdir -p "$sd_empty"
docs_fail_saved=$docs_fail
docs_sweep_tree "self-test empty tree" "$sd_empty" >"$sd_empty/out" 2>&1 || true
if [[ "$docs_fail" -eq $((docs_fail_saved + 1)) ]] \
   && grep -qF "FAIL: self-test empty tree: deployed-tree file list is empty" "$sd_empty/out"; then
    docs_fail=$docs_fail_saved
    a_docs pass "self-test: an empty deployed-tree file list fails closed (vacuity)"
else
    docs_fail=$docs_fail_saved
    a_docs fail "self-test: empty deployed-tree list did not fail-closed: $(cat "$sd_empty/out")"
fi

# EGL-517 self-test: the paste oracle flags a bare `<...>` on an `sh`-fence
# command line and in a command-shaped inline span, and skips comments,
# quoted text, non-`sh` fences, and non-command spans. R-EGL-517-5 F12:
# an indented (list-item) fence is scanned too, and env-/path-prefixed
# command lines are recognized. Run directly (not in $()) so the counters
# survive; restore them after the observation.
sd_paste="$TESTROOT/docs-paste-selftest"
mkdir -p "$sd_paste"
cat > "$sd_paste/page.md" <<'EOF'
```sh
egresslock ensure <profile>
# comment: egresslock ensure <profile>
grep -n '#include <local/' /etc/apparmor.d/usr.bin.pasta
```
prose `egresslock ensure <profile>` and identity `egresslock-<profile>`.
```text
egresslock ensure <profile>
```
Wrapped `egresslock ensure
<profile>` stays flagged.

- Indented fences are fences too:

  ```sh
  /opt/egresslock/egresslock teardown <name>
  EGRESSLOCK_DENIED_MAX_BYTES=0 egresslock denied <profile>
  podman ps --filter network="$(egresslock network <profile>)" --format x
  ```

  ```text
  egresslock ensure <profile>
  ```
EOF
docs_paste_bad_saved=$docs_paste_bad
docs_paste_checked_saved=$docs_paste_checked
docs_root_saved2="$docs_root"
docs_root="$sd_paste"
docs_paste_sweep page.md >"$sd_paste/out"
docs_root="$docs_root_saved2"
if [[ "$docs_paste_bad" -eq 6 && "$docs_paste_checked" -eq 7 ]] \
   && grep -qF "page.md:2: command line carries an unquoted '<'" "$sd_paste/out" \
   && grep -qF "page.md:6: command line carries an unquoted '<'" "$sd_paste/out" \
   && grep -qF "page.md:10: command line carries an unquoted '<'" "$sd_paste/out" \
   && grep -qF "page.md:16: command line carries an unquoted '<'" "$sd_paste/out" \
   && grep -qF "page.md:17: command line carries an unquoted '<'" "$sd_paste/out" \
   && grep -qF "page.md:18: command line carries an unquoted '<'" "$sd_paste/out"; then
    a_docs pass "self-test: docs paste oracle flags fence + inline + wrapped + indented/env/path/substitution command placeholders, skips comments/quoted/prose"
else
    a_docs fail "self-test: docs paste oracle (bad=$docs_paste_bad checked=$docs_paste_checked): $(cat "$sd_paste/out")"
fi
docs_paste_bad=$docs_paste_bad_saved
docs_paste_checked=$docs_paste_checked_saved

# --- EGL-761: release-proof shipped docs --------------------------------
# The setup pages must stay true whichever release is current: no page
# asserts a source-only channel, no runnable `sh`/`bash` fence carries a
# release number, no 64-hex checksum literal lands in the tree, every
# artifact name matches the EGL-717 D1 matrix with placeholders or
# globs, and no page outside CHANGELOG.md says "this release". Scope is
# the checkout sweep's file list minus CHANGELOG.md (EGL-761-D8); the
# deployed trees are byte copies of these pages and keep the link
# contract. The patterns are structural (no count pins): a red on a
# legitimate page is a page-or-rule fix in DOC_RULES, never
# delete-to-green.
docs_release_re_version='(^|[^0-9.])v?[0-9]+\.[0-9]+\.[0-9]+([^0-9.]|$)'

# docs_release_artifact_ok <token>: a .deb name may spell version and
# arch only as <VERSION>/${VERSION}/* and amd64/arm64/<ARCH>/<arch>/
# ${ARCH}/*; a .tar.gz name only as <VERSION>/${VERSION}/*. A whole-`*`
# middle is the source-build clearing glob. Anything else is off-matrix.
docs_release_artifact_ok() {
    local b="${1##*/}" mid ver arch
    b="${b//\"/}"; b="${b//\'/}"
    case "$b" in
        egresslock_*.deb)
            mid="${b#egresslock_}"; mid="${mid%.deb}"
            case "$mid" in
                '*') return 0 ;;
                *_*)
                    ver="${mid%%_*}"; arch="${mid#*_}"
                    [[ "$arch" == *_* ]] && return 1
                    case "$ver" in
                        '<VERSION>'|'${VERSION}'|'*') ;;
                        *) return 1 ;;
                    esac
                    case "$arch" in
                        'amd64'|'arm64'|'<ARCH>'|'<arch>'|'${ARCH}'|'*') return 0 ;;
                        *) return 1 ;;
                    esac
                    ;;
                *) return 1 ;;
            esac
            ;;
        egresslock_*.tar.gz)
            mid="${b#egresslock_}"; mid="${mid%.tar.gz}"
            case "$mid" in
                '<VERSION>'|'${VERSION}'|'*') return 0 ;;
                *) return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

# docs_release_proof_sweep <file>...: paths relative to docs_root; a
# counted FAIL per finding, one docs_pass per swept file.
docs_release_proof_sweep() {
    local f line n tag fence_line infence tok hits
    for f in "$@"; do
        [[ -f "$docs_root/$f" ]] || continue
        # (a) source-only channel assertions — whole file.
        hits="$(grep -niE 'source only|no prebuilt release assets|ships as a source build' "$docs_root/$f" || true)"
        if [[ -n "$hits" ]]; then
            docs_fail=$(( docs_fail + 1 ))
            echo "FAIL: ${docs_ctx:+$docs_ctx: }$f: release-proof (a): source-only channel claim: ${hits%%$'\n'*}"
        fi
        # (b) release numbers inside runnable sh/bash fences only, so
        # SDLC-process §17's illustrative example output stays legal.
        infence=0; tag=""; n=0
        while IFS= read -r line || [[ -n "$line" ]]; do
            n=$(( n + 1 ))
            fence_line="${line#"${line%%[![:space:]]*}"}"
            if [[ "$fence_line" == '```'* || "$fence_line" == '~~~'* ]]; then
                if (( infence )); then infence=0; tag=""; else infence=1; tag="${fence_line:3}"; tag="${tag%% *}"; fi
                continue
            fi
            (( infence )) || continue
            [[ "$tag" == sh || "$tag" == bash ]] || continue
            if [[ "$line" =~ $docs_release_re_version ]]; then
                docs_fail=$(( docs_fail + 1 ))
                echo "FAIL: ${docs_ctx:+$docs_ctx: }$f: release-proof (b): release number in a runnable fence at line $n: $line"
            fi
        done < "$docs_root/$f"
        # (c) 64-hex checksum literals — whole file (the manifest does not
        # exist at freeze time, so no shipped page can carry its bytes).
        hits="$(grep -nE '[0-9a-fA-F]{64}' "$docs_root/$f" || true)"
        if [[ -n "$hits" ]]; then
            docs_fail=$(( docs_fail + 1 ))
            echo "FAIL: ${docs_ctx:+$docs_ctx: }$f: release-proof (c): 64-hex checksum literal: ${hits%%$'\n'*}"
        fi
        # (d) artifact names vs the EGL-717 D1 matrix — whole file. An
        # escaped grep pattern (`egresslock_.*_${ARCH}\.deb`) is not a
        # filename and is skipped.
        while IFS= read -r tok; do
            [[ -z "$tok" || "$tok" == *\\* ]] && continue
            if ! docs_release_artifact_ok "$tok"; then
                docs_fail=$(( docs_fail + 1 ))
                echo "FAIL: ${docs_ctx:+$docs_ctx: }$f: release-proof (d): artifact name off the published matrix: $tok"
            fi
        done < <(grep -oE 'egresslock[^[:space:]]*\.(deb|tar\.gz)' "$docs_root/$f" || true)
        # (e) "this release" on any page but the changelog.
        hits="$(grep -niE 'this release' "$docs_root/$f" || true)"
        if [[ -n "$hits" ]]; then
            docs_fail=$(( docs_fail + 1 ))
            echo "FAIL: ${docs_ctx:+$docs_ctx: }$f: release-proof (e): \"this release\" on an unscoped page: ${hits%%$'\n'*}"
        fi
        docs_pass=$(( docs_pass + 1 ))
    done
}

# Self-test: one mutation of a clean page per check must red, and the
# clean page must stay green (EGL-761-R2/R3 controls; no count pins).
sd_rp="$TESTROOT/docs-release-selftest"
rm -rf "$sd_rp"; mkdir -p "$sd_rp"
cat > "$sd_rp/clean.md" <<'EOF'
# Clean release-proof sample

Install from the release page: save `egresslock_<VERSION>_<ARCH>.deb`
and `SHA256SUMS` into one directory, then verify the manifest line for
your architecture.

```sh
# root — via sudo from your own prompt
ARCH="$(dpkg --print-architecture)"          # amd64 | arm64
egresslock ensure main                      # network 10.199.3.0/24
grep "egresslock_.*_${ARCH}\.deb" SHA256SUMS | sha256sum -c
sudo dpkg -i egresslock_*_"${ARCH}".deb
rm -f ./packaging/egresslock_*.deb
```

```text
version: 0.11.0+git20261108123456.a1b2c3d4e5f6
build-deb: built packaging/egresslock_<VERSION>_<ARCH>.deb
```

Tarball: `egresslock_<VERSION>.tar.gz`, unpacked with
`tar -xzf egresslock_*.tar.gz`.
EOF
cp "$sd_rp/clean.md" "$sd_rp/bad-a.md"; printf '%s\n' '`v0.99.0` ships as source only.' >> "$sd_rp/bad-a.md"
cp "$sd_rp/clean.md" "$sd_rp/bad-b.md"; printf '\n```sh\nVERSION=0.99.0\n```\n' >> "$sd_rp/bad-b.md"
cp "$sd_rp/clean.md" "$sd_rp/bad-c.md"; printf '\nChecksum: %s\n' '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' >> "$sd_rp/bad-c.md"
cp "$sd_rp/clean.md" "$sd_rp/bad-d.md"; printf '\n```sh\nsudo dpkg -i egresslock_<VERSION>_x86_64.deb\n```\n' >> "$sd_rp/bad-d.md"
cp "$sd_rp/clean.md" "$sd_rp/bad-e.md"; printf '\nRead this release before upgrading.\n' >> "$sd_rp/bad-e.md"

docs_root_saved3="$docs_root"
docs_root="$sd_rp"
docs_pass_saved=$docs_pass; docs_fail_saved=$docs_fail
docs_release_proof_sweep bad-a.md bad-b.md bad-c.md bad-d.md bad-e.md clean.md >"$sd_rp/out" 2>&1
docs_pass=$docs_pass_saved; docs_fail=$docs_fail_saved
docs_root="$docs_root_saved3"
rp_rc=0
for rp_case in a b c d e; do
    grep -qF "FAIL: bad-$rp_case.md: release-proof ($rp_case)" "$sd_rp/out" || rp_rc=1
done
grep -qF 'clean.md' "$sd_rp/out" && rp_rc=1
if (( rp_rc == 0 )); then
    a_docs pass "self-test: release-proof leg reddens each seeded case (a–e) and leaves the clean page green"
else
    a_docs fail "self-test: release-proof leg controls failed: $(tr '\n' '|' < "$sd_rp/out")"
fi

# --- the shipped set (EGL-163-D2 roots; sorted for stable FAIL order) ---
docs_files=()
while IFS= read -r f; do
    docs_files+=( "$f" )
done < <(
    cd "$docs_root" || exit 1
    find docs examples -name '*.md' 2>/dev/null | sort
    for f in README.md SECURITY.md CHANGELOG.md packaging/README.md apparmor/README.md; do
        [[ -f "$f" ]] && printf '%s\n' "$f"
    done
)
docs_sweep ${docs_files[@]+"${docs_files[@]}"}
docs_require_nonempty || true

# EGL-517: the docs paste oracle over docs/** (the runnable docs set). The
# out-of-scope residual — examples/**, packaging/README.md, CHANGELOG.md —
# is recorded on the ticket.
docs_paste_files=()
for f in ${docs_files[@]+"${docs_files[@]}"}; do
    [[ "$f" == docs/* ]] && docs_paste_files+=( "$f" )
done
docs_paste_sweep ${docs_paste_files[@]+"${docs_paste_files[@]}"}
docs_pass=$(( docs_pass + docs_paste_checked ))
docs_fail=$(( docs_fail + docs_paste_bad ))

# EGL-761: release-proof checks over the shipped instruction set (the
# checkout sweep's file list minus CHANGELOG.md, a version record whose
# heading is its scope).
docs_release_files=()
for f in ${docs_files[@]+"${docs_files[@]}"}; do
    [[ "$f" == CHANGELOG.md ]] && continue
    docs_release_files+=( "$f" )
done
if (( ${#docs_release_files[@]} == 0 )); then
    docs_fail=$(( docs_fail + 1 ))
    echo "FAIL: release-proof file list is empty (docs_root=$docs_root)"
else
    docs_release_proof_sweep "${docs_release_files[@]}"
fi

# --- EGL-746-D3: deployed-tree legs ------------------------------------
# The checkout sweep above proves the sources; these three legs run the
# real producers and sweep what they stage: the install-kit prefix, the
# .deb share tree (build-deb keep-stage), and the manual-install tarball
# (build-tarball extraction). Producer rc is asserted (nonzero = FAIL,
# never a skip); an absent packaging/ (extracted kit) is the one named
# skip. Each mutation leg proves its walk reads the stage: deleting a
# staged link target reddens exactly its linking pages.
docs_deploy="$TESTROOT/docs-deploy"
rm -rf "$docs_deploy"
mkdir -p "$docs_deploy/units" "$docs_deploy/wbin" "$docs_deploy/wsbin"

if [[ -f "$TREE_ROOT/install-kit.sh" ]]; then
    d_kit="$docs_deploy/kit"
    docs_deploy_leg "kit prefix" "$d_kit" \
        env PATH="$TESTROOT/bin:$PATH" \
            EGRESSLOCK_KIT_ALLOW_NON_ROOT=1 \
            EGRESSLOCK_UNIT_DIR="$docs_deploy/units" \
            EGRESSLOCK_PATH_BINDIR="$docs_deploy/wbin" \
            EGRESSLOCK_PATH_SBINDIR="$docs_deploy/wsbin" \
            EGRESSLOCK_UB_BIN="$docs_deploy/ub-bin" \
            EGRESSLOCK_DEB_LIBDIR="$docs_deploy/deb-lib" \
            EGRESSLOCK_BIN="${EGRESSLOCK_BIN:-}" \
            "$TREE_ROOT/install-kit.sh" --prefix "$d_kit"
else
    skip "install-kit absent" "test-docs kit-prefix leg — install-kit.sh is not on this tree"
fi

if [[ -f "$TREE_ROOT/packaging/build-deb.sh" ]]; then
    d_deb="$docs_deploy/deb"
    d_deb_rc=0
    docs_deploy_leg "deb share tree" "$d_deb" \
        env PATH="$TESTROOT/bin:$PATH" \
            EGRESSLOCK_BIN="${EGRESSLOCK_BIN:-}" \
            EGRESSLOCK_DEB_KEEP_STAGE="$d_deb" \
            EGRESSLOCK_DEB_OUT="$docs_deploy/egresslock.deb" \
            "$TREE_ROOT/packaging/build-deb.sh" || d_deb_rc=$?
    # R1 mutation: delete a staged target that docs/reference/policy-reference.md
    # links to; the walk must fail naming that page and target, with no
    # other target broken (proves it reads the stage, not the checkout).
    if (( d_deb_rc == 0 )); then
        d_mut="$docs_deploy/deb-mut"
        d_mut_out="$( env PATH="$TESTROOT/bin:$PATH" \
            EGRESSLOCK_BIN="${EGRESSLOCK_BIN:-}" \
            EGRESSLOCK_DEB_KEEP_STAGE="$d_mut" \
            EGRESSLOCK_DEB_OUT="$docs_deploy/mutation.deb" \
            "$TREE_ROOT/packaging/build-deb.sh" 2>&1 )"; d_mut_rc=$?
        d_mut_page="usr/share/egresslock/docs/reference/policy-reference.md"
        d_mut_target="../../examples/egl-base/README.md#build"
        if (( d_mut_rc != 0 )); then
            docs_fail=$(( docs_fail + 1 ))
            echo "FAIL: deb share tree mutation: producer exited rc=$d_mut_rc (expected 0): $d_mut_out"
        elif [[ ! -f "$d_mut/usr/share/egresslock/examples/egl-base/README.md" ]]; then
            docs_fail=$(( docs_fail + 1 ))
            echo "FAIL: deb share tree mutation: staged target absent before the delete"
        else
            rm -f "$d_mut/usr/share/egresslock/examples/egl-base/README.md"
            docs_pass_saved=$docs_pass; docs_fail_saved=$docs_fail
            docs_pass=0; docs_fail=0
            docs_sweep_tree "deb share tree" "$d_mut" >"$docs_deploy/mutation.out" 2>&1
            d_mut_n=$docs_fail
            docs_pass=$docs_pass_saved; docs_fail=$docs_fail_saved
            if (( d_mut_n > 0 )) \
               && [[ "$(grep -cF "FAIL: deb share tree: $d_mut_page: relative link '$d_mut_target' does not resolve" "$docs_deploy/mutation.out")" == 1 ]] \
               && [[ -z "$(grep '^FAIL:' "$docs_deploy/mutation.out" | grep -vF "examples/egl-base/README.md" || true)" ]]; then
                docs_pass=$(( docs_pass + 1 ))
            else
                docs_fail=$(( docs_fail + 1 ))
                echo "FAIL: deb mutation self-check: expected the named policy-reference.md FAIL for the deleted target (out: $(tr '\n' '|' < "$docs_deploy/mutation.out"))"
            fi
        fi
    fi
else
    skip "packaging-build-scripts absent" "test-docs deployed .deb leg — packaging/build-deb.sh is not on this tree (extracted kit)"
fi

if [[ -f "$TREE_ROOT/packaging/build-tarball.sh" ]]; then
    # A tarball built from a private checkout carries the private tree
    # (the accepted EGL-483-D1 consequence re-affirmed by EGL-772-D5), so
    # this leg's scratch (producer stage, extraction, mutation copy) goes
    # to the larger /var/tmp: the default /tmp tmpfs is small and the
    # extracted tree would otherwise crowd the rest of the battery.
    d_tar_root="$(mktemp -d /var/tmp/egresslock-docs-tar.XXXXXX)"
    d_tar="$d_tar_root/tarball"
    d_tar_log=""
    d_tar_rc=0
    d_tar_log="$( env PATH="$TESTROOT/bin:$PATH" \
        TMPDIR="$d_tar_root" \
        EGRESSLOCK_BIN="${EGRESSLOCK_BIN:-}" \
        EGRESSLOCK_TARBALL_OUT="$d_tar_root/egresslock.tar.gz" \
        "$TREE_ROOT/packaging/build-tarball.sh" 2>&1 )" || d_tar_rc=$?
    if (( d_tar_rc != 0 )); then
        docs_fail=$(( docs_fail + 1 ))
        echo "FAIL: tarball tree: producer exited rc=$d_tar_rc (expected 0): $d_tar_log"
    else
        rm -rf "$d_tar"
        mkdir -p "$d_tar"
        d_tar_x_rc=0
        tar -xzf "$d_tar_root/egresslock.tar.gz" -C "$d_tar" \
            2>"$docs_deploy/tarball-extract.err" || d_tar_x_rc=$?
        if (( d_tar_x_rc != 0 )); then
            docs_fail=$(( docs_fail + 1 ))
            echo "FAIL: tarball tree: extraction exited rc=$d_tar_x_rc (expected 0): $(cat "$docs_deploy/tarball-extract.err")"
        else
            docs_sweep_tree "tarball tree" "$d_tar/egresslock" payload
            # R1 mutation: delete the same staged target as the .deb leg;
            # the extracted-tree walk must redden exactly its linking
            # pages, proving it reads the tarball, not the checkout.
            d_tar_mut="$d_tar_root/tarball-mut"
            rm -rf "$d_tar_mut"
            cp -a "$d_tar/egresslock" "$d_tar_mut"
            d_tar_mut_page="docs/reference/policy-reference.md"
            d_tar_mut_target="../../examples/egl-base/README.md#build"
            if [[ ! -f "$d_tar_mut/examples/egl-base/README.md" ]]; then
                docs_fail=$(( docs_fail + 1 ))
                echo "FAIL: tarball tree mutation: staged target absent before the delete"
            else
                rm -f "$d_tar_mut/examples/egl-base/README.md"
                docs_pass_saved=$docs_pass; docs_fail_saved=$docs_fail
                docs_pass=0; docs_fail=0
                docs_sweep_tree "tarball tree" "$d_tar_mut" payload >"$docs_deploy/tarball-mutation.out" 2>&1
                d_tar_mut_n=$docs_fail
                docs_pass=$docs_pass_saved; docs_fail=$docs_fail_saved
                if (( d_tar_mut_n > 0 )) \
                   && [[ "$(grep -cF "FAIL: tarball tree: $d_tar_mut_page: relative link '$d_tar_mut_target' does not resolve" "$docs_deploy/tarball-mutation.out")" == 1 ]] \
                   && [[ -z "$(grep '^FAIL:' "$docs_deploy/tarball-mutation.out" | grep -vF "examples/egl-base/README.md" || true)" ]]; then
                    docs_pass=$(( docs_pass + 1 ))
                else
                    docs_fail=$(( docs_fail + 1 ))
                    echo "FAIL: tarball mutation self-check: expected the named policy-reference.md FAIL for the deleted target (out: $(tr '\n' '|' < "$docs_deploy/tarball-mutation.out"))"
                fi
            fi
        fi
    fi
    rm -rf "$d_tar_root"
else
    skip "packaging-build-scripts absent" "test-docs deployed tarball leg — packaging/build-tarball.sh is not on this tree (extracted kit)"
fi

# EGL-433-D9: the public refused-run claim must stay scoped to the
# implemented guarantees. A stale broad claim, or an unconditional
# "deny-all" description of the allowlist a failed --init-conf retains,
# is a ship-gate FAIL. The changelog is shipped; the operator map is not
# present in an extracted kit, so it is checked only when it exists.
d9_files=( "$docs_root/CHANGELOG.md" )
# The operator map is private maintainer material, absent from an extracted
# kit; locate it by basename so the check runs when the map exists and stays
# inert otherwise (no private path is named here).
while IFS= read -r d9f; do
    d9_files+=( "$d9f" )
done < <(find "$docs_root" -type f -name 'OPERATOR_STATE_MAP.md' \
    -not -path '*/.git/*' 2>/dev/null | sort)
d9_bad=0
for d9f in "${d9_files[@]}"; do
    [[ -f "$d9f" ]] || continue
    if grep -qF 'a refused run changes nothing' "$d9f"; then
        echo "FAIL: ${d9f#"$docs_root"/}: stale broad claim 'a refused run changes nothing'"
        d9_bad=$(( d9_bad + 1 ))
    fi
    if grep -qF 'leaves the deny-all allowlist in place' "$d9f" \
       || grep -qF 'it is the deny-all allowlist, reused on re-run' "$d9f"; then
        echo "FAIL: ${d9f#"$docs_root"/}: retained allowlist unconditionally called deny-all"
        d9_bad=$(( d9_bad + 1 ))
    fi
done
if (( d9_bad )); then
    docs_fail=$(( docs_fail + d9_bad ))
else
    docs_pass=$(( docs_pass + 1 ))
fi
# The shipped one-sentence D9 claim (line wrapping collapsed).
if [[ -f "$docs_root/CHANGELOG.md" ]]; then
    d9_flat="$(tr '\n' ' ' < "$docs_root/CHANGELOG.md" | tr -s ' ')"
    if [[ "$d9_flat" == *'Normal use is unchanged. A refused run never deletes or overwrites your files — except that a refused build can leave an empty keep-stage directory absent, and a failed `--init-conf` leaves the allowlist in place; inspect it before reuse.'* ]]; then
        docs_pass=$(( docs_pass + 1 ))
    else
        docs_fail=$(( docs_fail + 1 ))
        echo "FAIL: CHANGELOG.md: scoped D9 refused-run claim is missing"
    fi
fi

# EGL-714-F9/F16: the shipped changelog's top heading must satisfy
# standing publish gate 1 — the `~dev` marker is the artifact's maturity
# signal on the dev line, and a stabilize cut ships the bare base with an
# optional UTC date. A stale `~dev` heading must not pass once
# VERSION_BASE drops the marker.
if [[ -f "$docs_root/VERSION_BASE" ]]; then
    f9_base="$(tr -d '[:space:]' < "$docs_root/VERSION_BASE")"
    f9_heading="$(grep -m1 '^## ' "$docs_root/CHANGELOG.md" 2>/dev/null || true)"
    f9_heading="${f9_heading%$'\r'}"
    if [[ "$f9_base" == *'~dev'* ]]; then
        if [[ "$f9_heading" == "## $f9_base" ]]; then
            docs_pass=$(( docs_pass + 1 ))
        else
            docs_fail=$(( docs_fail + 1 ))
            echo "FAIL: CHANGELOG.md: top heading '$f9_heading' != '## $f9_base' (gate 1, dev line)"
        fi
    else
        f9_base_re="${f9_base//./\\.}"
        if [[ "$f9_heading" =~ ^##\ ${f9_base_re}( - [0-9]{4}-[0-9]{2}-[0-9]{2})?$ ]]; then
            docs_pass=$(( docs_pass + 1 ))
        else
            docs_fail=$(( docs_fail + 1 ))
            echo "FAIL: CHANGELOG.md: top heading '$f9_heading' is not '## $f9_base' or '## $f9_base - YYYY-MM-DD' (gate 1, stabilize cut)"
        fi
    fi
fi

# EGL-777-C18: the `~dev` marker belongs to the live dev heading (gate 1)
# only. Every other heading is a published release, and a release heading
# carrying the dev marker ships an identity no artifact ever has.
if [[ -f "$docs_root/CHANGELOG.md" ]]; then
    c18_bad="$(grep -n '^## ' "$docs_root/CHANGELOG.md" 2>/dev/null | tail -n +2 | grep '~dev' || true)"
    if [[ -n "$c18_bad" ]]; then
        docs_fail=$(( docs_fail + 1 ))
        echo "FAIL: CHANGELOG.md: stabilized heading carries the ~dev marker: $(printf '%s' "$c18_bad" | tr '\n' ';')"
    else
        docs_pass=$(( docs_pass + 1 ))
    fi
fi

# EGL-352: docs has no section register — the pure assert prints the one
# uncounted green PASS line; a leak adds one to docs_fail and its prefixed
# dump above carries the FAIL label.
harness_stderr_guard_assert
docs_guard_rc=$?
if (( docs_guard_rc != 0 )); then
    docs_fail=$((docs_fail + 1))
fi

echo "RESULTS (docs link resolution): $docs_pass passed, $docs_fail failed"
# EGL-558: the hand-rolled total also publishes the additive battery
# record (same tab schema as results_total) when run.sh asks for one.
battery_result_publish "$docs_pass" "$docs_fail"
echo "RESULTS TOTAL: $docs_pass passed, $docs_fail failed$(skip_summary) ($(tree_shape_tag))"
[[ "$docs_fail" -eq 0 ]]
