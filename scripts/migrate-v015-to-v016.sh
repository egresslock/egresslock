#!/usr/bin/env bash
#
# migrate-v015-to-v016.sh — one-shot, fail-closed migration of an
# account's flat v0.15 profile layout to the v0.16 per-profile layout.
#
# Run as the egresslock account, not root:
#   sudo -iu ACCOUNT -- /usr/share/egresslock/scripts/migrate-v015-to-v016.sh
# (prefix installs: /opt/egresslock/scripts/migrate-v015-to-v016.sh)
#
# What it does:
#   1. Serializes on the account engine lock and refuses root.
#   2. Probes the egresslock binary (v0.16+), validates and stages every
#      flat <profile>.conf profile before changing any live destination
#      (two-phase: any bad profile aborts with zero live changes).
#      Retired v0.15 `rule gateway-only` lines are accepted and dropped;
#      proxy allowlist whitespace/CRLF drift is normalized the same way
#      the v0.15 scanner stripped it, with full v0.16 proxy-entry syntax
#      validation and UTF-8 BOM refusal in phase 1.
#   3. Writes a durable 0600 migration manifest under
#      ~/.config/egresslock/.bak-v0.15/, emits
#      ~/.config/egresslock/profiles/<p>/{profile.conf,
#      proxy.allowlist,direct.allowlist}, migrates pins and
#      revoke-pending to ~/.local/state/egresslock/profiles/<p>/ (and
#      gateway-build.log to ~/.local/state/egresslock/), and archives
#      every old flat file (including orphan artifacts with no profile
#      conf) under .bak-v0.15/ with *.conf last (never rm).
#   4. Validates the result with `egresslock list` and per-profile
#      `allowlist` (proxy and --direct); validation failure exits 1 and
#      prints rollback instructions naming the intact backup.
#
# --rollback [--dry-run] [--allow-post-migration-changes] restores only
# the files recorded in the migration manifest, preserving migrated
# v0.16 profiles/state aside (never deleting unrelated v0.16 profiles).
#
# Exit codes: 0 migrated/nothing to migrate/rollback complete, 1
# fail-closed refusal / validation failure, 2 usage error.
set -euo pipefail
export LC_ALL=C
shopt -s nullglob
umask 077

# Test-harness seam matching the kit's Rust engine: only
# EGRESSLOCK_KIT_ALLOW_NON_ROOT=1 enables ARCMOCK_PASSWD_HOME for the
# account-home lookup; production ignores the override and asks getent.
mig_test_mode() { [[ "${EGRESSLOCK_KIT_ALLOW_NON_ROOT:-0}" == 1 ]]; }

stage_dir=""
cleanup_stage() {
    if [[ -n "$stage_dir" && -d "$stage_dir" && ! -L "$stage_dir" ]]; then
        rm -rf -- "$stage_dir"
    fi
}
trap cleanup_stage EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

fail_parse() { # <file> <line> <reason> [raw]
    local _f="$1" _n="$2" _reason="$3" _raw="${4-}"
    printf 'Error: %s:%s: %s\n' "$_f" "$_n" "$_reason" >&2
    if [[ -n "$_raw" ]]; then
        printf '  offending line: %s\n' "$_raw" >&2
    fi
    exit 1
}

# EGL-818 D1: Bash `read` silently drops NUL bytes, which could turn a
# v0.15-rejected line into a valid v0.16 grant. Refuse any NUL byte
# whole-file before parsing (fail closed).
refuse_nul_bytes() { # <src>
    local _src="$1" _bytes _nobytes
    _bytes="$(wc -c < "$_src")" || fail "cannot read '$_src' (fail closed)"
    _nobytes="$(tr -d '\000' < "$_src" | wc -c)" || fail "cannot read '$_src' (fail closed)"
    if (( _bytes != _nobytes )); then
        fail_parse "$_src" 0 "source file contains a NUL byte (fail closed)"
    fi
}

# EGL-811 D3: a regex-valid legacy profile name longer than 63 bytes is
# refused fail-closed with the canonical parenthetical plus a concrete
# teardown+rename path (pre-v0.16 flat names could be up to 250 bytes).
refuse_long_profile_name() { # <file> <line> <label> <name> [raw]
    local _f="$1" _n="$2" _label="$3" _name="$4" _raw="${5-}"
    printf 'Error: %s:%s: invalid profile %s '\''%s'\'' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '\''-'\'')\n' \
        "$_f" "$_n" "$_label" "$_name" >&2
    if [[ -n "$_raw" ]]; then
        printf '  offending line: %s\n' "$_raw" >&2
    fi
    printf 'Hint: v0.16 caps profile names at 63 characters; this legacy name is %s bytes: %s\n' \
        "${#_name}" "$_name" >&2
    printf '  1. tear down live objects for the old profile: egresslock teardown %s\n' "$_name" >&2
    printf '  2. rename the legacy flat files (%s.conf, %s-allowlist, and any %s.pins or %s.revoke-pending) and the '\''profile %s ...'\'' directive inside %s.conf to a 1-63-character name\n' \
        "$_name" "$_name" "$_name" "$_name" "$_name" "$_name" >&2
    printf '  3. re-run this migration script\n' >&2
    exit 1
}

trim() {
    local _s="$1"
    _s="${_s#"${_s%%[![:space:]]*}"}"
    _s="${_s%"${_s##*[![:space:]]}"}"
    printf '%s' "$_s"
}

dry_run=0
rollback=0
allow_post_migration_changes=0
if [[ $# -gt 0 ]]; then
    for _arg in "$@"; do
        case "$_arg" in
            -h|--help)
                printf 'usage: %s [--dry-run] [--rollback [--allow-post-migration-changes]]\n' "${0##*/}"
                printf '  --dry-run  validate and stage every profile without changing any files\n'
                printf '  --rollback restore the legacy v0.15 flat files recorded in .bak-v0.15/.migrate-manifest\n'
                printf '  --allow-post-migration-changes  with --rollback: permit rollback after reconciling newer policy/revocation state (still preserves it aside)\n'
                exit 0
                ;;
            --dry-run)
                dry_run=1
                ;;
            --rollback)
                rollback=1
                ;;
            --allow-post-migration-changes)
                allow_post_migration_changes=1
                ;;
            *)
                printf 'migrate: unknown argument: %s\n' "$_arg" >&2
                exit 2
                ;;
        esac
    done
fi
if (( allow_post_migration_changes && ! rollback )); then
    printf 'migrate: --allow-post-migration-changes requires --rollback\n' >&2
    exit 2
fi

uid="$(id -u)" || fail "cannot determine the effective uid (id -u failed); refusing to migrate (fail closed)"
[[ "$uid" =~ ^[0-9]+$ ]] || fail "unexpected effective uid '$uid' from id -u; refusing to migrate (fail closed)"
if [[ "$uid" == 0 ]]; then
    printf '%s\n' 'Error: run this script as the egresslock account, not root (use: sudo -iu ACCOUNT -- ...)' >&2
    exit 1
fi

account_home=""
if mig_test_mode; then
    if [[ -n "${ARCMOCK_PASSWD_MISSING:-}" ]]; then
        fail "cannot resolve the account home for uid $uid (getent passwd $uid returned nothing); refusing to migrate (fail closed)"
    fi
    if [[ -n "${ARCMOCK_PASSWD_HOME:-}" ]]; then
        account_home="$ARCMOCK_PASSWD_HOME"
    fi
fi
if [[ -z "$account_home" ]]; then
    passwd_line=""
    if ! passwd_line="$(getent passwd "$uid" 2>/dev/null)"; then
        passwd_line=""
    fi
    if [[ -z "$passwd_line" ]]; then
        fail "cannot resolve the account home for uid $uid (getent passwd $uid returned nothing); refusing to migrate (fail closed)"
    fi
    IFS=: read -r _ _ _ _ _ account_home _ <<<"$passwd_line"
    if [[ -z "${account_home:-}" ]]; then
        fail "cannot resolve the account home for uid $uid (passwd entry has no home directory); refusing to migrate (fail closed)"
    fi
fi

confdir="$account_home/.config/egresslock"
state_dir="$account_home/.local/state/egresslock"
bak_dir="$confdir/.bak-v0.15"
profiles_root="$confdir/profiles"
validating_marker="$confdir/.migrate-validating"
in_progress_marker="$confdir/.migrate-in-progress"
rollback_marker="$confdir/.rollback-in-progress"
manifest_path="$bak_dir/.migrate-manifest"

refuse_link_or_nondir() { # <path> <label>
    local _path="$1" _label="$2"
    if [[ -L "$_path" ]]; then
        fail "refusing the $_label '$_path': it is a symbolic link (fail closed)"
    fi
    if [[ -e "$_path" && ! -d "$_path" ]]; then
        fail "refusing the $_label '$_path': it exists but is not a directory (fail closed)"
    fi
}

ensure_private_dir() { # <path> <label> — create missing dirs 0700; existing must be real dirs
    local _path="$1" _label="$2"
    if [[ -L "$_path" ]]; then
        fail "refusing the $_label '$_path': it is a symbolic link (fail closed)"
    fi
    if [[ -e "$_path" ]]; then
        if [[ ! -d "$_path" ]]; then
            fail "refusing the $_label '$_path': it exists but is not a directory (fail closed)"
        fi
        return 0
    fi
    mkdir -m 0700 -- "$_path" || fail "cannot create the $_label '$_path' (fail closed)"
    chmod 0700 -- "$_path" || fail "cannot set mode 0700 on the $_label '$_path' (fail closed)"
}

check_required_tools() {
    if ! command -v flock >/dev/null 2>&1; then
        fail "required tool 'flock' was not found in PATH; install util-linux and re-run (fail closed)"
    fi
    if ! command -v sync >/dev/null 2>&1; then
        fail "required tool 'sync' was not found in PATH; install coreutils and re-run (fail closed)"
    fi
    if ! command -v sha256sum >/dev/null 2>&1; then
        fail "required tool 'sha256sum' was not found in PATH; install coreutils and re-run (fail closed)"
    fi
}

preflight_permissions() {
    if [[ ! -d "$account_home" || ! -x "$account_home" ]]; then
        fail "account home '$account_home' is not a searchable directory (check permissions); refusing (fail closed)"
    fi
    local _config="$account_home/.config"
    if [[ -e "$_config" || -L "$_config" ]]; then
        if [[ ! -d "$_config" || ! -x "$_config" ]]; then
            fail "parent config directory '$_config' is not a searchable directory (check permissions); refusing (fail closed)"
        fi
    fi
    if [[ -L "$confdir" ]]; then
        fail "refusing the config directory '$confdir': it is a symbolic link (fail closed)"
    fi
    if [[ -e "$confdir" ]]; then
        if [[ ! -d "$confdir" ]]; then
            fail "refusing the config directory '$confdir': it exists but is not a directory (fail closed)"
        fi
        if [[ ! -r "$confdir" || ! -x "$confdir" ]] || ! ls -A -- "$confdir" >/dev/null 2>&1; then
            fail "config directory '$confdir' is not readable and searchable (check permissions); refusing (fail closed)"
        fi
    fi
    if [[ -L "$profiles_root" ]]; then
        fail "destination '$profiles_root' is a symbolic link (fail closed)"
    fi
    if [[ -e "$profiles_root" ]]; then
        if [[ ! -d "$profiles_root" ]]; then
            fail "destination '$profiles_root' exists but is not a directory (fail closed)"
        fi
        if [[ ! -r "$profiles_root" || ! -x "$profiles_root" ]] || ! ls -A -- "$profiles_root" >/dev/null 2>&1; then
            fail "profiles directory '$profiles_root' is not readable and searchable (check permissions); refusing (fail closed)"
        fi
    fi
    if [[ -L "$bak_dir" ]]; then
        fail "backup path '$bak_dir' is a symbolic link (fail closed)"
    fi
    if [[ -e "$bak_dir" ]]; then
        if [[ ! -d "$bak_dir" ]]; then
            fail "backup path '$bak_dir' exists but is not a directory (fail closed)"
        fi
        if [[ ! -r "$bak_dir" || ! -x "$bak_dir" ]] || ! ls -A -- "$bak_dir" >/dev/null 2>&1; then
            fail "backup directory '$bak_dir' is not readable and searchable (check permissions); refusing (fail closed)"
        fi
    fi
}

refuse_unsafe_validating_marker() {
    if [[ -L "$validating_marker" || ( -e "$validating_marker" && ! -f "$validating_marker" ) ]]; then
        fail "refusing validation marker '$validating_marker': it is a symbolic link or not a regular file (fail closed)"
    fi
}

refuse_unsafe_in_progress_marker() {
    if [[ -L "$in_progress_marker" || ( -e "$in_progress_marker" && ! -f "$in_progress_marker" ) ]]; then
        fail "refusing in-progress marker '$in_progress_marker': it is a symbolic link or not a regular file (fail closed)"
    fi
}

refuse_unsafe_rollback_marker() {
    if [[ -L "$rollback_marker" || ( -e "$rollback_marker" && ! -f "$rollback_marker" ) ]]; then
        fail "refusing rollback marker '$rollback_marker': it is a symbolic link or not a regular file (fail closed)"
    fi
}

is_valid_archive_leaf() { # <leaf>
    local _leaf="$1"
    [[ -n "$_leaf" && "$_leaf" != "." && "$_leaf" != ".." && "$_leaf" != */* && "$_leaf" != *..* && "$_leaf" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]
}

sha256_file() { # <path> — prints the lowercase 64-hex digest
    local _out
    _out="$(sha256sum -- "$1")" || fail "cannot hash '$1' (fail closed)"
    printf '%s\n' "${_out%% *}"
}

sync_paths() { # <path>...
    if (( $# == 0 )); then
        return 0
    fi
    sync -- "$@" || fail "sync failed for '$1' (fail closed)"
}

atomic_copy_0600() { # <src> <dest>
    local _src="$1" _dest="$2" _dir _tmp
    _dir="$(dirname -- "$_dest")"
    _tmp="$_dest.migrate-tmp.$$"
    if [[ -e "$_tmp" || -L "$_tmp" ]]; then
        fail "temporary copy path '$_tmp' already exists; refusing to reuse it (fail closed)"
    fi
    cp -- "$_src" "$_tmp" || { rm -f -- "$_tmp"; fail "cannot copy '$_src' to '$_tmp' (fail closed)"; }
    chmod 0600 -- "$_tmp" || { rm -f -- "$_tmp"; fail "cannot set mode 0600 on '$_tmp' (fail closed)"; }
    sync_paths "$_tmp"
    if ! cmp -s -- "$_src" "$_tmp"; then
        rm -f -- "$_tmp"
        fail "copy verification failed for '$_src' -> '$_dest' (fail closed)"
    fi
    mv -f -- "$_tmp" "$_dest" || fail "cannot rename '$_tmp' to '$_dest' (fail closed)"
    sync_paths "$_dir"
}

atomic_write_0600() { # <dest> <content>
    local _dest="$1" _content="$2" _dir _tmp
    _dir="$(dirname -- "$_dest")"
    _tmp="$_dest.migrate-tmp.$$"
    if [[ -e "$_tmp" || -L "$_tmp" ]]; then
        fail "temporary write path '$_tmp' already exists; refusing to reuse it (fail closed)"
    fi
    ( umask 077; printf '%s' "$_content" > "$_tmp" ) || fail "cannot write '$_tmp' (fail closed)"
    chmod 0600 -- "$_tmp" || fail "cannot set mode 0600 on '$_tmp' (fail closed)"
    sync_paths "$_tmp"
    mv -f -- "$_tmp" "$_dest" || fail "cannot rename '$_tmp' to '$_dest' (fail closed)"
    sync_paths "$_dir"
}

take_engine_lock() {
    # Ensure the account state directory exists 0700 through
    # symlink-refusing components, then take the non-blocking engine lock.
    ensure_private_dir "$account_home/.local" "account state path"
    ensure_private_dir "$account_home/.local/state" "account state path"
    ensure_private_dir "$state_dir" "account state directory"
    lock_path="$state_dir/engine.lock"
    if [[ -L "$lock_path" ]]; then
        fail "refusing the account lock '$lock_path': it is a symbolic link (fail closed)"
    fi
    if [[ -e "$lock_path" && ! -f "$lock_path" ]]; then
        fail "refusing the account lock '$lock_path': it is not a regular file (fail closed)"
    fi
    exec 9>>"$lock_path" || fail "cannot open the account lock '$lock_path' (fail closed)"
    if ! flock -n 9; then
        fail "another egresslock command holds the account lock '$lock_path' (lock contention); wait for it to finish and re-run (fail closed)"
    fi
}

declare -a manifest_profiles=()
declare -a manifest_state_files=()
declare -a manifest_archive_files=()
declare -A manifest_sha=()

parse_manifest() { # <path> — strict fail-closed schema=1 parser
    local _m="$1"
    if [[ -L "$_m" || ! -f "$_m" ]]; then
        fail "migration manifest '$_m' is missing or not a regular file (fail closed)"
    fi
    refuse_nul_bytes "$_m"
    manifest_profiles=()
    manifest_state_files=()
    manifest_archive_files=()
    manifest_sha=()
    local -A _seen_profile=() _seen_state=() _seen_archive=() _seen_sha=()
    local _line _n=0 _schema_seen=0 _p _path _leaf _hex _kind _key _rest
    # shellcheck disable=SC2094
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        _n=$((_n + 1))
        case "$_line" in
            schema=1)
                if (( _schema_seen )); then
                    fail_parse "$_m" "$_n" "duplicate schema line in migration manifest (fail closed)"
                fi
                if (( _n != 1 )); then
                    fail_parse "$_m" "$_n" "schema=1 must be the first line in migration manifest (fail closed)"
                fi
                _schema_seen=1
                ;;
            profile=*)
                _p="${_line#profile=}"
                if [[ ! "$_p" =~ ^[a-z0-9][a-z0-9-]*$ ]] || (( ${#_p} > 63 )); then
                    fail_parse "$_m" "$_n" "invalid profile name '$_p' in migration manifest (fail closed)"
                fi
                if [[ "$_p" == all || "$_p" == v6deny ]]; then
                    fail_parse "$_m" "$_n" "profile name '$_p' in migration manifest is reserved (fail closed)"
                fi
                if [[ -n "${_seen_profile[$_p]:-}" ]]; then
                    fail_parse "$_m" "$_n" "duplicate profile '$_p' in migration manifest (fail closed)"
                fi
                _seen_profile["$_p"]=1
                manifest_profiles+=("$_p")
                ;;
            state_file=*)
                _path="${_line#state_file=}"
                if [[ ! "$_path" =~ ^profiles/[a-z0-9][a-z0-9-]*/(pins|revoke-pending)$ && ! "$_path" =~ ^gateway-build\.log$ ]]; then
                    fail_parse "$_m" "$_n" "invalid state_file '$_path' in migration manifest (fail closed)"
                fi
                if [[ -n "${_seen_state[$_path]:-}" ]]; then
                    fail_parse "$_m" "$_n" "duplicate state_file '$_path' in migration manifest (fail closed)"
                fi
                _seen_state["$_path"]=1
                manifest_state_files+=("$_path")
                ;;
            archive_file=*)
                _leaf="${_line#archive_file=}"
                if ! is_valid_archive_leaf "$_leaf"; then
                    fail_parse "$_m" "$_n" "invalid archive_file '$_leaf' in migration manifest (fail closed)"
                fi
                if [[ -n "${_seen_archive[$_leaf]:-}" ]]; then
                    fail_parse "$_m" "$_n" "duplicate archive_file '$_leaf' in migration manifest (fail closed)"
                fi
                _seen_archive["$_leaf"]=1
                manifest_archive_files+=("$_leaf")
                ;;
            migrated_sha256=*)
                _rest="${_line#migrated_sha256=}"
                if [[ ! "$_rest" =~ ^([0-9a-f]{64})\ (conf|state):(.+)$ ]]; then
                    fail_parse "$_m" "$_n" "invalid migrated_sha256 record in migration manifest (fail closed)"
                fi
                _hex="${BASH_REMATCH[1]}"
                _kind="${BASH_REMATCH[2]}"
                _path="${BASH_REMATCH[3]}"
                if [[ "$_kind" == conf ]]; then
                    if [[ ! "$_path" =~ ^profiles/[a-z0-9][a-z0-9-]*/(profile\.conf|proxy\.allowlist|direct\.allowlist)$ ]]; then
                        fail_parse "$_m" "$_n" "invalid migrated_sha256 conf path '$_path' in migration manifest (fail closed)"
                    fi
                else
                    if [[ ! "$_path" =~ ^profiles/[a-z0-9][a-z0-9-]*/(pins|revoke-pending)$ && ! "$_path" =~ ^gateway-build\.log$ ]]; then
                        fail_parse "$_m" "$_n" "invalid migrated_sha256 state path '$_path' in migration manifest (fail closed)"
                    fi
                fi
                _key="$_kind:$_path"
                if [[ -n "${_seen_sha[$_key]:-}" ]]; then
                    fail_parse "$_m" "$_n" "duplicate migrated_sha256 record '$_key' in migration manifest (fail closed)"
                fi
                _seen_sha["$_key"]=1
                manifest_sha["$_key"]="$_hex"
                ;;
            *)
                fail_parse "$_m" "$_n" "unrecognized migration manifest line (fail closed)"
                ;;
        esac
    done < "$_m"
    if (( _schema_seen == 0 )); then
        fail "migration manifest '$_m' is missing schema=1 (fail closed)"
    fi
    if (( ${#manifest_profiles[@]} == 0 )); then
        fail "migration manifest '$_m' lists no profiles (fail closed)"
    fi
    if (( ${#manifest_state_files[@]} > 0 )); then
        for _path in "${manifest_state_files[@]}"; do
            if [[ "$_path" =~ ^profiles/([a-z0-9][a-z0-9-]*)/(pins|revoke-pending)$ ]]; then
                _p="${BASH_REMATCH[1]}"
                if [[ -z "${_seen_profile[$_p]:-}" ]]; then
                    fail "migration manifest '$_m' has state_file '$_path' for unlisted profile '$_p' (fail closed)"
                fi
            fi
        done
    fi
    if (( ${#manifest_sha[@]} > 0 )); then
        for _key in "${!manifest_sha[@]}"; do
            _rest="${_key#*:}"
            if [[ "$_rest" =~ ^profiles/([a-z0-9][a-z0-9-]*)/ ]]; then
                _p="${BASH_REMATCH[1]}"
                if [[ -z "${_seen_profile[$_p]:-}" ]]; then
                    fail "migration manifest '$_m' has migrated_sha256 for unlisted profile '$_p' (fail closed)"
                fi
            fi
        done
    fi
}

rb_marker_stamp=""
rb_marker_manifest_sha=""
rb_marker_forward_interrupted=""
read_rollback_marker() { # populates rb_marker_stamp/rb_marker_manifest_sha/rb_marker_forward_interrupted, fail-closed
    local _m="$rollback_marker" _line _n=0 _schema_seen=0 _stamp="" _sha="" _fi=""
    refuse_nul_bytes "$_m"
    # shellcheck disable=SC2094
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        _n=$((_n + 1))
        case "$_line" in
            schema=1)
                if (( _schema_seen )); then
                    fail_parse "$_m" "$_n" "duplicate schema line in rollback marker (fail closed)"
                fi
                if (( _n != 1 )); then
                    fail_parse "$_m" "$_n" "schema=1 must be the first line in rollback marker (fail closed)"
                fi
                _schema_seen=1
                ;;
            stamp=*)
                _stamp="${_line#stamp=}"
                if [[ ! "$_stamp" =~ ^[0-9]{8}T[0-9]{6}Z\.[0-9]+$ ]]; then
                    fail_parse "$_m" "$_n" "invalid stamp '$_stamp' in rollback marker (fail closed)"
                fi
                if [[ -n "$rb_marker_stamp" ]]; then
                    fail_parse "$_m" "$_n" "duplicate stamp line in rollback marker (fail closed)"
                fi
                rb_marker_stamp="$_stamp"
                ;;
            manifest_sha256=*)
                _sha="${_line#manifest_sha256=}"
                if [[ ! "$_sha" =~ ^[0-9a-f]{64}$ ]]; then
                    fail_parse "$_m" "$_n" "invalid manifest_sha256 in rollback marker (fail closed)"
                fi
                if [[ -n "$rb_marker_manifest_sha" ]]; then
                    fail_parse "$_m" "$_n" "duplicate manifest_sha256 line in rollback marker (fail closed)"
                fi
                rb_marker_manifest_sha="$_sha"
                ;;
            forward_interrupted=*)
                _fi="${_line#forward_interrupted=}"
                if [[ "$_fi" != 0 && "$_fi" != 1 ]]; then
                    fail_parse "$_m" "$_n" "invalid forward_interrupted '$_fi' in rollback marker (expected 0 or 1; fail closed)"
                fi
                if [[ -n "$rb_marker_forward_interrupted" ]]; then
                    fail_parse "$_m" "$_n" "duplicate forward_interrupted line in rollback marker (fail closed)"
                fi
                rb_marker_forward_interrupted="$_fi"
                ;;
            *)
                fail_parse "$_m" "$_n" "unrecognized rollback marker line (fail closed)"
                ;;
        esac
    done < "$_m"
    if (( _schema_seen == 0 )); then
        fail "rollback marker '$_m' is missing schema=1 (fail closed)"
    fi
    if [[ -z "$rb_marker_stamp" || -z "$rb_marker_manifest_sha" ]]; then
        fail "rollback marker '$_m' is incomplete (fail closed)"
    fi
}

verify_backup_complete() {
    if [[ -L "$manifest_path" || ! -f "$manifest_path" ]]; then
        fail "incomplete backup: migration manifest '$manifest_path' is missing or not a regular file; refusing to declare success; run 'migrate-v015-to-v016.sh --rollback' to recover (fail closed)"
    fi
    parse_manifest "$manifest_path"
    local _leaf
    for _leaf in "${manifest_archive_files[@]}"; do
        if [[ -L "$bak_dir/$_leaf" || ! -f "$bak_dir/$_leaf" ]]; then
            fail "incomplete backup: archived file '$bak_dir/$_leaf' is missing or not a regular file (see '$manifest_path'); refusing to declare success; run 'migrate-v015-to-v016.sh --rollback' to recover (fail closed)"
        fi
        if [[ -e "$confdir/$_leaf" || -L "$confdir/$_leaf" ]]; then
            fail "incomplete archive: legacy file '$confdir/$_leaf' is still present alongside '$bak_dir/$_leaf' (see '$manifest_path'); refusing to declare success; run 'migrate-v015-to-v016.sh --rollback' to recover (fail closed)"
        fi
    done
}

run_rollback() {
    local _p _leaf _rel _src _dst _path _f _fpath _spdir _key _sha _entry _tmp
    local _fname _i _dir _stamp _conf_preserve _state_preserve
    local _state_preserve_created=0 _plan_state_preserve=0
    local _manifest_src="" _resuming=0 _cur_sha=""
    local -a _drift_paths=() _drift_reasons=()
    local -A _m_state_set=() _m_archive_set=()

    if [[ -L "$bak_dir" ]]; then
        fail "rollback: refusing backup path '$bak_dir': it is a symbolic link (fail closed)"
    fi
    if [[ -e "$bak_dir" && ! -d "$bak_dir" ]]; then
        fail "rollback: refusing backup path '$bak_dir': it is not a directory (fail closed)"
    fi
    refuse_unsafe_rollback_marker
    if [[ -f "$rollback_marker" ]]; then
        read_rollback_marker
        _resuming=1
        _stamp="$rb_marker_stamp"
        _conf_preserve="$confdir/.rollback-v0.16-$_stamp"
        _state_preserve="$state_dir/.rollback-v0.16-$_stamp"
        if [[ -L "$_conf_preserve" || ( -e "$_conf_preserve" && ! -d "$_conf_preserve" ) ]]; then
            fail "rollback: refusing preservation path '$_conf_preserve': it is a symbolic link or not a directory (fail closed)"
        fi
        if [[ -L "$_state_preserve" || ( -e "$_state_preserve" && ! -d "$_state_preserve" ) ]]; then
            fail "rollback: refusing preservation path '$_state_preserve': it is a symbolic link or not a directory (fail closed)"
        fi
        if [[ -L "$_conf_preserve/migrate-manifest" || ( -e "$_conf_preserve/migrate-manifest" && ! -f "$_conf_preserve/migrate-manifest" ) ]]; then
            fail "rollback: refusing preserved manifest '$_conf_preserve/migrate-manifest': it is a symbolic link or not a regular file (fail closed)"
        fi
    fi
    if [[ -L "$manifest_path" || ( -e "$manifest_path" && ! -f "$manifest_path" ) ]]; then
        fail "rollback requires the migration manifest '$manifest_path' (missing or not a regular file; fail closed)"
    fi
    if [[ -f "$manifest_path" ]]; then
        if (( _resuming )) && [[ -e "$_conf_preserve/migrate-manifest" || -L "$_conf_preserve/migrate-manifest" ]]; then
            fail "rollback: both '$manifest_path' and preserved manifest '$_conf_preserve/migrate-manifest' exist; refusing to guess which is authoritative (fail closed)"
        fi
        _manifest_src="$manifest_path"
    elif (( _resuming )) && [[ -f "$_conf_preserve/migrate-manifest" ]]; then
        _manifest_src="$_conf_preserve/migrate-manifest"
    else
        if [[ -d "$bak_dir" ]] && [[ -z "$(ls -A -- "$bak_dir" 2>/dev/null)" ]]; then
            fail "rollback: backup directory '$bak_dir' is empty and has no migration manifest (nothing to roll back; an empty backup from an interrupted pre-commit start can be removed with rmdir and the migration re-run; fail closed)"
        fi
        fail "rollback requires the migration manifest '$manifest_path' (missing or not a regular file; fail closed)"
    fi
    parse_manifest "$_manifest_src"
    if (( _resuming )); then
        _cur_sha="$(sha256_file "$_manifest_src")"
        if [[ "$_cur_sha" != "$rb_marker_manifest_sha" ]]; then
            fail "rollback: marker '$rollback_marker' does not match migration manifest '$_manifest_src' (fail closed)"
        fi
    fi
    refuse_unsafe_in_progress_marker
    refuse_unsafe_validating_marker

    local _interrupted_mode=0
    if [[ -f "$in_progress_marker" ]]; then
        _interrupted_mode=1
    fi
    if (( _resuming )) && [[ -n "$rb_marker_forward_interrupted" ]]; then
        # Resume uses the mode recorded when the rollback started: the crashed
        # rollback may have already removed .migrate-in-progress, so deriving
        # it from the live marker would misread a never-committed profile as a
        # post-migration policy deletion (F9).
        _interrupted_mode="$rb_marker_forward_interrupted"
    fi

    for _rel in "${manifest_state_files[@]}"; do
        _m_state_set["$_rel"]=1
    done
    for _leaf in "${manifest_archive_files[@]}"; do
        _m_archive_set["$_leaf"]=1
    done

    if [[ -L "$profiles_root" ]]; then
        fail "rollback: refusing destination '$profiles_root': it is a symbolic link (fail closed)"
    fi
    if [[ -e "$profiles_root" && ! -d "$profiles_root" ]]; then
        fail "rollback: refusing destination '$profiles_root': it exists but is not a directory (fail closed)"
    fi
    if [[ -L "$state_dir/profiles" ]]; then
        fail "rollback: refusing state path '$state_dir/profiles': it is a symbolic link (fail closed)"
    fi
    if [[ -e "$state_dir/profiles" && ! -d "$state_dir/profiles" ]]; then
        fail "rollback: refusing state path '$state_dir/profiles': it exists but is not a directory (fail closed)"
    fi

    for _p in "${manifest_profiles[@]}"; do
        _path="$profiles_root/$_p"
        if [[ -L "$_path" ]]; then
            fail "rollback: refusing profile path '$_path': it is a symbolic link (fail closed)"
        fi
        if [[ -e "$_path" && ! -d "$_path" ]]; then
            fail "rollback: refusing profile path '$_path': it is not a directory (fail closed)"
        fi
        _spdir="$state_dir/profiles/$_p"
        if [[ -L "$_spdir" ]]; then
            fail "rollback: refusing state path '$_spdir': it is a symbolic link (fail closed)"
        fi
        if [[ -e "$_spdir" && ! -d "$_spdir" ]]; then
            fail "rollback: refusing state path '$_spdir': it exists but is not a directory (fail closed)"
        fi
        for _f in pins revoke-pending; do
            _fpath="$_spdir/$_f"
            if [[ -L "$_fpath" ]]; then
                fail "rollback: refusing state file '$_fpath': it is a symbolic link (fail closed)"
            fi
            if [[ -e "$_fpath" && ! -f "$_fpath" ]]; then
                fail "rollback: refusing state file '$_fpath': it is not a regular file (fail closed)"
            fi
        done
        for _f in profile.conf proxy.allowlist direct.allowlist; do
            _fpath="$_path/$_f"
            if [[ -L "$_fpath" ]]; then
                fail "rollback: refusing policy file '$_fpath': it is a symbolic link (fail closed)"
            fi
        done
    done

    for _rel in "${manifest_state_files[@]}"; do
        _path="$state_dir/$_rel"
        if [[ -L "$_path" ]]; then
            fail "rollback: refusing state file '$_path': it is a symbolic link (fail closed)"
        fi
        if [[ -e "$_path" && ! -f "$_path" ]]; then
            fail "rollback: refusing state file '$_path': it is not a regular file (fail closed)"
        fi
    done

    for _leaf in "${manifest_archive_files[@]}"; do
        for _path in "$bak_dir/$_leaf" "$confdir/$_leaf"; do
            if [[ -L "$_path" ]]; then
                fail "rollback: refusing file '$_path': it is a symbolic link (fail closed)"
            fi
            if [[ -e "$_path" && ! -f "$_path" ]]; then
                fail "rollback: refusing file '$_path': it is not a regular file (fail closed)"
            fi
        done
        if [[ -f "$bak_dir/$_leaf" && -f "$confdir/$_leaf" ]]; then
            if ! cmp -s -- "$bak_dir/$_leaf" "$confdir/$_leaf"; then
                fail "rollback: refusing to clobber divergent flat file '$confdir/$_leaf' (differs from archived '$bak_dir/$_leaf'; fail closed)"
            fi
        fi
        if [[ ! -f "$bak_dir/$_leaf" && ! -f "$confdir/$_leaf" ]]; then
            fail "rollback: manifest archive file '$_leaf' is missing from both '$bak_dir/' and '$confdir/' (incomplete backup; fail closed)"
        fi
    done

    if (( dry_run != 1 )); then
        take_engine_lock
        # Re-read the manifest under the account lock so the authoritative
        # records for the gate and moves cannot race an account command.
        parse_manifest "$_manifest_src"
        if (( _resuming )); then
            _cur_sha="$(sha256_file "$_manifest_src")"
            if [[ "$_cur_sha" != "$rb_marker_manifest_sha" ]]; then
                fail "rollback: marker '$rollback_marker' does not match migration manifest '$_manifest_src' (fail closed)"
            fi
        fi
    fi

    # A forward crash after a profile move leaves that profile's committed
    # directory in profiles_root (or, on a resumed rollback, already moved
    # aside under _conf_preserve). State copying and archival run only after
    # every profile move, so any archived flat file still in the backup or
    # any migrated manifest state file in place proves every manifest
    # profile was committed before the interrupt. Only profiles with no
    # commit evidence use the interrupted-forward policy-drift exemption
    # (F9); committed profiles stay under the drift gate even while
    # .migrate-in-progress is present (F14).
    local _forward_past_profiles=0 _p_committed
    for _leaf in "${manifest_archive_files[@]}"; do
        if [[ -f "$bak_dir/$_leaf" && ! -L "$bak_dir/$_leaf" ]]; then
            _forward_past_profiles=1
            break
        fi
    done
    if (( ! _forward_past_profiles )); then
        for _rel in "${manifest_state_files[@]}"; do
            if [[ -f "$state_dir/$_rel" && ! -L "$state_dir/$_rel" ]]; then
                _forward_past_profiles=1
                break
            fi
        done
    fi

    # Post-migration drift: newer/modified revocation records and policy edits.
    for _p in "${manifest_profiles[@]}"; do
        _fpath="$state_dir/profiles/$_p/revoke-pending"
        if [[ -f "$_fpath" && -s "$_fpath" ]]; then
            _key="state:profiles/$_p/revoke-pending"
            if [[ -z "${manifest_sha[$_key]:-}" ]]; then
                _drift_paths+=("$_fpath")
                _drift_reasons+=("newer pending-revocation record not migrated by this run")
            else
                _sha="$(sha256_file "$_fpath")"
                if [[ "$_sha" != "${manifest_sha[$_key]}" ]]; then
                    _drift_paths+=("$_fpath")
                    _drift_reasons+=("modified pending-revocation record since migration")
                fi
            fi
        fi
        _p_committed=0
        if (( _interrupted_mode == 1 )); then
            if (( _forward_past_profiles )) \
               || [[ -d "$profiles_root/$_p" && ! -L "$profiles_root/$_p" ]]; then
                _p_committed=1
            elif (( _resuming )) \
               && [[ -d "$_conf_preserve/profiles/$_p" && ! -L "$_conf_preserve/profiles/$_p" ]]; then
                _p_committed=1
            fi
        fi
        if (( _interrupted_mode == 0 || _p_committed )); then
            for _f in profile.conf proxy.allowlist direct.allowlist; do
                _key="conf:profiles/$_p/$_f"
                if [[ -n "${manifest_sha[$_key]:-}" ]]; then
                    _fpath="$profiles_root/$_p/$_f"
                    if [[ ! -f "$_fpath" ]]; then
                        if (( _resuming )) && [[ -f "$_conf_preserve/profiles/$_p/$_f" && ! -L "$_conf_preserve/profiles/$_p/$_f" ]]; then
                            continue
                        fi
                        _drift_paths+=("$_fpath")
                        _drift_reasons+=("post-migration policy change (missing file)")
                    else
                        _sha="$(sha256_file "$_fpath")"
                        if [[ "$_sha" != "${manifest_sha[$_key]}" ]]; then
                            _drift_paths+=("$_fpath")
                            _drift_reasons+=("post-migration policy change")
                        fi
                    fi
                fi
            done
            if [[ -d "$profiles_root/$_p" ]]; then
                for _entry in "$profiles_root/$_p"/*; do
                    [[ -e "$_entry" || -L "$_entry" ]] || continue
                    _fname="${_entry##*/}"
                    case "$_fname" in
                        profile.conf|proxy.allowlist|direct.allowlist) ;;
                        *)
                            _drift_paths+=("$_entry")
                            _drift_reasons+=("post-migration profile addition")
                            ;;
                    esac
                done
            fi
        fi
    done

    if (( ${#_drift_paths[@]} > 0 )) && (( ! allow_post_migration_changes )); then
        printf 'Error: rollback refused because post-migration changes were detected (fail closed):\n' >&2
        for _i in "${!_drift_paths[@]}"; do
            printf '  %s: %s\n' "${_drift_paths[$_i]}" "${_drift_reasons[$_i]}" >&2
        done
        printf 'Rolling back to the pre-migration v0.15 files would restore permissions removed or edited after migration and separate newer revocation/policy state.\n' >&2
        printf "Reconcile those changes first (finish pending revocations or record policy removals to re-apply on v0.15), then re-run '%s --rollback --allow-post-migration-changes'; newer files will still be preserved aside, never deleted (fail closed).\n" "${0##*/}" >&2
        exit 1
    fi

    if (( ! _resuming )); then
        _stamp="$(date -u +%Y%m%dT%H%M%SZ)" || fail "rollback: cannot generate a preservation stamp (fail closed)"
        _stamp="${_stamp}.$$"
        _conf_preserve="$confdir/.rollback-v0.16-$_stamp"
        _state_preserve="$state_dir/.rollback-v0.16-$_stamp"
        if [[ -e "$_conf_preserve" || -L "$_conf_preserve" ]]; then
            fail "rollback: preservation path '$_conf_preserve' already exists (fail closed)"
        fi
        if [[ -e "$_state_preserve" || -L "$_state_preserve" ]]; then
            fail "rollback: preservation path '$_state_preserve' already exists (fail closed)"
        fi
    fi

    if (( dry_run == 1 )); then
        if (( _resuming )); then
            printf "migrate: rollback dry-run: resuming interrupted rollback from marker '%s'\n" "$rollback_marker"
        fi
        printf "migrate: rollback dry-run: would preserve migrated config files under '%s/'\n" "$_conf_preserve"
        for _p in "${manifest_profiles[@]}"; do
            _src="$profiles_root/$_p"
            if [[ -d "$_src" ]]; then
                printf "migrate: rollback dry-run: would move profile '%s' -> '%s/profiles/%s/'\n" "$_src" "$_conf_preserve" "$_p"
            fi
        done
        printf "migrate: rollback dry-run: would remove '%s' if empty\n" "$profiles_root"
        for _p in "${manifest_profiles[@]}"; do
            _spdir="$state_dir/profiles/$_p"
            for _f in pins revoke-pending; do
                _rel="profiles/$_p/$_f"
                _src="$_spdir/$_f"
                if [[ -e "$_src" || -L "$_src" ]]; then
                    if [[ -n "${_m_state_set[$_rel]:-}" ]] || [[ "$_f" == pins ]] || (( allow_post_migration_changes )); then
                        printf "migrate: rollback dry-run: would move state '%s' -> '%s/%s'\n" "$_src" "$_state_preserve" "$_rel"
                        _plan_state_preserve=1
                    fi
                fi
            done
            if [[ -d "$_spdir" ]]; then
                for _tmp in "$_spdir"/*.migrate-tmp.*; do
                    [[ -e "$_tmp" || -L "$_tmp" ]] || continue
                    printf "migrate: rollback dry-run: would remove stale temp file '%s'\n" "$_tmp"
                done
            fi
            printf "migrate: rollback dry-run: would remove '%s' if empty\n" "$_spdir"
        done
        if [[ -n "${_m_state_set[gateway-build.log]:-}" ]]; then
            _src="$state_dir/gateway-build.log"
            if [[ -e "$_src" || -L "$_src" ]]; then
                printf "migrate: rollback dry-run: would move state '%s' -> '%s/gateway-build.log'\n" "$_src" "$_state_preserve"
                _plan_state_preserve=1
            fi
        fi
        printf "migrate: rollback dry-run: would remove '%s' if empty\n" "$state_dir/profiles"
        for _leaf in "${manifest_archive_files[@]}"; do
            if [[ -f "$bak_dir/$_leaf" ]]; then
                printf "migrate: rollback dry-run: would restore '%s' -> '%s'\n" "$bak_dir/$_leaf" "$confdir/$_leaf"
            else
                printf "migrate: rollback dry-run: would keep already-restored '%s'\n" "$confdir/$_leaf"
            fi
        done
        if [[ "$_manifest_src" == "$manifest_path" ]]; then
            printf "migrate: rollback dry-run: would move manifest '%s' -> '%s/migrate-manifest'\n" "$manifest_path" "$_conf_preserve"
        else
            printf "migrate: rollback dry-run: manifest already preserved at '%s/migrate-manifest'\n" "$_conf_preserve"
        fi
        if [[ -e "$in_progress_marker" || -L "$in_progress_marker" ]]; then
            printf "migrate: rollback dry-run: would remove marker '%s'\n" "$in_progress_marker"
        fi
        if [[ -e "$validating_marker" || -L "$validating_marker" ]]; then
            printf "migrate: rollback dry-run: would remove marker '%s'\n" "$validating_marker"
        fi
        printf "migrate: rollback dry-run: would remove '%s' if empty\n" "$bak_dir"
        if (( _plan_state_preserve )) || [[ -d "$_state_preserve" && ! -L "$_state_preserve" ]]; then
            printf "migrate: rollback dry-run: would preserve migrated state under '%s/'\n" "$_state_preserve"
        fi
        printf 'migrate: rollback dry-run complete — no files were changed.\n'
        exit 0
    fi

    if (( ! _resuming )); then
        _cur_sha="$(sha256_file "$_manifest_src")"
        atomic_write_0600 "$rollback_marker" "$(printf 'schema=1\nstamp=%s\nmanifest_sha256=%s\nforward_interrupted=%s\n' "$_stamp" "$_cur_sha" "$_interrupted_mode")"
        sync_paths "$confdir"
    fi

    # 1. Move ONLY manifest-listed profile directories into the conf preserve dir.
    for _p in "${manifest_profiles[@]}"; do
        _src="$profiles_root/$_p"
        if [[ -d "$_src" ]]; then
            ensure_private_dir "$_conf_preserve" "rollback preservation directory"
            ensure_private_dir "$_conf_preserve/profiles" "rollback preservation profiles directory"
            _dst="$_conf_preserve/profiles/$_p"
            if [[ -e "$_dst" || -L "$_dst" ]]; then
                fail "rollback: preservation destination '$_dst' already exists (fail closed)"
            fi
            printf "migrate: rollback: preserving profile '%s' -> '%s/profiles/%s/'\n" "$_p" "$_conf_preserve" "$_p"
            mv -- "$_src" "$_dst" || fail "rollback: cannot move profile directory '$_src' (fail closed)"
        fi
    done
    if [[ -d "$profiles_root" && ! -L "$profiles_root" ]]; then
        rmdir -- "$profiles_root" 2>/dev/null || true
    fi

    # 2. Move ONLY manifest-listed profile state (and allowed post-migration state).
    for _p in "${manifest_profiles[@]}"; do
        _spdir="$state_dir/profiles/$_p"
        for _f in pins revoke-pending; do
            _rel="profiles/$_p/$_f"
            _src="$_spdir/$_f"
            if [[ -e "$_src" || -L "$_src" ]]; then
                if [[ -n "${_m_state_set[$_rel]:-}" ]] || [[ "$_f" == pins ]] || (( allow_post_migration_changes )); then
                    if (( _state_preserve_created == 0 )); then
                        ensure_private_dir "$_state_preserve" "rollback state preservation directory"
                        _state_preserve_created=1
                    fi
                    ensure_private_dir "$_state_preserve/profiles" "rollback state preservation profiles directory"
                    ensure_private_dir "$_state_preserve/profiles/$_p" "rollback state preservation profile directory"
                    _dst="$_state_preserve/$_rel"
                    if [[ -e "$_dst" || -L "$_dst" ]]; then
                        fail "rollback: preservation destination '$_dst' already exists (fail closed)"
                    fi
                    printf "migrate: rollback: preserving state '%s' -> '%s'\n" "$_src" "$_dst"
                    mv -- "$_src" "$_dst" || fail "rollback: cannot move state file '$_src' (fail closed)"
                fi
            fi
        done
        if [[ -d "$_spdir" ]]; then
            for _tmp in "$_spdir"/*.migrate-tmp.*; do
                [[ -e "$_tmp" || -L "$_tmp" ]] || continue
                rm -f -- "$_tmp" || fail "rollback: cannot remove stale temp file '$_tmp' (fail closed)"
            done
        fi
        if [[ -d "$_spdir" ]]; then
            rmdir -- "$_spdir" 2>/dev/null || true
        fi
    done
    if [[ -n "${_m_state_set[gateway-build.log]:-}" ]]; then
        _src="$state_dir/gateway-build.log"
        if [[ -e "$_src" || -L "$_src" ]]; then
            if (( _state_preserve_created == 0 )); then
                ensure_private_dir "$_state_preserve" "rollback state preservation directory"
                _state_preserve_created=1
            fi
            _dst="$_state_preserve/gateway-build.log"
            if [[ -e "$_dst" || -L "$_dst" ]]; then
                fail "rollback: preservation destination '$_dst' already exists (fail closed)"
            fi
            printf "migrate: rollback: preserving state '%s' -> '%s'\n" "$_src" "$_dst"
            mv -- "$_src" "$_dst" || fail "rollback: cannot move gateway build log '$_src' (fail closed)"
        fi
    fi
    if [[ -d "$state_dir/profiles" && ! -L "$state_dir/profiles" ]]; then
        rmdir -- "$state_dir/profiles" 2>/dev/null || true
    fi

    # 3. Restore every manifest-listed archived flat file.
    for _leaf in "${manifest_archive_files[@]}"; do
        if [[ -f "$bak_dir/$_leaf" ]]; then
            printf "migrate: rollback: restoring '%s' -> '%s'\n" "$bak_dir/$_leaf" "$confdir/$_leaf"
            mv -f -- "$bak_dir/$_leaf" "$confdir/$_leaf" || fail "rollback: cannot restore archived file '$bak_dir/$_leaf' (fail closed)"
        elif [[ -f "$confdir/$_leaf" ]]; then
            printf "migrate: rollback: keeping already-restored '%s'\n" "$confdir/$_leaf"
        else
            fail "rollback: archived file '$_leaf' is missing from both '$bak_dir/' and '$confdir/' (fail closed)"
        fi
    done

    # 4. Preserve/remove manifest and phase markers; remove only empty backup dir.
    ensure_private_dir "$_conf_preserve" "rollback preservation directory"
    _dst="$_conf_preserve/migrate-manifest"
    if [[ "$_manifest_src" != "$_dst" ]]; then
        if [[ -e "$_dst" || -L "$_dst" ]]; then
            fail "rollback: preservation destination '$_dst' already exists (fail closed)"
        fi
        mv -- "$_manifest_src" "$_dst" || fail "rollback: cannot preserve migration manifest '$_manifest_src' (fail closed)"
    fi
    if [[ -e "$in_progress_marker" || -L "$in_progress_marker" ]]; then
        rm -f -- "$in_progress_marker" || fail "rollback: cannot remove in-progress marker '$in_progress_marker' (fail closed)"
    fi
    if [[ -e "$validating_marker" || -L "$validating_marker" ]]; then
        rm -f -- "$validating_marker" || fail "rollback: cannot remove validation marker '$validating_marker' (fail closed)"
    fi
    if [[ -d "$bak_dir" && ! -L "$bak_dir" ]]; then
        if ! rmdir -- "$bak_dir" 2>/dev/null; then
            printf "migrate: warning: backup directory '%s' is not empty — leaving unexpected remaining contents in place\n" "$bak_dir" >&2
        fi
    fi

    local -a _sync_targets=()
    for _dir in "$confdir" "$profiles_root" "$state_dir" "$state_dir/profiles" \
                "$_conf_preserve" "$_conf_preserve/profiles" \
                "$_state_preserve" "$_state_preserve/profiles" "$bak_dir"; do
        if [[ -d "$_dir" && ! -L "$_dir" ]]; then
            _sync_targets+=("$_dir")
        fi
    done
    for _p in "${manifest_profiles[@]}"; do
        for _dir in "$_conf_preserve/profiles/$_p" "$_state_preserve/profiles/$_p"; do
            if [[ -d "$_dir" && ! -L "$_dir" ]]; then
                _sync_targets+=("$_dir")
            fi
        done
    done
    if (( ${#_sync_targets[@]} > 0 )); then
        sync_paths "${_sync_targets[@]}"
    fi
    rm -f -- "$rollback_marker" || fail "rollback: cannot remove rollback marker '$rollback_marker' (fail closed)"
    sync_paths "$confdir"

    printf "migrate: rollback: restored legacy v0.15 flat files into '%s/'\n" "$confdir"
    printf "migrate: rollback: preserved migrated v0.16 config under '%s/'\n" "$_conf_preserve"
    if (( _state_preserve_created )) || [[ -d "$_state_preserve" && ! -L "$_state_preserve" ]]; then
        printf "migrate: rollback: preserved migrated v0.16 state under '%s/'\n" "$_state_preserve"
    fi
    printf '%s\n' "migrate: rollback next steps: Step 4: fix the cause and re-run scripts/migrate-v015-to-v016.sh; Step 5: reconcile any preserved policy edits, install v0.15, and run 'egresslock verify all' and 'egresslock ensure all' as the account"
}

check_required_tools
preflight_permissions
if (( rollback )); then
    run_rollback
    exit 0
fi

if [[ "$dry_run" != 1 ]]; then
    take_engine_lock

    # Remove leftover private staging directories from an interrupted run:
    # holding the account lock proves no other migration owns them. Dotfile
    # garbage only; never user data.
    for _stale in "$confdir"/.migrate-stage.*; do
        if [[ -L "$_stale" || ( -e "$_stale" && ! -d "$_stale" ) ]]; then
            fail "stale staging path '$_stale' is a symbolic link or not a directory; remove it manually (fail closed)"
        fi
        if [[ -d "$_stale" ]]; then
            printf "migrate: removing stale staging directory '%s' from an interrupted run\n" "$_stale" >&2
            rm -rf -- "$_stale" || fail "cannot remove stale staging directory '$_stale' (fail closed)"
        fi
    done
fi

# --- shared helpers (hoisted so zero-conf validation resume can use them) --
declare -a names=()

refuse_unsafe_rollback_marker
if [[ -e "$rollback_marker" ]]; then
    printf 'Error: a previous --rollback was interrupted (marker '\''%s'\'' is present); refusing to migrate or report success. Re-run '\''migrate-v015-to-v016.sh --rollback'\'' as the account to finish restoring the legacy v0.15 files from '\''%s/'\'' (fail closed).\n' "$rollback_marker" "$bak_dir" >&2
    exit 1
fi
refuse_unsafe_in_progress_marker
if [[ -e "$in_progress_marker" ]]; then
    printf 'Error: a previous migration was interrupted during commit/archival (marker '\''%s'\'' is present); refusing to resume validation or report success. Run '\''migrate-v015-to-v016.sh --rollback'\'' as the account to restore the legacy files from '\''%s/'\'' (fail closed).\n' "$in_progress_marker" "$bak_dir" >&2
    exit 1
fi

read_validating_marker() { # populate names (one profile per line) fail-closed
    local _marker="$validating_marker" _marker_path="$validating_marker" _line _n=0
    names=()
    refuse_nul_bytes "$_marker"
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        _n=$((_n + 1))
        if [[ ! "$_line" =~ ^[a-z0-9][a-z0-9-]*$ ]] || (( ${#_line} > 63 )); then
            fail_parse "$_marker_path" "$_n" "invalid profile name '$_line' in validation marker (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')"
        fi
        if [[ "$_line" == all || "$_line" == v6deny ]]; then
            fail_parse "$_marker_path" "$_n" "profile name '$_line' in validation marker is reserved"
        fi
        names+=("$_line")
    done < "$_marker"
    if (( ${#names[@]} == 0 )); then
        fail "validation marker '$_marker' is empty; refusing to resume incomplete post-migration validation (fail closed)"
    fi
}

locate_engine() {
    if [[ -n "${EGRESSLOCK_BIN:-}" ]]; then
        printf '%s\n' "$EGRESSLOCK_BIN"
        return 0
    fi
    local _self_dir _parent _cand
    _self_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
    _parent="$(CDPATH='' cd -- "$_self_dir/.." && pwd)"
    for _cand in "$_parent/egresslock" "$_self_dir/egresslock"; do
        if [[ -f "$_cand" && -x "$_cand" ]]; then
            printf '%s\n' "$_cand"
            return 0
        fi
    done
    if command -v egresslock >/dev/null 2>&1; then
        command -v egresslock
        return 0
    fi
    return 1
}

# Installed kit/deb binaries print the multi-line VERSION stamp
# (version:/commit:/deployed:); dev/repo builds print a single line
# (VERSION_BASE or "dev"). Extract the single version: line when the
# stamp has that installed shape and fail closed on a missing, empty,
# or duplicated version: line.
parse_engine_version() { # <raw stamp> — prints the version or fails rc 1
    local _raw="$1" _line _value="" _count=0
    if [[ "$_raw" == *$'\n'* || "$_raw" == version:* ]]; then
        while IFS= read -r _line || [[ -n "$_line" ]]; do
            _line="${_line%$'\r'}"
            if [[ "$_line" == version:* ]]; then
                _count=$((_count + 1))
                _value="$(trim "${_line#version:}")"
            fi
        done <<<"$_raw"
        if (( _count != 1 )) || [[ -z "$_value" ]]; then
            return 1
        fi
        printf '%s\n' "$_value"
        return 0
    fi
    printf '%s\n' "$_raw"
}

probe_and_locate_engine() { # sets global engine
    engine="$(locate_engine || true)"
    if [[ -z "$engine" ]]; then
        fail "could not locate the egresslock binary (tried sibling, EGRESSLOCK_BIN, PATH); refusing to migrate before changing any file (fail closed)"
    fi
    local _engine_probe_rc=0 _engine_stamp="" _engine_version=""
    _engine_stamp="$(env -u EGRESSLOCK_BIN -- "$engine" --version 2>/dev/null)" || _engine_probe_rc=$?
    if (( _engine_probe_rc != 0 )) || [[ -z "$_engine_stamp" ]]; then
        fail "the egresslock binary '$engine' failed its --version probe (rc=$_engine_probe_rc); refusing to migrate before changing any file (fail closed)"
    fi
    if ! _engine_version="$(parse_engine_version "$_engine_stamp")"; then
        fail "the egresslock binary '$engine' returned an unrecognized --version stamp '$_engine_stamp'; refusing to migrate before changing any file (fail closed)"
    fi
    if [[ "$_engine_version" =~ ^([0-9]+)\.([0-9]+) ]]; then
        local _ev_major=$(( 10#${BASH_REMATCH[1]} ))
        local _ev_minor=$(( 10#${BASH_REMATCH[2]} ))
        if (( _ev_major == 0 && _ev_minor < 16 )); then
            fail "the egresslock binary '$engine' reports version '$_engine_version' (v0.16 or newer is required for the profiles/<name>/ layout); refusing to migrate before changing any file (fail closed)"
        fi
    elif [[ "$_engine_version" != "dev" ]]; then
        fail "the egresslock binary '$engine' returned an unrecognized --version stamp '$_engine_stamp'; refusing to migrate before changing any file (fail closed)"
    fi
}

rollback_failure() { # <what>
    local _what="$1" _migrated=""
    if (( ${#names[@]} > 0 )); then
        _migrated="${names[*]}"
    fi
    printf 'Error: post-migration validation failed (%s); rollback backup is intact at '\''%s/'\''\n' "$_what" "$bak_dir" >&2
    printf 'Rollback instructions: run '\''migrate-v015-to-v016.sh --rollback'\'' (preview with --dry-run) as the account to restore the migrated profile(s) (%s) and archived flat files from '\''%s/'\'' back into '\''%s/'\'' without touching unrelated v0.16 profiles/state — nothing was deleted (fail closed).\n' \
        "$_migrated" "$bak_dir" "$confdir" >&2
    exit 1
}

run_post_validation() {
    printf 'migrate: validating migrated account with egresslock...\n'
    local _vrc=0 _p=""
    env -u EGRESSLOCK_BIN -- "$engine" list || _vrc=$?
    if (( _vrc != 0 )); then
        rollback_failure "egresslock list exited $_vrc"
    fi
    for _p in "${names[@]}"; do
        _vrc=0
        env -u EGRESSLOCK_BIN -- "$engine" allowlist "$_p" || _vrc=$?
        if (( _vrc != 0 )); then
            rollback_failure "egresslock allowlist $_p exited $_vrc"
        fi
        _vrc=0
        env -u EGRESSLOCK_BIN -- "$engine" allowlist "$_p" --direct || _vrc=$?
        if (( _vrc != 0 )); then
            rollback_failure "egresslock allowlist $_p --direct exited $_vrc"
        fi
    done
}

# --- discover legacy flat profiles in LC_ALL=C basename order -------------
profile_names=()
for _conf in "$confdir"/*.conf; do
    [[ -e "$_conf" || -L "$_conf" ]] || continue
    if [[ -L "$_conf" ]]; then
        profile_names+=("${_conf##*/}")
        continue
    fi
    if [[ -d "$_conf" ]]; then
        continue
    fi
    profile_names+=("${_conf##*/}")
done

if (( ${#profile_names[@]} == 0 )); then
    if [[ -d "$confdir" ]]; then
        for _pending in "$confdir"/*.revoke-pending; do
            [[ -e "$_pending" || -L "$_pending" ]] || continue
            if [[ -L "$_pending" || ( -f "$_pending" && -s "$_pending" ) ]]; then
                fail "found legacy pending-revocation record '$_pending' but no legacy v0.15 *.conf profiles to migrate it with (fail closed)"
            fi
        done
    fi
    refuse_unsafe_validating_marker
    if [[ -f "$validating_marker" ]]; then
        if [[ "$dry_run" == 1 ]]; then
            fail "a previous migration committed files but did not finish post-migration validation (marker '$validating_marker' is still present); re-run without --dry-run to validate, or recover with 'migrate-v015-to-v016.sh --rollback' (backup at '$bak_dir/'; fail closed)"
        fi
        read_validating_marker
        verify_backup_complete
        probe_and_locate_engine
        printf 'migrate: resuming incomplete post-migration validation for profile(s): %s\n' "${names[*]}"
        run_post_validation
        rm -f -- "$validating_marker" || fail "cannot remove validation marker '$validating_marker' (fail closed)"
        sync_paths "$confdir"
        printf 'migrate: validated migrated profile(s): %s\n' "${names[*]}"
        if [[ -d "$bak_dir" && ! -L "$bak_dir" ]]; then
            printf "migrate: note: a backup from an earlier migration is present at '%s/'; remove it once the account is verified\n" "$bak_dir"
        fi
        printf '%s\n' "migrate: next steps: run 'egresslock doctor' and 'egresslock verify all' as the account"
        exit 0
    fi
    printf "migrate: no legacy v0.15 *.conf files found in '%s' — nothing to migrate\n" "$confdir"
    if [[ -d "$bak_dir" && ! -L "$bak_dir" ]]; then
        printf "migrate: note: a backup from an earlier migration is present at '%s/'; if the previous run failed validation, see the rollback section in docs/setup/migrate-v015-to-v016.md, and remove it once the account is verified\n" "$bak_dir"
    fi
    exit 0
fi

# --- preflight: source file kinds -----------------------------------------
refuse_unsafe_validating_marker
for _base in "${profile_names[@]}"; do
    _p="${_base%.conf}"
    _name_re='^[a-z0-9][a-z0-9-]*$'
    if [[ ! "$_p" =~ $_name_re ]]; then
        fail_parse "$confdir/$_base" 0 "invalid profile basename '$_p' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')"
    fi
    if (( ${#_p} > 63 )); then
        refuse_long_profile_name "$confdir/$_base" 0 "basename" "$_p"
    fi
    if [[ "$_p" == all || "$_p" == v6deny ]]; then
        fail_parse "$confdir/$_base" 0 "profile name '$_p' is reserved"
    fi
    _src_conf="$confdir/$_base"
    if [[ -L "$_src_conf" || ! -f "$_src_conf" ]]; then
        fail "source profile config '$_src_conf' is a symbolic link or not a regular file (fail closed)"
    fi
    _src_allow="$confdir/$_p-allowlist"
    if [[ -L "$_src_allow" ]]; then
        fail "source allowlist '$_src_allow' is a symbolic link (fail closed)"
    fi
    if [[ -e "$_src_allow" && ! -f "$_src_allow" ]]; then
        fail "source allowlist '$_src_allow' is not a regular file (fail closed)"
    fi
    for _opt in "$confdir/$_p.pins" "$confdir/$_p.revoke-pending"; do
        if [[ -L "$_opt" ]]; then
            fail "source file '$_opt' is a symbolic link (fail closed)"
        fi
        if [[ -e "$_opt" && ! -f "$_opt" ]]; then
            fail "source file '$_opt' is not a regular file (fail closed)"
        fi
    done
    names+=("$_p")
done
if [[ -e "$confdir/gateway-build.log" || -L "$confdir/gateway-build.log" ]]; then
    if [[ -L "$confdir/gateway-build.log" || ! -f "$confdir/gateway-build.log" ]]; then
        fail "source file '$confdir/gateway-build.log' is a symbolic link or not a regular file (fail closed)"
    fi
fi

# Orphan flat artifacts (no matching <p>.conf) are archived with the rest
# of the legacy flat files; a non-empty orphan pending record still fails
# closed (never silently buried).
declare -a orphan_files=()
declare -A migrated_name_set=()
for _p in "${names[@]}"; do
    migrated_name_set["$_p"]=1
done
for _entry in "$confdir"/*; do
    [[ -e "$_entry" || -L "$_entry" ]] || continue
    _leaf="${_entry##*/}"
    case "$_leaf" in
        *-allowlist)       _base="${_leaf%-allowlist}" ;;
        *.pins)            _base="${_leaf%.pins}" ;;
        *.revoke-pending)  _base="${_leaf%.revoke-pending}" ;;
        *)                 continue ;;
    esac
    [[ -n "$_base" ]] || continue
    if [[ -n "${migrated_name_set[$_base]:-}" ]]; then
        continue
    fi
    if [[ -L "$_entry" || ! -f "$_entry" ]]; then
        fail "orphan legacy artifact '$_entry' is a symbolic link or not a regular file (fail closed)"
    fi
    if ! is_valid_archive_leaf "$_leaf"; then
        fail_parse "$_entry" 0 "orphan legacy artifact name '$_leaf' is not supported by the migration manifest (allowed: letters, digits, '.', '_', '-', no '..'); rename or remove it and re-run (fail closed)"
    fi
    if [[ "$_leaf" == *.revoke-pending && -s "$_entry" ]]; then
        fail "found legacy pending-revocation record '$_entry' but no legacy v0.15 '$_base.conf' profile to migrate it with (fail closed)"
    fi
    orphan_files+=("$_leaf")
done

# --- preflight: destination refusal (before any live change) --------------
if [[ -e "$bak_dir" || -L "$bak_dir" ]]; then
    # A leftover backup from an interrupted phase-2 commit is recognisable:
    # the backup directory is empty, or migrated profile destinations exist
    # while their flat sources are still present. Refuse with the recovery
    # steps instead of the generic "clobber an earlier backup" wording.
    _interrupted=0
    _bak_cleared=0
    if [[ -d "$bak_dir" && ! -L "$bak_dir" ]]; then
        _bak_nonempty=0
        for _e in "$bak_dir"/* "$bak_dir"/.[!.]* "$bak_dir"/..?*; do
            if [[ -e "$_e" || -L "$_e" ]]; then
                _bak_nonempty=1
                break
            fi
        done
        _dest_exists=0
        for _p in "${names[@]}"; do
            if [[ -e "$profiles_root/$_p" || -L "$profiles_root/$_p" ]]; then
                _dest_exists=1
                break
            fi
        done
        if (( ! _bak_nonempty && ! _dest_exists )); then
            # A kill between mkdir .bak-v0.15 and the manifest write leaves
            # an empty backup directory before any live file was moved.
            if (( dry_run == 1 )); then
                printf "migrate: dry-run: would remove empty pre-commit backup directory '%s' left by an interrupted start (no files were moved)\n" "$bak_dir"
            else
                rmdir -- "$bak_dir" || fail "cannot remove empty pre-commit backup directory '$bak_dir' (fail closed)"
                sync_paths "$confdir"
                printf "migrate: removing empty pre-commit backup directory '%s' left by an interrupted start (no files were moved)\n" "$bak_dir" >&2
            fi
            _bak_cleared=1
        elif (( ! _bak_nonempty || _dest_exists )); then
            _interrupted=1
        fi
    fi
    if (( ! _bak_cleared )); then
        if (( _interrupted )); then
            printf 'Error: a previous migration appears to have been interrupted during commit: backup directory '"'"'%s'"'"' exists alongside legacy flat profile(s) and migrated destinations or is empty; refusing to touch it (fail closed).\n' "$bak_dir" >&2
            printf 'Recovery: run '"'"'migrate-v015-to-v016.sh --rollback'"'"' (preview with --dry-run) as the account to restore the legacy flat files from '"'"'%s/'"'"' and preserve migrated profile/state files aside without touching unrelated v0.16 profiles — nothing was deleted (fail closed).\n' "$bak_dir" >&2
            printf 'Troubleshooting: docs/setup/migrate-v015-to-v016.md (roll back a failed or interrupted migration).\n' >&2
            exit 1
        fi
        printf "Error: destination backup directory '%s' already exists; refusing to clobber an earlier backup (fail closed)\n" "$bak_dir" >&2
        printf "Recovery: if an earlier migration succeeded and you added new legacy *.conf profile(s), first verify the existing account ('egresslock doctor' and 'egresslock verify all'), remove or rename '%s', and re-run this script — nothing was changed (fail closed).\n" "$bak_dir" >&2
        printf 'Troubleshooting: docs/setup/migrate-v015-to-v016.md (verify or roll back an earlier migration).\n' >&2
        exit 1
    fi
fi
if [[ -L "$profiles_root" ]]; then
    fail "destination '$profiles_root' is a symbolic link (fail closed)"
fi
if [[ -e "$profiles_root" && ! -d "$profiles_root" ]]; then
    fail "destination '$profiles_root' exists but is not a directory (fail closed)"
fi
for _p in "${names[@]}"; do
    _dest="$profiles_root/$_p"
    if [[ -e "$_dest" || -L "$_dest" ]]; then
        fail "destination profile directory '$_dest' already exists; refusing to overwrite (fail closed)"
    fi
    _sp_root="$state_dir/profiles"
    if [[ -L "$_sp_root" ]]; then
        fail "state path '$_sp_root' is a symbolic link (fail closed)"
    fi
    if [[ -e "$_sp_root" && ! -d "$_sp_root" ]]; then
        fail "state path '$_sp_root' exists but is not a directory (fail closed)"
    fi
    _sp_dir="$_sp_root/$_p"
    if [[ -L "$_sp_dir" ]]; then
        fail "state path '$_sp_dir' is a symbolic link (fail closed)"
    fi
    if [[ -e "$_sp_dir" && ! -d "$_sp_dir" ]]; then
        fail "state path '$_sp_dir' exists but is not a directory (fail closed)"
    fi
    _src_pending="$confdir/$_p.revoke-pending"
    if [[ -f "$_src_pending" && -s "$_src_pending" ]] \
       && [[ -e "$_sp_dir/revoke-pending" || -L "$_sp_dir/revoke-pending" ]]; then
        fail "non-empty '$_src_pending' conflicts with existing state-dir pending record '$_sp_dir/revoke-pending'; refusing to overwrite an unfinished revocation record (fail closed)"
    fi
    _src_pins="$confdir/$_p.pins"
    if [[ -e "$_src_pins" ]] \
       && [[ -e "$_sp_dir/pins" || -L "$_sp_dir/pins" ]]; then
        fail "legacy pin record '$_src_pins' conflicts with existing state-dir pin record '$_sp_dir/pins'; refusing to shadow or overwrite an existing pin record (fail closed)"
    fi
done
if [[ -e "$confdir/gateway-build.log" ]] \
   && [[ -e "$state_dir/gateway-build.log" || -L "$state_dir/gateway-build.log" ]]; then
    fail "legacy build log '$confdir/gateway-build.log' conflicts with existing state-dir log '$state_dir/gateway-build.log'; refusing to shadow or overwrite an existing build log (fail closed)"
fi

# --- locate and probe the egresslock binary before changing any file -------
probe_and_locate_engine

# --- strict legacy .conf parser / v1 emitter ------------------------------
is_strict_ipv4() {
    local _ip="$1" _o
    [[ "$_ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for _o in "${BASH_REMATCH[@]:1:4}"; do
        if [[ "$_o" =~ ^0[0-9] ]]; then
            return 1
        fi
        if (( 10#$_o > 255 )); then
            return 1
        fi
    done
    return 0
}

ipv4_bits() {
    local _ip="$1" _a _b _c _d
    IFS=. read -r _a _b _c _d <<<"$_ip"
    printf '%d\n' $(( (10#$_a << 24) + (10#$_b << 16) + (10#$_c << 8) + 10#$_d ))
}

parse_subnet_mig() { # <file> <line> <cidr> [raw] — sets _mig_subnet_net/_mig_subnet_mask
    local _src="$1" _n="$2" _cidr="$3" _raw="${4-}"
    local _ip _plen
    if [[ ! "$_cidr" =~ ^([^/]+)/([^/]+)$ ]]; then
        fail_parse "$_src" "$_n" "invalid subnet '$_cidr' (expected IPv4 CIDR like 10.0.0.0/24)" "$_raw"
    fi
    _ip="${BASH_REMATCH[1]}"
    _plen="${BASH_REMATCH[2]}"
    if ! is_strict_ipv4 "$_ip"; then
        fail_parse "$_src" "$_n" "invalid subnet '$_cidr' (expected IPv4 CIDR like 10.0.0.0/24)" "$_raw"
    fi
    if [[ ! "$_plen" =~ ^([89]|[12][0-9])$ ]]; then
        fail_parse "$_src" "$_n" "invalid subnet '$_cidr' (prefix length must be between 8 and 29)" "$_raw"
    fi
    local _net _mask
    _net="$(ipv4_bits "$_ip")"
    _mask=$(( 0xFFFFFFFF >> _plen ))
    if (( (_net & _mask) != 0 )); then
        fail_parse "$_src" "$_n" "invalid subnet '$_cidr' (not the canonical network address; host bits must be zero)" "$_raw"
    fi
    _mig_subnet_net="$_net"
    _mig_subnet_mask="$_mask"
}

canon_port_mig() { # <file> <line> <port> [raw] — sets _mig_port_canon
    local _src="$1" _n="$2" _port="$3" _raw="${4-}"
    local _digits
    if [[ ! "$_port" =~ ^[0-9]+$ ]]; then
        fail_parse "$_src" "$_n" "invalid port '$_port' (expected 1-65535)" "$_raw"
    fi
    _digits="$_port"
    while [[ "$_digits" == 0* ]]; do
        _digits="${_digits#0}"
    done
    if [[ -z "$_digits" || ${#_digits} -gt 5 ]] || (( 10#$_digits < 1 || 10#$_digits > 65535 )); then
        fail_parse "$_src" "$_n" "invalid port '$_port' (expected 1-65535)" "$_raw"
    fi
    _mig_port_canon="$_digits"
}

refuse_utf8_bom() { # <src>
    local _src="$1" _hex
    _hex="$(head -c 3 -- "$_src" | od -An -tx1 | tr -d ' \n')" || fail "cannot read '$_src' (fail closed)"
    if [[ "$_hex" == efbbbf ]]; then
        fail_parse "$_src" 1 "file starts with a UTF-8 BOM (EF BB BF); re-save as UTF-8 without BOM (fail closed)"
    fi
}

validate_proxy_entry_mig() { # <src> <line> <entry> <profile> <raw>
    local _src="$1" _n="$2" _entry="$3" _profile="$4" _raw="${5-}"
    local _host _port="" _probe _label _rest _mig_port_canon="" _hint_port
    if [[ "$_entry" == *:* ]]; then
        _host="${_entry%:*}"
        _port="${_entry##*:}"
        if [[ -z "$_port" || ! "$_port" =~ ^[0-9]+$ ]]; then
            fail_parse "$_src" "$_n" "invalid proxy allowlist target '$_entry' (expected HOST or HOST:PORT)" "$_raw"
        fi
        if [[ -z "$_host" || "$_host" == *:* ]]; then
            fail_parse "$_src" "$_n" "invalid proxy allowlist target '$_entry' (expected HOST or HOST:PORT)" "$_raw"
        fi
        canon_port_mig "$_src" "$_n" "$_port" "$_raw"
        _port="$_mig_port_canon"
    else
        _host="$_entry"
    fi
    if [[ "$_host" == *"\${"* ]]; then
        fail_parse "$_src" "$_n" "env-var interpolation is not supported; write the host as a literal name (no \${VAR})" "$_raw"
    fi
    if [[ ! "$_host" =~ ^\.?[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
        fail_parse "$_src" "$_n" "invalid proxy allowlist host '$_host' (expected a DNS name with optional leading dot)" "$_raw"
    fi
    if [[ "$_host" == *. ]]; then
        fail_parse "$_src" "$_n" "proxy allowlist host '$_host' has a trailing dot — entries are bare names" "$_raw"
    fi
    _probe="${_host#.}"
    if (( ${#_probe} > 253 )); then
        fail_parse "$_src" "$_n" "proxy allowlist host '$_host' exceeds DNS length limits (host <= 253 bytes)" "$_raw"
    fi
    _rest="$_probe"
    while :; do
        case "$_rest" in
            *.*) _label="${_rest%%.*}"; _rest="${_rest#*.}" ;;
            *)   _label="$_rest"; _rest="" ;;
        esac
        if [[ -z "$_label" || ${#_label} -gt 63 ]]; then
            fail_parse "$_src" "$_n" "proxy allowlist host '$_host' exceeds DNS length limits (labels 1-63 bytes)" "$_raw"
        fi
        [[ -n "$_rest" ]] || break
    done
    if is_strict_ipv4 "$_probe"; then
        if [[ -n "$_port" ]]; then _hint_port="$_port"; else _hint_port=443; fi
        printf 'Hint: allow the IPv4 literal on the direct lane instead: egresslock allow %s %s:%s --direct\n' "$_profile" "$_probe" "$_hint_port" >&2
        fail_parse "$_src" "$_n" "allowlist entry '$_entry' is an IPv4 literal; the proxy path cannot carry it" "$_raw"
    fi
}

validate_direct_token_mig() { # <file> <line> <token> <comment> <comment_sep> [raw] — sets _mig_direct_line
    local _src="$1" _n="$2" _token="$3" _comment="$4" _comment_sep="$5" _raw="${6-}"
    local _host _port _probe _label _rest
    if [[ "$_token" != *:* ]]; then
        fail_parse "$_src" "$_n" "allow-host needs HOST:PORT" "$_raw"
    fi
    _host="${_token%:*}"
    _port="${_token##*:}"
    if [[ -z "$_host" ]]; then
        fail_parse "$_src" "$_n" "allow-host needs HOST:PORT" "$_raw"
    fi
    canon_port_mig "$_src" "$_n" "$_port" "$_raw"
    if [[ "$_host" == *"\${"* ]]; then
        fail_parse "$_src" "$_n" "env-var interpolation is not supported; write the host as a literal name (no \${VAR})" "$_raw"
    fi
    if [[ ! "$_host" =~ ^\.?[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
        fail_parse "$_src" "$_n" "invalid host name '$_host'" "$_raw"
    fi
    if [[ "$_host" == *. ]]; then
        fail_parse "$_src" "$_n" "host '$_host' has a trailing dot — entries are bare names" "$_raw"
    fi
    _probe="${_host#.}"
    if (( ${#_probe} > 253 )); then
        fail_parse "$_src" "$_n" "host '$_host' exceeds DNS length limits (host <= 253 bytes)" "$_raw"
    fi
    _rest="$_probe"
    while :; do
        case "$_rest" in
            *.*) _label="${_rest%%.*}"; _rest="${_rest#*.}" ;;
            *)   _label="$_rest"; _rest="" ;;
        esac
        if [[ -z "$_label" || ${#_label} -gt 63 ]]; then
            fail_parse "$_src" "$_n" "host '$_host' exceeds DNS length limits (labels 1-63 bytes)" "$_raw"
        fi
        [[ -n "$_rest" ]] || break
    done
    _mig_direct_line="$_host:$_mig_port_canon"
    if [[ -n "$_comment" ]]; then
        _mig_direct_line+="${_comment_sep}$_comment"
    fi
}

emit_proxy_allowlist_mig() { # <src_allow> <dest_proxy>
    # v0.15's scanner stripped ALL ASCII whitespace from the part of each
    # line before the first '#' (and ignored the rest of the line). v1
    # keeps spaces/tabs/control bytes inside a target visible, so re-emit
    # each non-empty entry whitespace-stripped with its comment (if any)
    # after one space — byte-identical for ordinary clean allowlists.
    local _src="$1" _dest="$2"
    local _src_path="$1"
    local _raw _active _comment _entry _probe _n=0
    local _profile="${_dest%/proxy.allowlist}"
    _profile="${_profile##*/}"
    refuse_utf8_bom "$_src"
    refuse_nul_bytes "$_src"
    : > "$_dest" || fail "cannot create '$_dest' (fail closed)"
    while IFS= read -r _raw || [[ -n "$_raw" ]]; do
        _n=$((_n + 1))
        _raw="${_raw%$'\r'}"
        if [[ "$_raw" == *'#'* ]]; then
            _active="${_raw%%#*}"
            _comment="#${_raw#*#}"
        else
            _active="$_raw"
            _comment=""
        fi
        _probe="${_active//$'\t'/}"
        _probe="${_probe//$'\f'/}"
        if [[ "$_probe" == *[[:cntrl:]]* ]]; then
            fail_parse "$_src_path" "$_n" "allowlist line's active text contains a control character (fail closed)" "$_raw"
        fi
        _entry="${_active//[ $'\t'$'\f']/}"
        if [[ -z "$_entry" ]]; then
            if [[ -n "$_comment" ]]; then
                printf '%s\n' "$_comment" >> "$_dest"
            else
                printf '\n' >> "$_dest"
            fi
            continue
        fi
        validate_proxy_entry_mig "$_src_path" "$_n" "$_entry" "$_profile" "$_raw"
        if [[ -n "$_comment" ]]; then
            printf '%s %s\n' "$_entry" "$_comment" >> "$_dest"
        else
            printf '%s\n' "$_entry" >> "$_dest"
        fi
    done < "$_src"
}

emit_profile_mig() { # <p> <src_conf> <dest_dir>
    local _p="$1" _src="$2" _dest="$3"
    local _src_path="$2"
    local _raw _line _active_raw _comment_raw _comment_sep="" _n=0 _probe=""
    local _profile_seen=0 _gateway_seen=0 _timeout_seen=0
    local _subnet="" _gw_ip="" _gw_port="" _read_timeout=""
    local _kw _name _word1 _word2 _word3 _rest
    local -a _direct_lines=()
    local _mig_port_canon="" _mig_direct_line=""
    local _mig_subnet_net=0 _mig_subnet_mask=0

    refuse_utf8_bom "$_src"
    refuse_nul_bytes "$_src"
    # shellcheck disable=SC2094
    while IFS= read -r _raw || [[ -n "$_raw" ]]; do
        _n=$((_n + 1))
        _raw="${_raw%$'\r'}"
        if [[ "$_raw" == *'#'* ]]; then
            _active_raw="${_raw%%#*}"
            _comment_raw="#${_raw#*#}"
        else
            _active_raw="$_raw"
            _comment_raw=""
        fi
        _probe="${_active_raw//$'\t'/}"
        _probe="${_probe//$'\v'/}"
        _probe="${_probe//$'\f'/}"
        if [[ "$_probe" == *[[:cntrl:]]* ]]; then
            fail_parse "$_src_path" "$_n" "profile config line's active text contains a control character (fail closed)" "$_raw"
        fi
        _line="$(trim "$_active_raw")"
        [[ -n "$_line" ]] || continue

        case "$_line" in
            "profile "*|"gateway "*|"read-timeout "*|"rule "*) ;;
            *) fail_parse "$_src" "$_n" "unknown directive" "$_raw" ;;
        esac

        case "$_line" in
            "profile "*)
                read -r _kw _name _word1 _rest <<<"$_line"
                if (( _profile_seen )); then
                    fail_parse "$_src" "$_n" "one profile per conf file: duplicate 'profile' directive" "$_raw"
                fi
                if [[ -z "${_name:-}" || -z "${_word1:-}" || -n "${_rest:-}" ]]; then
                    fail_parse "$_src" "$_n" "invalid profile directive (expected: profile NAME CIDR)" "$_raw"
                fi
                if [[ ! "$_name" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
                    fail_parse "$_src" "$_n" "invalid profile name '$_name' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')" "$_raw"
                fi
                if (( ${#_name} > 63 )); then
                    refuse_long_profile_name "$_src" "$_n" "name" "$_name" "$_raw"
                fi
                if [[ "$_name" == all || "$_name" == v6deny ]]; then
                    fail_parse "$_src" "$_n" "profile name '$_name' is reserved" "$_raw"
                fi
                if [[ "$_name" != "$_p" ]]; then
                    fail_parse "$_src" "$_n" "profile name '$_name' does not match conf basename '$_p'" "$_raw"
                fi
                parse_subnet_mig "$_src" "$_n" "$_word1" "$_raw"
                _subnet="$_word1"
                _profile_seen=1
                ;;
            "gateway "*)
                if (( ! _profile_seen )); then
                    fail_parse "$_src" "$_n" "'gateway' outside a profile block" "$_raw"
                fi
                read -r _kw _word1 _word2 _word3 _rest <<<"$_line"
                if (( _gateway_seen )); then
                    fail_parse "$_src" "$_n" "duplicate 'gateway' directive in profile '$_p'" "$_raw"
                fi
                if [[ -z "${_word1:-}" || -z "${_word2:-}" || -z "${_word3:-}" || -n "${_rest:-}" ]]; then
                    fail_parse "$_src" "$_n" "invalid gateway directive (expected: gateway IP PORT ALLOWLIST)" "$_raw"
                fi
                if ! is_strict_ipv4 "$_word1"; then
                    fail_parse "$_src" "$_n" "invalid gateway IP '$_word1'" "$_raw"
                fi
                canon_port_mig "$_src" "$_n" "$_word2" "$_raw"
                if [[ "$_word3" != "$_p-allowlist" ]]; then
                    fail_parse "$_src" "$_n" "invalid gateway allowlist '$_word3' (expected '$_p-allowlist', the file next to this conf)" "$_raw"
                fi
                if [[ -L "$confdir/$_p-allowlist" || ! -f "$confdir/$_p-allowlist" ]]; then
                    fail_parse "$_src" "$_n" "gateway allowlist '$confdir/$_p-allowlist' is missing or not a regular file" "$_raw"
                fi
                _gw_bits="$(ipv4_bits "$_word1")"
                _first_bits=$(( _mig_subnet_net + 1 ))
                _bcast_bits=$(( _mig_subnet_net | _mig_subnet_mask ))
                _anchor_bits=$(( _bcast_bits - 1 ))
                if (( _gw_bits <= _first_bits || _gw_bits >= _anchor_bits )); then
                    fail_parse "$_src" "$_n" "gateway IP '$_word1' is outside the usable range of profile subnet '$_subnet' (must be strictly between the bridge gateway and the anchor address)" "$_raw"
                fi
                _gw_ip="$_word1"
                _gw_port="$_mig_port_canon"
                _gateway_seen=1
                ;;
            "read-timeout "*)
                if (( ! _profile_seen )); then
                    fail_parse "$_src" "$_n" "'read-timeout' outside a profile block" "$_raw"
                fi
                read -r _kw _word1 _rest <<<"$_line"
                if (( _timeout_seen )); then
                    fail_parse "$_src" "$_n" "duplicate 'read-timeout' directive in profile '$_p'" "$_raw"
                fi
                if [[ -z "${_word1:-}" || -n "${_rest:-}" ]]; then
                    fail_parse "$_src" "$_n" "invalid read-timeout directive (expected: read-timeout SECONDS)" "$_raw"
                fi
                if [[ ! "$_word1" =~ ^[1-9][0-9]*$ ]] || (( ${#_word1} > 10 )) \
                   || (( 10#$_word1 > 4294967295 )); then
                    fail_parse "$_src" "$_n" "invalid read-timeout '$_word1' (expected a positive integer of seconds, >= 1, no leading zeros or suffixes)" "$_raw"
                fi
                _read_timeout="$_word1"
                _timeout_seen=1
                ;;
            "rule "*)
                if (( ! _profile_seen )); then
                    fail_parse "$_src" "$_n" "'rule' outside a profile block" "$_raw"
                fi
                if [[ "$_line" == "rule gateway-only" ]]; then
                    # v0.15 retired line (exact token only): accepted and
                    # ignored at load; drop it from the emitted v1 layout.
                    retired_gateway_only_count=$(( retired_gateway_only_count + 1 ))
                    continue
                fi
                read -r _kw _word1 _word2 _rest <<<"$_line"
                if [[ "${_word1:-}" != "allow-host" ]]; then
                    fail_parse "$_src" "$_n" "unknown rule kind '${_word1:-}' (expected allow-host HOST:PORT)" "$_raw"
                fi
                if [[ -z "${_word2:-}" || -n "${_rest:-}" ]]; then
                    fail_parse "$_src" "$_n" "invalid rule allow-host directive (expected: rule allow-host HOST:PORT)" "$_raw"
                fi
                # v1's tokenizer accepts only space/tab before a comment;
                # normalize any v0.15-trimmed separator (\v, \f, \r, runs)
                # to one space so the emitted line parses.
                _comment_sep=" "
                validate_direct_token_mig "$_src" "$_n" "$_word2" "$_comment_raw" "$_comment_sep" "$_raw"
                _direct_lines+=("$_mig_direct_line")
                ;;
        esac
    done < "$_src"

    if (( ! _profile_seen )); then
        fail_parse "$_src" 0 "missing required 'profile' directive" ""
    fi
    if (( ! _gateway_seen )); then
        fail_parse "$_src" 0 "missing required 'gateway' directive" ""
    fi

    {
        printf 'schema = 1\n'
        printf '\n'
        printf '[network]\n'
        printf 'subnet = %s\n' "$_subnet"
        printf 'gateway_ip = %s\n' "$_gw_ip"
        printf 'gateway_port = %s\n' "$_gw_port"
        if (( _timeout_seen )); then
            printf '\n'
            printf '[gateway]\n'
            printf 'read_timeout = %s\n' "$_read_timeout"
        fi
        printf '\n'
        printf '[policy]\n'
    } > "$_dest/profile.conf"
    chmod 0600 -- "$_dest/profile.conf"

    if (( ${#_direct_lines[@]} > 0 )); then
        printf '%s\n' "${_direct_lines[@]}" > "$_dest/direct.allowlist"
    else
        : > "$_dest/direct.allowlist"
    fi
    chmod 0600 -- "$_dest/direct.allowlist"

    emit_proxy_allowlist_mig "$confdir/$_p-allowlist" "$_dest/proxy.allowlist"
    chmod 0600 -- "$_dest/proxy.allowlist"
}

# --- phase 1: stage ALL profiles before any live destination change -------
retired_gateway_only_count=0
if [[ "$dry_run" == 1 ]]; then
    stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/egresslock-migrate-dryrun.XXXXXX")" \
        || fail "cannot create dry-run staging directory (fail closed)"
    chmod 0700 -- "$stage_dir" || fail "cannot set mode 0700 on dry-run staging directory (fail closed)"
    mkdir -m 0700 -- "$stage_dir/profiles" || fail "cannot create dry-run staging profiles directory (fail closed)"
    chmod 0700 -- "$stage_dir/profiles"
else
    stage_dir="$confdir/.migrate-stage.$$"
    if [[ -e "$stage_dir" || -L "$stage_dir" ]]; then
        fail "staging directory '$stage_dir' already exists; refusing to reuse it (fail closed)"
    fi
    mkdir -m 0700 -- "$stage_dir" || fail "cannot create staging directory '$stage_dir' (fail closed)"
    chmod 0700 -- "$stage_dir"
    mkdir -m 0700 -- "$stage_dir/profiles" || fail "cannot create staging profiles directory (fail closed)"
    chmod 0700 -- "$stage_dir/profiles"
fi

for _p in "${names[@]}"; do
    printf "migrate: validating and staging profile '%s'...\n" "$_p"
    _sdest="$stage_dir/profiles/$_p"
    mkdir -m 0700 -- "$_sdest" || fail "cannot create staged profile directory '$_sdest' (fail closed)"
    chmod 0700 -- "$_sdest"
    emit_profile_mig "$_p" "$confdir/$_p.conf" "$_sdest"
done

if [[ "$dry_run" == 1 ]]; then
    for _p in "${names[@]}"; do
        printf "migrate: dry-run: would create profile '%s' at '%s/%s/'\n" "$_p" "$profiles_root" "$_p"
        if [[ -e "$confdir/$_p.pins" || ( -f "$confdir/$_p.revoke-pending" && -s "$confdir/$_p.revoke-pending" ) ]]; then
            printf "migrate: dry-run: would migrate state for profile '%s' -> '%s/profiles/%s/'\n" "$_p" "$state_dir" "$_p"
        fi
    done
    if [[ -e "$confdir/gateway-build.log" ]]; then
        printf "migrate: dry-run: would migrate gateway-build.log -> '%s/gateway-build.log'\n" "$state_dir"
    fi
    if (( retired_gateway_only_count > 0 )); then
        printf "migrate: dry-run: would drop %d retired 'rule gateway-only' line(s) (no effect in v0.15)\n" "$retired_gateway_only_count"
    fi
    if (( ${#orphan_files[@]} > 0 )); then
        printf 'migrate: dry-run: would archive orphan legacy file(s) with no profile conf: %s\n' "${orphan_files[*]}"
    fi
    printf "migrate: dry-run: would archive legacy v0.15 flat files at '%s/'\n" "$bak_dir"
    printf 'migrate: dry-run complete — no files were changed.\n'
    exit 0
fi

# --- build the durable migration manifest from staged + intact sources ----
declare -a state_rels=()
declare -a state_srcs=()
declare -a archive_files=()
for _p in "${names[@]}"; do
    if [[ -e "$confdir/$_p.pins" ]]; then
        state_rels+=("profiles/$_p/pins")
        state_srcs+=("$confdir/$_p.pins")
    fi
    if [[ -f "$confdir/$_p.revoke-pending" && -s "$confdir/$_p.revoke-pending" ]]; then
        state_rels+=("profiles/$_p/revoke-pending")
        state_srcs+=("$confdir/$_p.revoke-pending")
    fi
done
if [[ -e "$confdir/gateway-build.log" ]]; then
    state_rels+=("gateway-build.log")
    state_srcs+=("$confdir/gateway-build.log")
fi
for _p in "${names[@]}"; do
    for _leaf in "$_p.conf" "$_p-allowlist" "$_p.pins" "$_p.revoke-pending"; do
        if [[ -e "$confdir/$_leaf" || -L "$confdir/$_leaf" ]]; then
            archive_files+=("$_leaf")
        fi
    done
done
if [[ -e "$confdir/gateway-build.log" || -L "$confdir/gateway-build.log" ]]; then
    archive_files+=("gateway-build.log")
fi
for _leaf in "${orphan_files[@]}"; do
    archive_files+=("$_leaf")
done

manifest_content="schema=1"$'\n'
for _p in "${names[@]}"; do
    manifest_content+="profile=$_p"$'\n'
done
for _rel in "${state_rels[@]}"; do
    manifest_content+="state_file=$_rel"$'\n'
done
for _leaf in "${archive_files[@]}"; do
    manifest_content+="archive_file=$_leaf"$'\n'
done
for _p in "${names[@]}"; do
    for _fn in profile.conf proxy.allowlist direct.allowlist; do
        _hash="$(sha256_file "$stage_dir/profiles/$_p/$_fn")"
        manifest_content+="migrated_sha256=$_hash conf:profiles/$_p/$_fn"$'\n'
    done
done
for _idx in "${!state_rels[@]}"; do
    _rel="${state_rels[$_idx]}"
    _hash="$(sha256_file "${state_srcs[$_idx]}")"
    manifest_content+="migrated_sha256=$_hash state:$_rel"$'\n'
done

# --- phase 2: commit (manifest -> marker -> profiles -> state -> archive) --
if [[ -e "$bak_dir" || -L "$bak_dir" ]]; then
    fail "destination backup directory '$bak_dir' already exists; refusing to clobber an earlier backup (fail closed)"
fi
mkdir -m 0700 -- "$bak_dir" || fail "cannot create backup directory '$bak_dir' (fail closed)"
chmod 0700 -- "$bak_dir" || fail "cannot set mode 0700 on backup directory '$bak_dir' (fail closed)"
atomic_write_0600 "$manifest_path" "$manifest_content"
sync_paths "$bak_dir"
atomic_write_0600 "$in_progress_marker" $'migration in progress\n'
sync_paths "$confdir"

ensure_private_dir "$profiles_root" "profiles directory"
for _p in "${names[@]}"; do
    _sdir="$stage_dir/profiles/$_p"
    sync_paths "$_sdir/profile.conf" "$_sdir/proxy.allowlist" "$_sdir/direct.allowlist" "$_sdir"
done
sync_paths "$stage_dir/profiles"
for _p in "${names[@]}"; do
    _dest="$profiles_root/$_p"
    if [[ -e "$_dest" || -L "$_dest" ]]; then
        fail "destination profile directory '$_dest' already exists; refusing to overwrite (fail closed)"
    fi
    printf "migrate: committing profile '%s' -> '%s/%s/'\n" "$_p" "$profiles_root" "$_p"
    mv -- "$stage_dir/profiles/$_p" "$_dest" || fail "cannot move staged profile '$_p' into '$profiles_root' (fail closed)"
done
sync_paths "$profiles_root"

for _p in "${names[@]}"; do
    _src_pins="$confdir/$_p.pins"
    _src_pending="$confdir/$_p.revoke-pending"
    _sp_root="$state_dir/profiles"
    _sp_dir="$_sp_root/$_p"
    _need_state_dir=0
    if [[ -e "$_src_pins" || ( -f "$_src_pending" && -s "$_src_pending" ) ]]; then
        _need_state_dir=1
    fi
    if (( _need_state_dir )); then
        printf "migrate: migrating state for profile '%s' -> '%s/profiles/%s/'\n" "$_p" "$state_dir" "$_p"
        ensure_private_dir "$_sp_root" "state profiles directory"
        ensure_private_dir "$_sp_dir" "profile state directory"
        sync_paths "$_sp_dir"
    fi
    if [[ -f "$_src_pending" && -s "$_src_pending" ]]; then
        if [[ -e "$_sp_dir/revoke-pending" || -L "$_sp_dir/revoke-pending" ]]; then
            fail "non-empty '$_src_pending' conflicts with existing state-dir pending record '$_sp_dir/revoke-pending'; refusing to overwrite an unfinished revocation record (fail closed)"
        fi
        atomic_copy_0600 "$_src_pending" "$_sp_dir/revoke-pending"
    fi
    if [[ -e "$_src_pins" ]]; then
        if [[ -e "$_sp_dir/pins" || -L "$_sp_dir/pins" ]]; then
            fail "legacy pin record '$_src_pins' conflicts with existing state-dir pin record '$_sp_dir/pins'; refusing to shadow or overwrite an existing pin record (fail closed)"
        fi
        atomic_copy_0600 "$_src_pins" "$_sp_dir/pins"
    fi
done

if [[ -e "$confdir/gateway-build.log" ]]; then
    printf "migrate: migrating gateway-build.log -> '%s/gateway-build.log'\n" "$state_dir"
    if [[ -e "$state_dir/gateway-build.log" || -L "$state_dir/gateway-build.log" ]]; then
        fail "legacy build log '$confdir/gateway-build.log' conflicts with existing state-dir log '$state_dir/gateway-build.log'; refusing to shadow or overwrite an existing build log (fail closed)"
    fi
    atomic_copy_0600 "$confdir/gateway-build.log" "$state_dir/gateway-build.log"
fi
if [[ -d "$state_dir/profiles" ]]; then
    sync_paths "$state_dir/profiles"
fi
sync_paths "$state_dir"

# Archive every original flat file into .bak-v0.15 (never rm user data).
# Pass 1 moves everything except *.conf; *.conf moves LAST (pass 2) so an
# interrupted archive can never look like a completed profile migration.
printf "migrate: archiving legacy v0.15 files -> '%s/'\n" "$bak_dir"
for _p in "${names[@]}"; do
    for _leaf in "$_p-allowlist" "$_p.pins" "$_p.revoke-pending"; do
        _src="$confdir/$_leaf"
        if [[ -e "$_src" || -L "$_src" ]]; then
            mv -- "$_src" "$bak_dir/$_leaf" || fail "cannot archive '$_src' into '$bak_dir' (fail closed)"
        fi
    done
done
if [[ -e "$confdir/gateway-build.log" || -L "$confdir/gateway-build.log" ]]; then
    mv -- "$confdir/gateway-build.log" "$bak_dir/gateway-build.log" || fail "cannot archive gateway-build.log into '$bak_dir' (fail closed)"
fi
for _leaf in "${orphan_files[@]}"; do
    _src="$confdir/$_leaf"
    if [[ -e "$_src" || -L "$_src" ]]; then
        mv -- "$_src" "$bak_dir/$_leaf" || fail "cannot archive '$_src' into '$bak_dir' (fail closed)"
    fi
done
sync_paths "$bak_dir" "$confdir"
for _p in "${names[@]}"; do
    _leaf="$_p.conf"
    _src="$confdir/$_leaf"
    if [[ -e "$_src" || -L "$_src" ]]; then
        mv -- "$_src" "$bak_dir/$_leaf" || fail "cannot archive '$_src' into '$bak_dir' (fail closed)"
    fi
done
sync_paths "$bak_dir" "$confdir"

verify_backup_complete

# Atomic phase transition: validation marker first, then drop in-progress.
atomic_write_0600 "$validating_marker" "$(printf '%s\n' "${names[@]}")"
rm -f -- "$in_progress_marker" || fail "cannot remove in-progress marker '$in_progress_marker' (fail closed)"
sync_paths "$confdir"

# Remove the now-empty private stage.
rm -rf -- "$stage_dir" || fail "cannot remove private staging directory '$stage_dir' (fail closed)"
stage_dir=""
sync_paths "$confdir"

# --- post-migration validation via egresslock ------------------------------
run_post_validation
rm -f -- "$validating_marker" || fail "cannot remove validation marker '$validating_marker' (fail closed)"
sync_paths "$confdir"

printf 'migrate: migrated profile(s): %s\n' "${names[*]}"
if (( retired_gateway_only_count > 0 )); then
    printf "migrate: dropped %d retired 'rule gateway-only' line(s) (no effect in v0.15)\n" "$retired_gateway_only_count"
fi
if (( ${#orphan_files[@]} > 0 )); then
    printf 'migrate: archived orphan legacy file(s) with no profile conf: %s\n' "${orphan_files[*]}"
fi
printf "migrate: legacy v0.15 flat files archived at '%s/'\n" "$bak_dir"
printf '%s\n' "migrate: next steps: run 'egresslock doctor' and 'egresslock verify all' as the account"
