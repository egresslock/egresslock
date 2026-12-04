//! The pure traditional POSIX line diff used by `verify`'s
//! chain/ruleset mismatch details (EGL-678 P2/D2).
//!
//! Bash parity (frozen at `v0.13.0`): `verify_v6deny_chain`
//! (`egresslock:4784`) and `verify_profile_chain` (`:4869`) render
//! drift with `diff <(echo "$expected") <(echo "$actual")`, and
//! `tests/test-engine.sh:10216` asserts the `< `/`> ` detail lines
//! after `details: ruleset diff`. This module reproduces GNU
//! `diff`'s traditional output — `<range>c<range>`,
//! `<range>d<line>`, `<line>a<range>` headers with `< `/`---`/`> `
//! bodies — byte-for-byte for those inputs: the two arguments are
//! the command-substitution-stripped strings the engine compares,
//! and `echo` appends the newline that makes an EMPTY string one
//! empty line, so both sides split on `\n` with `""` yielding a
//! single empty line, exactly like the process-substitution files.
//!
//! The hunk walk is an LCS dynamic program with ONE deterministic
//! tie-break: at a mismatch whose remaining-LCS scores are equal,
//! the DELETION is taken first. That tie-break is what renders a
//! substitution as a single `c` hunk (`2,3c2,3`) instead of an
//! `a`/`d` pair, matching GNU `diff` on every pinned golden.

/// Format the traditional POSIX `diff` of two line sequences
/// (GNU `diff` parity for the `verify` call sites).
///
/// Returns the full diff text — hunk headers plus `< `/`---`/`> `
/// bodies, every line `\n`-terminated — or an EMPTY string when
/// the sides are identical (like `diff`, which prints nothing and
/// exits 0). The output is operator detail; the drift verdict
/// itself is the caller's string equality.
#[must_use]
pub fn format_traditional_diff(expected: &str, actual: &str) -> String {
    let e: Vec<&str> = expected.split('\n').collect();
    let a: Vec<&str> = actual.split('\n').collect();
    // dp[i][j] = LCS length of e[i..] and a[j..].
    let n = e.len();
    let m = a.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if e[i] == a[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = String::new();
    let mut i = 0;
    let mut j = 0;
    let mut run_i = 0; // start of the pending changed run in `e`
    let mut run_j = 0; // start of the pending changed run in `a`
    while i < n || j < m {
        if i < n && j < m && e[i] == a[j] {
            emit_hunk(&mut out, &e, &a, run_i, i, run_j, j);
            i += 1;
            j += 1;
            run_i = i;
            run_j = j;
        } else if i < n && (j >= m || dp[i + 1][j] >= dp[i][j + 1]) {
            // Prefer deletion on a tie — equal remaining-LCS scores
            // render a substitution as ONE `c` hunk.
            i += 1;
        } else {
            j += 1;
        }
    }
    emit_hunk(&mut out, &e, &a, run_i, n, run_j, m);
    out
}

/// Emit one hunk for the changed run `e[del_from..del_to)` /
/// `a[ins_from..ins_to)`; both empty (a common line, or a clean
/// tail) emits nothing.
fn emit_hunk(
    out: &mut String,
    e: &[&str],
    a: &[&str],
    del_from: usize,
    del_to: usize,
    ins_from: usize,
    ins_to: usize,
) {
    let dels = del_to > del_from;
    let ins = ins_to > ins_from;
    if !dels && !ins {
        return;
    }
    if dels && ins {
        out.push_str(&format!(
            "{}c{}\n",
            range(del_from, del_to),
            range(ins_from, ins_to)
        ));
    } else if dels {
        // The line of `actual` after which the deletions sat.
        out.push_str(&format!("{}d{}\n", range(del_from, del_to), ins_from));
    } else {
        // The line of `expected` after which the insertions sat.
        out.push_str(&format!("{}a{}\n", del_from, range(ins_from, ins_to)));
    }
    for line in &e[del_from..del_to] {
        out.push_str("< ");
        out.push_str(line);
        out.push('\n');
    }
    if dels && ins {
        out.push_str("---\n");
    }
    for line in &a[ins_from..ins_to] {
        out.push_str("> ");
        out.push_str(line);
        out.push('\n');
    }
}

/// `N` for one line, `N,M` for a run (1-based, inclusive end).
fn range(start: usize, end: usize) -> String {
    if end - start == 1 {
        (start + 1).to_string()
    } else {
        format!("{},{}", start + 1, end)
    }
}

#[cfg(test)]
mod tests {
    use super::format_traditional_diff;

    #[test]
    fn identical_sides_diff_empty() {
        // `diff` prints nothing and exits 0 when the sides match.
        assert_eq!(format_traditional_diff("", ""), "");
        assert_eq!(format_traditional_diff("a\nb", "a\nb"), "");
        let chain = "type filter hook forward priority -160; policy accept;\nmeta nfproto ipv6 counter drop";
        assert_eq!(format_traditional_diff(chain, chain), "");
    }

    #[test]
    fn bash_golden_v6_chain_drift_is_a_deletion_hunk() {
        // d1: the live v6 chain lost its drop rule (`verify_v6deny_chain`).
        let expected = "type filter hook forward priority -160; policy accept;\nmeta nfproto ipv6 counter drop";
        let actual = "type filter hook forward priority -160; policy accept;";
        assert_eq!(
            format_traditional_diff(expected, actual),
            "2d1\n< meta nfproto ipv6 counter drop\n"
        );
        // Symmetric: a live-only rule renders as an append.
        assert_eq!(
            format_traditional_diff(actual, expected),
            "1a2\n> meta nfproto ipv6 counter drop\n"
        );
    }

    #[test]
    fn bash_golden_profile_chain_drift_is_one_change_hunk() {
        // d2: the live chain kept the rule shapes but flipped the
        // bridge interface — two substitutions, one `c` hunk each
        // side (`verify_profile_chain`).
        let expected = "type filter hook forward priority -150; policy accept;\n\
iifname != \"podman1\" ip saddr 10.20.0.0/24 counter drop\n\
ip saddr 10.20.0.0/24 iifname \"podman1\" ct state established,related counter accept";
        let actual = "type filter hook forward priority -150; policy accept;\n\
iifname != \"podman3\" ip saddr 10.20.0.0/24 counter drop\n\
ip saddr 10.20.0.0/24 iifname \"podman3\" ct state established,related counter accept";
        assert_eq!(
            format_traditional_diff(expected, actual),
            "2,3c2,3\n\
< iifname != \"podman1\" ip saddr 10.20.0.0/24 counter drop\n\
< ip saddr 10.20.0.0/24 iifname \"podman1\" ct state established,related counter accept\n\
---\n\
> iifname != \"podman3\" ip saddr 10.20.0.0/24 counter drop\n\
> ip saddr 10.20.0.0/24 iifname \"podman3\" ct state established,related counter accept\n"
        );
    }

    #[test]
    fn bash_golden_two_separate_change_hunks() {
        // d3: two isolated substitutions render as two hunks with
        // no blank line between them.
        assert_eq!(
            format_traditional_diff("a\nb\nc\nd\ne\nf\ng", "a\nX\nc\nd\nY\nZ\ng"),
            "2c2\n< b\n---\n> X\n5,6c5,6\n< e\n< f\n---\n> Y\n> Z\n"
        );
    }

    #[test]
    fn bash_golden_insertions_and_deletions() {
        // d4: live-only tail rules append after expected line 1.
        assert_eq!(format_traditional_diff("a", "a\nb\nc"), "1a2,3\n> b\n> c\n");
        // d5: live-only head rules append after expected line 0.
        assert_eq!(format_traditional_diff("a", "x\ny\na"), "0a1,2\n> x\n> y\n");
        // d6: a live chain missing middle rules is one deletion run.
        assert_eq!(
            format_traditional_diff("a\nb\nc\nd\ne", "a\ne"),
            "2,4d1\n< b\n< c\n< d\n"
        );
    }

    #[test]
    fn bash_golden_empty_side_is_one_empty_line() {
        // The Bash call site is `diff <(echo "$x") <(echo "$y")`:
        // `echo` of an empty (command-substitution-stripped) string
        // is one empty LINE, so an empty side is a substitution, and
        // the empty line renders as a bare `< `/`> ` marker.
        assert_eq!(format_traditional_diff("", "x"), "1c1\n< \n---\n> x\n");
        assert_eq!(format_traditional_diff("x", ""), "1c1\n< x\n---\n> \n");
        assert_eq!(
            format_traditional_diff("a\nb", ""),
            "1,2c1\n< a\n< b\n---\n> \n"
        );
    }

    #[test]
    fn reordered_rules_render_the_drift_class() {
        // Order matters (first-match semantics): a reordered chain
        // must diff, never compare equal. GNU renders the swap as
        // a leading deletion plus a trailing insertion.
        let expected = "rule a\nrule b";
        let actual = "rule b\nrule a";
        assert_eq!(
            format_traditional_diff(expected, actual),
            "1d0\n< rule a\n2a2\n> rule a\n"
        );
    }
}
