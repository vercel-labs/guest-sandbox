//! RFC 3986 path canonicalization and segment-glob matching (SCB §6.3–§6.4).

use crate::error::{ErrorCode, ScbError};

/// Validates and canonicalizes an HTTP request target's path component per SCB §6.3.
///
/// Rejects:
/// - empty or non-`/`-prefixed paths,
/// - raw backslashes (`\`) and ASCII control characters,
/// - invalid percent escapes or encoded `%2F` (`/`), `%5C` (`\`), `%00` (`NUL`),
/// - percent-encoded dot traversal (`%2e` / `%2e%2e`) is decoded before
///   RFC 3986 §5.2.4 dot-segment resolution so `/a/%2e%2e/b` normalizes to `/b`.
///
/// # Errors
/// Returns [`ErrorCode::MalformedPath`] if the path violates any canonicalization check.
pub fn canonicalize_path(raw_target: &str) -> Result<String, ScbError> {
    if raw_target.contains('#') {
        return Err(ScbError::new(
            ErrorCode::MalformedPath,
            "request target must not contain fragment '#'",
        ));
    }
    if raw_target.bytes().any(|b| b >= 0x80) {
        return Err(ScbError::new(
            ErrorCode::MalformedPath,
            "request target must be ASCII",
        ));
    }
    let raw_path = raw_target.split('?').next().unwrap_or(raw_target);

    if !raw_path.starts_with('/') {
        return Err(ScbError::new(
            ErrorCode::MalformedPath,
            "request path must start with '/'",
        ));
    }

    for byte in raw_path.bytes() {
        if byte == b'\\' || byte < 0x20 || byte == 0x7f {
            return Err(ScbError::new(
                ErrorCode::MalformedPath,
                "request path contains forbidden backslash or control byte",
            ));
        }
    }

    // Validate percent-escapes and reject encoded '/', '\', '?', '#', and control bytes before
    // segment splitting (SCB §6.3).
    let bytes = raw_path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ScbError::new(
                    ErrorCode::MalformedPath,
                    "truncated percent escape in request path",
                ));
            }
            let decoded = decode_hex_byte(bytes[i + 1], bytes[i + 2]).ok_or_else(|| {
                ScbError::new(
                    ErrorCode::MalformedPath,
                    "invalid hex digit in percent escape",
                )
            })?;
            if matches!(decoded, b'/' | b'\\' | b'?' | b'#' | 0x7f) || decoded < 0x20 {
                return Err(ScbError::new(
                    ErrorCode::MalformedPath,
                    "percent-encoded slash, backslash, query/fragment delimiter, or control byte is forbidden in path",
                ));
            }
            i += 3;
        } else {
            i += 1;
        }
    }

    // Decode unreserved bytes per segment and apply RFC 3986 §5.2.4 dot-segment removal,
    // collapsing consecutive `/` separators first per SCB §6.3.
    let had_trailing_slash = raw_path.len() > 1 && raw_path.ends_with('/');
    let mut stack: Vec<String> = Vec::new();
    let mut last_was_dot_action = false;

    for raw_seg in raw_path[1..].split('/').filter(|seg| !seg.is_empty()) {
        let decoded_seg = decode_unreserved_segment(raw_seg)?;
        if is_matrix_dot_segment(&decoded_seg) {
            return Err(ScbError::new(
                ErrorCode::MalformedPath,
                "matrix path-parameter dot segment is forbidden in path",
            ));
        }
        match decoded_seg.as_str() {
            "." => {
                last_was_dot_action = true;
            }
            ".." => {
                let _ = stack.pop();
                last_was_dot_action = true;
            }
            _ => {
                stack.push(decoded_seg);
                last_was_dot_action = false;
            }
        }
    }

    // Wait: RFC 3986 §5.2.4 keeps a trailing slash when input ended in `/`, `/.`, or `/..`
    // (unless stack became empty and we already emit `/`). If raw_path was `/a/.`
    // then `last_was_dot_action` means directory `/a/`; preserve trailing slash if
    // non-empty and originally ended with `/` or dot action.
    if stack.is_empty() {
        return Ok("/".to_owned());
    }

    // Trim an empty trailing segment created by `split('/')` on `/v1/` so we decide
    // cleanly whether a single trailing `/` belongs at the end.
    let mut out = String::new();
    let end_slash =
        had_trailing_slash || (last_was_dot_action && !stack.last().is_some_and(String::is_empty));
    for seg in &stack {
        out.push('/');
        out.push_str(seg);
    }
    if end_slash && !out.ends_with('/') {
        out.push('/');
    }
    Ok(out)
}

fn is_matrix_dot_segment(decoded_seg: &str) -> bool {
    if let Some((base, _)) = decoded_seg.split_once(';') {
        if matches!(base, "." | "..") {
            return true;
        }
    }
    let lower = decoded_seg.to_ascii_lowercase();
    lower.starts_with(".%3b") || lower.starts_with("..%3b")
}

/// Decodes RFC 3986 unreserved percent-encodings (`ALPHA / DIGIT / "-" / "." / "_" / "~"`)
/// inside a single segment while leaving other valid percent-escapes uppercase-normalized.
fn decode_unreserved_segment(seg: &str) -> Result<String, ScbError> {
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let b = decode_hex_byte(bytes[i + 1], bytes[i + 2]).ok_or_else(|| {
                ScbError::new(
                    ErrorCode::MalformedPath,
                    "invalid hex digit in percent escape",
                )
            })?;
            if is_unreserved(b) {
                out.push(char::from(b));
            } else {
                out.push('%');
                out.push(upper_hex(b >> 4));
                out.push(upper_hex(b & 0x0f));
            }
            i += 3;
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    Ok(out)
}

const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

const fn decode_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    let Some(h) = hex_val(hi) else {
        return None;
    };
    let Some(l) = hex_val(lo) else {
        return None;
    };
    Some((h << 4) | l)
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn upper_hex(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

/// Splits a canonical `/...` path or glob pattern into path segments.
///
/// `"/"` produces `[]`, `"/v1/users"` produces `["v1", "users"]`, and `"/v1/users/"`
/// produces `["v1", "users", ""]` so exact matches distinguish terminal `/` while
/// `**` matches both with and without a trailing `/`.
fn split_segments(path: &str) -> Vec<&str> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed.split('/').collect()
}

/// Matches a canonical request path against a segment glob pattern (SCB §6.4).
///
/// Rules:
/// - Pattern and path must both start with `/`.
/// - `**` matches zero or more whole segments anywhere in the pattern
///   (for example `/**`, `/v1/**`, `/**/git-upload-pack`, `/a/**/b`).
/// - Within any other segment, `*` matches zero or more characters inside that
///   single segment (never crossing `/`).
#[must_use]
pub fn segment_glob_match(pattern: &str, canonical_path: &str) -> bool {
    if !pattern.starts_with('/') || !canonical_path.starts_with('/') {
        return false;
    }

    // If pattern explicitly ends with `/` (and isn't `/` or ending in `/**/`),
    // preserve exact trailing-slash requirement only if pattern is not wildcarded;
    // for standard segment matching, split into segments and match with DP.
    let pattern_segments = split_segments(pattern);
    let target_segments = split_segments(canonical_path);

    let m = pattern_segments.len();
    let n = target_segments.len();
    let mut next_row = vec![false; n + 1];
    next_row[n] = true;
    let mut curr_row = vec![false; n + 1];

    for i in (0..m).rev() {
        curr_row.fill(false);
        if pattern_segments[i] == "**" {
            curr_row[n] = next_row[n];
            for j in (0..n).rev() {
                curr_row[j] = next_row[j] || curr_row[j + 1];
            }
        } else {
            for j in (0..n).rev() {
                if single_segment_glob(pattern_segments[i], target_segments[j]) {
                    curr_row[j] = next_row[j + 1];
                }
            }
        }
        std::mem::swap(&mut curr_row, &mut next_row);
    }

    next_row[0]
}

fn single_segment_glob(pattern: &str, value: &str) -> bool {
    if value.is_empty() {
        return pattern.is_empty();
    }
    let p = pattern.as_bytes();
    let v = value.as_bytes();
    let mut pi = 0;
    let mut vi = 0;
    let mut star_pi: Option<usize> = None;
    let mut match_vi = 0;

    while vi < v.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            match_vi = vi;
            pi += 1;
        } else if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_vi += 1;
            vi = match_vi;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_traversal_and_percent_dot() {
        assert_eq!(
            canonicalize_path("/v1/ok/../../admin/users").unwrap(),
            "/admin/users"
        );
        assert_eq!(
            canonicalize_path("/v1/ok/%2e%2e/%2e%2e/admin/users").unwrap(),
            "/admin/users"
        );
        assert_eq!(
            canonicalize_path("//admin///users").unwrap(),
            "/admin/users"
        );
        assert_eq!(canonicalize_path("/./a/./b/..").unwrap(), "/a/");
        assert_eq!(canonicalize_path("/a/b?foo=bar").unwrap(), "/a/b");
        assert_eq!(canonicalize_path("/../../x").unwrap(), "/x");
        assert_eq!(canonicalize_path("/").unwrap(), "/");
    }

    #[test]
    fn canonicalize_rejects_encoded_slashes_backslashes_and_nul() {
        for bad in [
            "/v1/ok%2fadmin",
            "/v1/ok%2Fadmin",
            "/v1/ok%5cadmin",
            "/v1/ok%5Cadmin",
            "/v1/ok\\admin",
            "/v1/ok%00admin",
            "/v1/ok%3fadmin=1",
            "/v1/ok%3Fadmin=1",
            "/v1/ok%23frag",
            "/v1/ok%0aheader",
            "/v1/ok%7fdel",
            "/v1/ok/..;foo=bar/admin",
            "/v1/ok/.;foo=bar/admin",
            "/v1/ok/%2e%2e;foo=bar/admin",
            "/v1/ok/%2e%2e%3bfoo=bar/admin",
            "/v1/%2",
            "/v1/public#../../admin",
            "/v1/caf\u{00e9}",
            "relative/path",
        ] {
            let err = canonicalize_path(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::MalformedPath, "input: {bad}");
        }
    }

    #[test]
    fn segment_glob_matching() {
        assert!(segment_glob_match("/**", "/"));
        assert!(segment_glob_match("/**", "/a/b/c"));
        assert!(segment_glob_match("/v1/**", "/v1"));
        assert!(segment_glob_match("/v1/**", "/v1/"));
        assert!(segment_glob_match("/v1/**", "/v1/users/123"));
        assert!(!segment_glob_match("/v1/**", "/admin/users"));
        assert!(!segment_glob_match("/v1/item", "/v1/item/"));
        assert!(!segment_glob_match("/v1/item/", "/v1/item"));
        assert!(segment_glob_match("/v1/item/", "/v1/item/"));
        assert!(segment_glob_match(
            "/repos/*/*",
            "/repos/vercel/guest-sandbox"
        ));
        assert!(!segment_glob_match(
            "/repos/*/*",
            "/repos/vercel/guest-sandbox/issues"
        ));
        assert!(segment_glob_match(
            "/**/git-upload-pack",
            "/org/repo.git/git-upload-pack"
        ));
        assert!(segment_glob_match(
            "/**/git-upload-pack",
            "/git-upload-pack"
        ));
        assert!(segment_glob_match("/v1/items-*", "/v1/items-42"));
        assert!(!segment_glob_match("/v1/*", "/v1/"));
        assert!(!segment_glob_match("/v1/*/*", "/v1/foo/"));
        assert!(!segment_glob_match("/v1/*", "/v1"));
        assert!(segment_glob_match("/v1/items-*", "/v1/items-"));
    }
}
