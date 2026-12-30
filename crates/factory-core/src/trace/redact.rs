//! Second line of redaction for exported text. The harness already removes
//! the secrets it knows by value; this removes anything shaped like one.

use std::sync::LazyLock;

use regex::Regex;

const REDACTED: &str = "[REDACTED]";

/// API keys, forge tokens, JWTs, AWS key ids, URL passwords and private
/// keys. Bearer and basic headers are handled separately below, because
/// the bare words `bearer` and `basic` appear in ordinary prose: a plain
/// word after them ("basic structure") must stay, while a token (which
/// carries a digit or a symbol) must go.
///
/// Every prefixed pattern starts with `\b`: without it `sk-` matches
/// inside ordinary hyphenated names, turning `risk-assessment-pipeline`
/// into `ri[REDACTED]`.
const PATTERN: &str = concat!(
    r"(?s:-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z))",
    r"|\bsk-[A-Za-z0-9_\-]{16,}",
    r"|\bAIza[0-9A-Za-z_\-]{30,}",
    r"|\bgh[pousr]_[A-Za-z0-9]{16,}",
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}",
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}",
    r"|\bABSK[A-Za-z0-9+/=]{20,}",
    r"|\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
    r"|://[^/\s:@'\x22]+:[^/\s@'\x22]+@",
);

static SECRETS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(PATTERN).ok());

static AUTH_HEADER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=\-]{8,})").ok());

/// A token is more than a word: it carries a digit or a symbol of the
/// base64-ish set, where prose (`structure`, `functionality`) carries
/// none. A pure-word argument is kept; either class redacts.
fn looks_like_token(token: &str) -> bool {
    token
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'='))
}

fn redact_auth_headers(text: &str) -> String {
    // Without the pattern nothing may leave.
    let Some(auth) = AUTH_HEADER.as_ref() else {
        return REDACTED.to_owned();
    };
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for caps in auth.captures_iter(text) {
        let (Some(whole), Some(token)) = (caps.get(0), caps.get(2)) else {
            continue;
        };
        if !looks_like_token(token.as_str()) {
            continue;
        }
        let Some(prefix) = text.get(last..whole.start()) else {
            return REDACTED.to_owned();
        };
        out.push_str(prefix);
        out.push_str(REDACTED);
        last = whole.end();
    }
    let Some(rest) = text.get(last..) else {
        return REDACTED.to_owned();
    };
    out.push_str(rest);
    out
}

/// `text` without anything shaped like a secret, in linear time.
#[must_use]
pub(super) fn redact(text: &str) -> String {
    // Without the pattern nothing may leave.
    let Some(secrets) = SECRETS.as_ref() else {
        return REDACTED.to_owned();
    };
    redact_auth_headers(&secrets.replace_all(text, REDACTED))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_shapes_are_removed_and_prose_is_kept() {
        for secret in [
            "sk-ant-api03-abcdefghij0123456789",
            "sk-or-v1-0123456789abcdef0123456789abcdef",
            "AIzaSyA0123456789abcdefghijklmnopqrstu",
            "ghs_0123456789abcdefghij",
            "github_pat_0123456789_abcdefghij0123",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJ4In0.c2ln",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
        ] {
            let out = redact(&format!("key: {secret} done"));
            assert_eq!(out, "key: [REDACTED] done", "{secret}");
        }
        assert_eq!(
            redact("Authorization: Bearer mcp-opaque-token-123"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            redact("git clone https://x-access-token:hunter2@github.com/a/b"),
            "git clone https[REDACTED]github.com/a/b"
        );
        // A key cut off mid-way still goes.
        assert_eq!(redact("-----BEGIN PRIVATE KEY-----\nMIIabc"), "[REDACTED]");
        let prose = "ran 12 tests in src/task-runner.rs: all passed";
        assert_eq!(redact(prose), prose);
    }

    #[test]
    fn hyphenated_names_and_plain_prose_survive() {
        // `sk-` without a word boundary matched inside these names.
        for name in [
            "risk-assessment-pipeline",
            "task-implementation-review",
            "task-documentation-update",
            "disk-usage-monitoring",
        ] {
            assert_eq!(redact(name), name, "{name}");
        }
        // The two workflows must stay distinguishable, not both collapse
        // to one `ta[REDACTED]` trace name.
        assert_ne!(
            redact("task-implementation-review"),
            redact("task-documentation-update")
        );
        for prose in [
            "the basic structure of the module",
            "cover basic functionality",
            "basic validation is covered",
            "Bearer of good structure",
        ] {
            assert_eq!(redact(prose), prose, "{prose}");
        }
    }

    #[test]
    fn auth_headers_with_token_shapes_are_removed() {
        // Digit- and symbol-bearing tokens after bearer/basic still go.
        assert_eq!(
            redact("Authorization: Basic dXNlcjpwYXNz1234"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(redact("Bearer abcdefghij.klmnopqrst"), "[REDACTED]");
        assert_eq!(redact("bearer AbCdEfGh+/123456=="), "[REDACTED]");
        // A standalone `sk-` key (at a word boundary) is still a secret.
        assert_eq!(
            redact("key: sk-abcdefghij0123456789 done"),
            "key: [REDACTED] done"
        );
    }
}
