//! Second line of redaction for exported text. The harness already removes
//! the secrets it knows by value; this removes anything shaped like one.

use std::sync::LazyLock;

use regex::Regex;

const REDACTED: &str = "[REDACTED]";

/// API keys, forge tokens, JWTs, bearer and basic headers, AWS key ids,
/// URL passwords and private keys.
const PATTERN: &str = concat!(
    r"(?s:-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z))",
    r"|sk-[A-Za-z0-9_\-]{16,}",
    r"|AIza[0-9A-Za-z_\-]{30,}",
    r"|gh[pousr]_[A-Za-z0-9]{16,}",
    r"|github_pat_[A-Za-z0-9_]{20,}",
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}",
    r"|ABSK[A-Za-z0-9+/=]{20,}",
    r"|eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
    r"|(?i:bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}",
    r"|://[^/\s:@'\x22]+:[^/\s@'\x22]+@",
);

static SECRETS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(PATTERN).ok());

/// `text` without anything shaped like a secret, in linear time.
#[must_use]
pub(super) fn redact(text: &str) -> String {
    // Without the pattern nothing may leave.
    SECRETS.as_ref().map_or_else(
        || REDACTED.to_owned(),
        |secrets| secrets.replace_all(text, REDACTED).into_owned(),
    )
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
}
