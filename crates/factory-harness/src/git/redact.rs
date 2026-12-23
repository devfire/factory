//! Secret scrubbing for git errors and detection of credentialed URLs.

/// Redact URL userinfo and truncate for error messages (issue #12).
fn redact_stderr(stderr: &str) -> String {
    // Mask `scheme://user:pass@` userinfo, then bound size so hostile output
    // cannot grow the error indefinitely.
    redact_userinfo(stderr).chars().take(512).collect()
}

/// RFC 3986 percent-encoding of bytes outside the unreserved set so a
/// brokered token containing reserved characters (`/`, `+`, `=`, etc.) is
/// still scrubbed if git/libcurl echoes its URL-encoded form in stderr.
fn percent_encode_secret(secret: &str, uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };
    let mut out = String::with_capacity(secret.len());
    for byte in secret.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            if let Some(&hi) = hex.get(usize::from(byte >> 4)) {
                out.push(char::from(hi));
            }
            if let Some(&lo) = hex.get(usize::from(byte & 0x0f)) {
                out.push(char::from(lo));
            }
        }
    }
    out
}

/// Scrub the brokered token wherever git echoes it (raw or
/// percent-encoded, not only in URL userinfo — issue #80), then apply
/// [`redact_stderr`]. Scrubbing runs before truncation so a token
/// straddling the 512-char bound cannot leak a prefix.
pub(super) fn git_stderr(stderr: &str, token: Option<&str>) -> String {
    let scrubbed = match token {
        Some(secret) if !secret.is_empty() => {
            let mut s = factory_core::forge::scrub_secret(stderr, secret);
            let encoded_upper = percent_encode_secret(secret, true);
            if encoded_upper != secret {
                s = factory_core::forge::scrub_secret(&s, &encoded_upper);
                let encoded_lower = percent_encode_secret(secret, false);
                if encoded_lower != encoded_upper {
                    s = factory_core::forge::scrub_secret(&s, &encoded_lower);
                }
            }
            s
        }
        Some(_) | None => stderr.to_owned(),
    };
    redact_stderr(&scrubbed)
}

fn redact_userinfo(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut segments = s.split("://");
    if let Some(first) = segments.next() {
        result.push_str(first);
        for seg in segments {
            result.push_str("://");
            let auth_end = seg
                .find(|c: char| matches!(c, '/' | '?' | '#' | '\'' | '"') || c.is_whitespace())
                .unwrap_or(seg.len());
            if let Some((authority, rest)) = seg.split_at_checked(auth_end)
                && let Some((_userinfo, host)) = authority.rsplit_once('@')
            {
                result.push_str("***@");
                result.push_str(host);
                result.push_str(rest);
                continue;
            }
            result.push_str(seg);
        }
    }
    result
}

/// Whether `url` embeds credentials (mirror of API `validate_repo_url`);
/// scp-like `git@host:path` carries no password, returns `false`.
pub(super) fn url_embeds_credentials(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    match parsed.scheme() {
        "http" | "https" => !parsed.username().is_empty() || parsed.password().is_some(),
        // `ssh://git@host/...` is fine; only a password is a credential.
        _ => parsed.password().is_some(),
    }
}

/// Whether config text sets a credentialed remote `url`.
pub(super) fn git_config_has_credentialed_remote(config: &str) -> bool {
    config.lines().any(|line| {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            return false;
        }
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        key.trim().eq_ignore_ascii_case("url") && url_embeds_credentials(value.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_credentials_in_repo_url_are_detected() {
        for url in [
            "https://token@github.com/org/repo.git",
            "https://user:pass@github.com/org/repo.git",
            "https://oauth2:secret@gitlab.com/g/p.git",
            "ssh://user:pass@github.com/org/repo.git",
        ] {
            assert!(url_embeds_credentials(url), "{url}");
        }
        for url in [
            "https://github.com/org/repo.git",
            "ssh://git@github.com/org/repo.git",
            "git@github.com:org/repo.git",
            // '@' in the path is not userinfo.
            "https://github.com/org/repo@2.git",
        ] {
            assert!(!url_embeds_credentials(url), "{url}");
        }
    }

    #[test]
    fn git_config_with_credentialed_origin_is_detected() {
        let clean = "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n";
        assert!(!git_config_has_credentialed_remote(clean));
        let credentialed =
            "[remote \"origin\"]\n\turl = https://oauth2:canary-secret@gitlab.com/g/p.git\n";
        assert!(git_config_has_credentialed_remote(credentialed));
    }

    #[test]
    fn raw_and_encoded_tokens_are_scrubbed_from_git_stderr() {
        let out = git_stderr(
            "fatal: token -n canary-secret echoed raw, not in a URL",
            Some("-n canary-secret"),
        );
        assert!(!out.contains("canary-secret"), "{out}");
        // Reserved-char token echoed raw, uppercase %XX, and lowercase %xx.
        let tok = "ghs_a/b+c=d";
        let out = git_stderr(
            "fatal: raw ghs_a/b+c=d upper ghs_a%2Fb%2Bc%3Dd lower ghs_a%2fb%2bc%3dd",
            Some(tok),
        );
        assert!(
            !out.contains("ghs_a") && !out.contains("%2F") && !out.contains("%2f"),
            "{out}"
        );
        // Token straddling the 512-char truncation bound must not leak a prefix.
        let prefix = "x".repeat(505);
        let straddling = format!("{prefix}super-secret-canary-token");
        let out = git_stderr(&straddling, Some("super-secret-canary-token"));
        assert!(!out.contains("super"), "{out}");
        assert!(out.ends_with("***"), "{out}");
        // URL userinfo is still masked (including `@` inside a password),
        // while `@` in a query string is preserved.
        let out = git_stderr("fatal: https://oauth2:p@ss@example.com/r.git", None);
        assert!(
            !out.contains("oauth2") && !out.contains("ss") && out.contains("***@example.com/r.git"),
            "{out}"
        );
        let out = git_stderr("fatal: https://example.com?email=a@b.com", None);
        assert_eq!(out, "fatal: https://example.com?email=a@b.com");
    }

    #[test]
    fn userinfo_is_redacted_in_errors() {
        let out = redact_stderr("fatal: https://oauth2:secret@example.com/r.git");
        assert!(!out.contains("secret"));
        assert!(out.contains("***@example.com"));
    }
}
