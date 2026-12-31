//! AWS `SigV4` request signing and canonicalization helpers.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac as _};
use secrecy::ExposeSecret as _;
use sha2::{Digest as _, Sha256};
use url::Url;
use zeroize::Zeroizing;

use super::AwsCallerCredentials;
use crate::percent_encoding::{decode_rfc3986, encode_rfc3986};

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// HMAC-SHA256 (RFC 2104) via the `hmac` crate — the four `SigV4` signing
/// keys. The caller keeps secret material in `Zeroizing` wrappers, so
/// intermediate keys are wiped alongside the key schedule above.
///
/// # Panics
///
/// Never: `Hmac::new_from_slice` accepts a key of any length.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC accepts a key of any length, so construction cannot fail.
    #[allow(clippy::expect_used)]
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts a key of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sigv4_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let secret_key = Zeroizing::new(format!("AWS4{secret}"));
    let k_date = Zeroizing::new(hmac_sha256(secret_key.as_bytes(), date.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&k_date[..], region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&k_region[..], service.as_bytes()));
    hmac_sha256(&k_service[..], b"aws4_request")
}

/// Canonical URI: empty path normalizes to `/`.
///
/// For non-S3 services (`single_encode == false`, including Bedrock/STS/IAM),
/// each wire segment is SigV4-encoded directly (`PercentEncodingMode::Double`),
/// so a literal `:` becomes `%3A` and an already-encoded `%3A` becomes `%253A`.
/// For S3 (`single_encode == true`), each segment is percent-decoded first and
/// then encoded once (`PercentEncodingMode::Single`). `/` separators are preserved.
pub(super) fn canonical_uri(path: &str, single_encode: bool) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    let normalized = path
        .split('/')
        .map(|segment| {
            if single_encode {
                encode_rfc3986(&decode_rfc3986(segment))
            } else {
                encode_rfc3986(segment.as_bytes())
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    if normalized.starts_with('/') {
        normalized
    } else {
        format!("/{normalized}")
    }
}

/// Canonical query: each raw name/value is percent-decoded (without `+` -> space)
/// and RFC 3986 normalized once, then sorted by encoded name and encoded value
/// and joined with `&`. A bare flag (`?flag`) canonicalizes to `flag=`.
pub(super) fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                encode_rfc3986(&decode_rfc3986(name)),
                encode_rfc3986(&decode_rfc3986(value)),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Trims leading/trailing whitespace and collapses interior runs of
/// ASCII whitespace to a single space (`trimall` in `SigV4` terms).
pub(super) fn collapse_header_whitespace(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;
    for ch in value.chars() {
        if ch.is_ascii_whitespace() {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

/// Signs one request SigV4-style and returns the headers to set
/// (`X-Amz-Date`, `X-Amz-Content-Sha256`, `X-Amz-Security-Token` when a
/// session token exists, and `Authorization`). `headers` are the
/// request's existing headers (name/value, any case); duplicate names
/// are comma-joined per the canonical-request rules. The `host` header
/// is taken from `url`, never from `headers`.
// The eight parameters are exactly the SigV4 canonical-request inputs;
// grouping them would hide what gets signed.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn sigv4_sign_headers(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: &[u8],
    creds: &AwsCallerCredentials,
    region: &str,
    service: &str,
    now: DateTime<Utc>,
) -> Vec<(String, String)> {
    let date = now.format("%Y%m%d").to_string();
    let amz_date = format!("{}T{}Z", now.format("%Y%m%d"), now.format("%H%M%S"));
    let payload_hash = sha256_hex(body);
    // `host` includes a non-default port; the default port is omitted
    // per the SigV4 canonical-request rules.
    let host = match (url.host_str().unwrap_or_default(), url.port()) {
        (host, Some(port)) => format!("{host}:{port}"),
        (host, None) => host.to_owned(),
    };

    // Canonical headers: signed set = host + x-amz-* we set + caller
    // headers (lowercased, values trimmed, duplicates joined), sorted.
    // The payload-hash header is signed only for S3 (its requirement);
    // other services sign the hash in the canonical request only.
    let mut canonical: Vec<(String, String)> = vec![
        ("host".to_owned(), host),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ];
    if service == "s3" {
        canonical.push(("x-amz-content-sha256".to_owned(), payload_hash.clone()));
    }
    if let Some(token) = &creds.session_token {
        canonical.push((
            "x-amz-security-token".to_owned(),
            token.expose_secret().to_owned(),
        ));
    }
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host" || lower == "authorization" || lower.starts_with("x-amz-") {
            continue;
        }
        canonical.push((lower, collapse_header_whitespace(value)));
    }
    canonical.sort_by(|a, b| a.0.cmp(&b.0));
    let mut merged: Vec<(String, String)> = Vec::with_capacity(canonical.len());
    for (name, value) in canonical {
        match merged.last_mut() {
            Some((last_name, last_value)) if *last_name == name => {
                last_value.push(',');
                last_value.push_str(&value);
            }
            _ => merged.push((name, value)),
        }
    }
    let signed_headers = merged
        .iter()
        .map(|(n, _)| n.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical_headers = String::new();
    for (name, value) in &merged {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value);
        canonical_headers.push('\n');
    }
    let canonical_request = format!(
        "{method}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        canonical_uri(url.path(), service == "s3"),
        canonical_query(url.query().unwrap_or_default())
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signing_key = Zeroizing::new(sigv4_key(
        creds.secret_access_key.expose_secret(),
        &date,
        region,
        service,
    ));
    let signature = hex::encode(hmac_sha256(&signing_key[..], string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={}",
        creds.access_key_id, signature
    );
    let mut out = vec![
        ("x-amz-date".to_owned(), amz_date),
        ("authorization".to_owned(), authorization),
    ];
    if service == "s3" {
        out.push(("x-amz-content-sha256".to_owned(), payload_hash));
    }
    if let Some(token) = &creds.session_token {
        out.push((
            "x-amz-security-token".to_owned(),
            token.expose_secret().to_owned(),
        ));
    }
    out
}
