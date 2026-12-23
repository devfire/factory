//! Builds the outbound provider request: URL, headers and signature.

use axum::body::Body;
use axum::http::{HeaderMap, Method, Response, StatusCode};

use super::provider::{BedrockAuth, Provider, ProviderConfig};
use super::server::error_response;

/// RFC 9110 hop-by-hop headers: meaningful only to one transport hop, so
/// they must never be forwarded to the upstream (or relayed back).
pub(super) fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "content-length"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Header names listed inside Connection are hop-by-hop too (RFC 9110
/// section 7.6.1); collect them lowercased so the forward loop strips them.
pub(super) fn connection_header_names(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("connection")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

/// Percent-decodes a query key name for comparison only (never re-encoded
/// or forwarded), so encoded spellings of key cannot slip through.
fn decoded_query_key(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = match (bytes.get(i), bytes.get(i + 1), bytes.get(i + 2)) {
            (Some(b'%'), Some(&hi), Some(&lo)) => {
                match ((hi as char).to_digit(16), (lo as char).to_digit(16)) {
                    (Some(hi), Some(lo)) => u8::try_from(hi * 16 + lo).ok(),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(byte) = decoded {
            out.push(byte);
            i += 3;
        } else if let Some(&byte) = bytes.get(i) {
            out.push(byte);
            i += 1;
        } else {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Query string with every key parameter removed, case- and
/// percent-encoding-insensitively (KEY= and %6bey= both strip), along with
/// `$`-prefixed system parameters, which can override how Google reads the
/// inspected body (`$ct`, `$httpMethod`).
fn strip_api_key_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let raw_key = pair.split('=').next().unwrap_or(pair);
            let key = decoded_query_key(raw_key);
            !key.eq_ignore_ascii_case("key") && !key.starts_with('$')
        })
        .collect();
    (!kept.is_empty()).then(|| kept.join("&"))
}

/// Builds upstream request headers: strips credential, hop-by-hop,
/// `accept-encoding`, and `OpenAI` org/project headers, then injects the
/// real provider credential.
pub(super) fn build_upstream_headers(
    headers: &HeaderMap,
    provider: Provider,
    config: &ProviderConfig,
) -> HeaderMap {
    let connection_headers = connection_header_names(headers);
    let mut upstream_headers = HeaderMap::new();
    for (name, value) in headers {
        let lower = name.as_str();
        if Provider::is_credential_header(lower)
            || is_hop_by_hop_header(lower)
            || lower == "accept-encoding"
            || connection_headers.iter().any(|listed| listed == lower)
            || matches!(lower, "openai-organization" | "openai-project")
            // Sandbox-supplied `x-amz-*` must never ride unsigned into a
            // SigV4-signed Bedrock request: `sigv4_sign_headers` skips
            // them all, so stripping here is the only thing keeping them
            // out of the signed request.
            || (provider == Provider::Bedrock && lower.starts_with("x-amz-"))
        {
            continue;
        }
        upstream_headers.append(name.clone(), value.clone());
    }
    // Explicitly advertise only identity encoding: omitting
    // `Accept-Encoding` (RFC 9110 12.5.3) would still permit upstream
    // compressing, which this client cannot decompress or price.
    upstream_headers.insert(
        axum::http::header::ACCEPT_ENCODING,
        axum::http::HeaderValue::from_static("identity"),
    );
    provider.inject_auth(&mut upstream_headers, &config.api_key);
    upstream_headers
}

/// SigV4-signs a Bedrock request in-place with the grant's federated credentials.
fn sign_bedrock_request(
    method: &Method,
    url: &url::Url,
    upstream_headers: &mut HeaderMap,
    body_bytes: &[u8],
    bedrock: &BedrockAuth,
) {
    let header_pairs: Vec<(String, String)> = upstream_headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let now: chrono::DateTime<chrono::Utc> = std::time::SystemTime::now().into();
    let signed = factory_core::llm_bedrock::sigv4_sign_headers(
        method.as_str(),
        url,
        &header_pairs,
        body_bytes,
        &bedrock.caller_credentials(),
        &bedrock.region,
        "bedrock",
        now,
    );
    for (name, value) in signed {
        if let (Ok(header_name), Ok(header_value)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            axum::http::HeaderValue::from_str(&value),
        ) {
            upstream_headers.insert(header_name, header_value);
        }
    }
}

/// Builds the fixed-origin upstream URL and headers for a provider
/// route: allowlisted path, real key injected, sandbox credential
/// headers consumed, hop-by-hop headers cut, and Bedrock requests
/// SigV4-signed with the grant's federated credentials (the signature
/// covers method, URL incl. query, headers, and body hash, so it can
/// only be computed per request).
pub(super) fn build_upstream_target(
    provider: Provider,
    config: &ProviderConfig,
    parts: &axum::http::request::Parts,
    rest: &str,
    body_bytes: &[u8],
) -> Result<(url::Url, HeaderMap), Response<Body>> {
    let mut url = config.upstream_base.clone();
    url.set_path(&format!("{}/{}", url.path().trim_end_matches('/'), rest));
    url.set_query(strip_api_key_query(parts.uri.query()).as_deref());
    let mut upstream_headers = build_upstream_headers(&parts.headers, provider, config);
    // Every POST route takes JSON; the upstream must read the body the way
    // the proxy's model and hosted-tool checks did.
    if parts.method == Method::POST {
        upstream_headers.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
    }
    if provider == Provider::Bedrock {
        let Some(bedrock) = &config.bedrock else {
            return Err(error_response(
                StatusCode::BAD_GATEWAY,
                "provider not configured",
            ));
        };
        sign_bedrock_request(
            &parts.method,
            &url,
            &mut upstream_headers,
            body_bytes,
            bedrock,
        );
    }
    Ok((url, upstream_headers))
}
