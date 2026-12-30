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
    String::from_utf8_lossy(&factory_core::percent_encoding::decode_rfc3986(raw)).into_owned()
}

/// Whether a percent-decoded query parameter key is allowlisted for
/// `provider`. Allowlisting prevents field-selection (`fields`) and
/// system-parameter (`$ct`, `$httpMethod`, `key`) smuggling.
fn is_allowed_query_key(provider: Provider, key: &str) -> bool {
    match provider {
        Provider::Google => key == "alt",
        Provider::Anthropic | Provider::OpenAi | Provider::OpenRouter | Provider::Bedrock => false,
    }
}

/// Filters the query string to only allowlisted parameters for `provider`,
/// decoding each key before comparison so percent-encoded spellings cannot
/// slip through.
fn filter_query(provider: Provider, query: Option<&str>) -> Option<String> {
    let query = query?;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let raw_key = pair.split('=').next().unwrap_or(pair);
            let key = decoded_query_key(raw_key);
            is_allowed_query_key(provider, &key)
        })
        .collect();
    (!kept.is_empty()).then(|| kept.join("&"))
}

/// Whether a lowercased request header name is allowlisted for `provider`.
/// Allowlisting stops sandbox-supplied headers such as `x-goog-fieldmask`,
/// `openai-organization`, `openai-project`, `x-amz-*`, or credentials from
/// ever reaching the upstream.
fn is_allowed_request_header(provider: Provider, lower: &str) -> bool {
    if matches!(
        lower,
        "accept"
            | "content-type"
            | "user-agent"
            | "cache-control"
            | "x-request-id"
            | "idempotency-key"
    ) {
        return true;
    }
    match provider {
        Provider::Anthropic => matches!(lower, "anthropic-version" | "anthropic-beta"),
        Provider::OpenAi => lower == "openai-beta",
        Provider::OpenRouter => matches!(lower, "http-referer" | "x-title"),
        Provider::Google => lower == "x-goog-api-client",
        Provider::Bedrock => false,
    }
}

/// Builds upstream request headers: forwards only allowlisted headers (never
/// credentials, hop-by-hop, `Connection`-listed, `accept-encoding`, or
/// provider-specific modifiers like `x-goog-fieldmask`), then injects
/// `Accept-Encoding: identity` and the real provider credential.
pub(super) fn build_upstream_headers(
    headers: &HeaderMap,
    provider: Provider,
    config: &ProviderConfig,
) -> HeaderMap {
    let connection_headers = connection_header_names(headers);
    let mut upstream_headers = HeaderMap::new();
    for (name, value) in headers {
        let lower = name.as_str();
        if !is_allowed_request_header(provider, lower)
            || Provider::is_credential_header(lower)
            || is_hop_by_hop_header(lower)
            || connection_headers.iter().any(|listed| listed == lower)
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
    url.set_query(filter_query(provider, parts.uri.query()).as_deref());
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
