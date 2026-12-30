//! RFC 9728 PRM + RFC 8414/OIDC discovery with operator-profile short-circuit.

use factory_core::mcp::McpEndpointUrl;
use factory_core::mcp_oauth::{OperatorOAuthClient, resolve_oauth_scopes};
use serde::{Deserialize, de::DeserializeOwned};
use url::Url;

use super::{McpOAuthError, McpOAuthHttpClient, read_capped};

/// Resolved OAuth plan: endpoints + scopes + (non-secret) client identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpOAuthPlan {
    pub issuer: String,
    pub resource: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub scopes: Option<String>,
    /// Operator profile name when a profile supplied the client; `None` for DCR.
    pub operator_profile: Option<String>,
    pub client_id: Option<String>,
    /// RFC 9207 support reported by the AS metadata, if discovery saw it.
    pub authorization_response_iss_parameter_supported: Option<bool>,
}

#[derive(Deserialize)]
struct Prm {
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct AsMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
    /// RFC 9207: whether the AS returns an iss parameter on the callback.
    #[serde(default)]
    authorization_response_iss_parameter_supported: Option<bool>,
}

fn well_known_url(base: &Url, kind: &str) -> Url {
    // Insert `/.well-known/<kind>` between origin and the base path (RFC 8414 §3).
    let mut u = base.clone();
    let path = base.path().trim_end_matches('/');
    u.set_path(&format!("/.well-known/{kind}{path}"));
    u.set_query(None);
    u
}

/// Extracts one `key="value"` (or bare `key=value`) parameter from a
/// `WWW-Authenticate: Bearer ...` header value.
fn extract_header_param(headers: &reqwest::header::HeaderMap, key: &str) -> Option<String> {
    let value = headers
        .get(reqwest::header::WWW_AUTHENTICATE)?
        .to_str()
        .ok()?;
    let needle = format!("{key}=");
    let idx = value.find(&needle)?;
    let rest = &value[idx + needle.len()..];
    if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"')?;
        Some(quoted[..end].to_owned())
    } else {
        let end = rest.find([',', ' ', '\t']).unwrap_or(rest.len());
        let token = &rest[..end];
        (!token.is_empty()).then_some(token.to_owned())
    }
}

fn extract_resource_metadata(headers: &reqwest::header::HeaderMap) -> Option<String> {
    extract_header_param(headers, "resource_metadata")
}

/// The `scope` the resource server asks for in `WWW-Authenticate` (#522):
/// space-separated and preferred over PRM `scopes_supported`.
fn extract_header_scope(headers: &reqwest::header::HeaderMap) -> Option<Vec<String>> {
    let scopes: Vec<String> = extract_header_param(headers, "scope")?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    (!scopes.is_empty()).then_some(scopes)
}

/// Fetches one metadata candidate; `Ok(None)` means nothing usable is served there.
///
/// # Errors
/// The parse error when a successful response is not the expected document, so
/// callers can try the next candidate and report it only if none works.
async fn fetch_metadata<T: DeserializeOwned>(
    client: &McpOAuthHttpClient,
    url: &Url,
) -> Result<Option<T>, serde_json::Error> {
    let Ok(resp) = client.get(url).await else {
        return Ok(None);
    };
    if !resp.status().is_success() {
        return Ok(None);
    }
    let Ok(body) = read_capped(resp).await else {
        return Ok(None);
    };
    serde_json::from_slice(&body).map(Some)
}

async fn fetch_prm(
    client: &McpOAuthHttpClient,
    endpoint: &Url,
) -> Result<(Option<Prm>, Option<Vec<String>>), McpOAuthError> {
    let mut candidates: Vec<Url> = Vec::new();
    let mut header_scope = None;
    // Only the status and headers matter: the body may be an endless event stream.
    let probe = client.get(endpoint).await?;
    if probe.status() == reqwest::StatusCode::UNAUTHORIZED {
        header_scope = extract_header_scope(probe.headers());
        if let Some(meta) = extract_resource_metadata(probe.headers())
            && let Ok(u) = Url::parse(&meta)
        {
            candidates.push(u);
        }
    }
    drop(probe);
    candidates.push(well_known_url(endpoint, "oauth-protected-resource"));
    // Root fallback: origin + /.well-known/oauth-protected-resource
    let mut root = endpoint.clone();
    root.set_path("/.well-known/oauth-protected-resource");
    root.set_query(None);
    let is_root_candidate = !candidates.contains(&root);
    if is_root_candidate {
        candidates.push(root.clone());
    }

    let mut invalid = None;
    for url in candidates {
        let prm: Prm = match fetch_metadata(client, &url).await {
            Ok(Some(prm)) => prm,
            Ok(None) => continue,
            Err(e) => {
                invalid.get_or_insert(e);
                continue;
            }
        };
        // RFC 9728 §3.3: resource must identify this endpoint. The root
        // document names the origin, which is a prefix of the endpoint.
        let want = endpoint.as_str().trim_end_matches('/');
        let got = prm.resource.trim_end_matches('/');
        let origin = endpoint.origin().ascii_serialization();
        let is_root = url == root;
        if got != want && !(is_root && got == origin.trim_end_matches('/')) {
            return Err(McpOAuthError::Discovery(format!(
                "protected resource metadata resource `{}` does not match endpoint `{endpoint}`",
                prm.resource
            )));
        }
        return Ok((Some(prm), header_scope));
    }
    match invalid {
        Some(e) => Err(McpOAuthError::Discovery(format!(
            "invalid protected resource metadata: {e}"
        ))),
        None => Ok((None, header_scope)),
    }
}

async fn fetch_as_metadata(
    client: &McpOAuthHttpClient,
    issuer: &str,
) -> Result<AsMetadata, McpOAuthError> {
    let issuer_url =
        Url::parse(issuer).map_err(|_| McpOAuthError::Discovery("invalid issuer".into()))?;
    let mut invalid = None;
    // RFC 8414 inserts `/.well-known/<kind>` before the issuer path;
    // OIDC Discovery 1.0 instead appends it, so a path issuer such as
    // `https://idp.example/realms/acme` needs that third candidate too.
    let mut candidates = vec![
        well_known_url(&issuer_url, "oauth-authorization-server"),
        well_known_url(&issuer_url, "openid-configuration"),
    ];
    let issuer_path = issuer_url.path().trim_end_matches('/');
    if !issuer_path.is_empty() {
        let mut appended = issuer_url.clone();
        appended.set_path(&format!("{issuer_path}/.well-known/openid-configuration"));
        appended.set_query(None);
        candidates.push(appended);
    }
    for url in candidates {
        let meta: AsMetadata = match fetch_metadata(client, &url).await {
            Ok(Some(meta)) => meta,
            Ok(None) => continue,
            Err(e) => {
                invalid.get_or_insert(e);
                continue;
            }
        };
        if meta.issuer != issuer {
            return Err(McpOAuthError::Discovery(format!(
                "authorization server issuer `{}` does not match expected `{issuer}` (verbatim)",
                meta.issuer
            )));
        }
        let s256 = meta
            .code_challenge_methods_supported
            .as_ref()
            .is_some_and(|m| m.iter().any(|v| v == "S256"));
        if !s256 {
            return Err(McpOAuthError::Discovery(
                "authorization server does not advertise PKCE S256".into(),
            ));
        }
        for ep in [&meta.authorization_endpoint, &meta.token_endpoint] {
            let u = Url::parse(ep)
                .map_err(|_| McpOAuthError::Discovery("invalid AS endpoint".into()))?;
            client.check_url(&u)?;
        }
        return Ok(meta);
    }
    Err(McpOAuthError::Discovery(match invalid {
        Some(e) => format!("invalid authorization server metadata: {e}"),
        None => format!("no authorization server metadata for issuer `{issuer}`"),
    }))
}

/// Resolve the OAuth plan for an MCP endpoint.
///
/// `explicit_profile` is the server row's `oauth_client_profile` looked up by the
/// caller; when `None`, no operator profile applies (issue #309: a server's own
/// PRM may not select one — an operator profile only ever comes from admin
/// configuration). Strict binding: an explicit profile whose issuer is not in the
/// PRM's `authorization_servers` (verbatim) fails closed.
///
/// # Errors
/// Returns [`McpOAuthError`] on resource/issuer mismatch, missing S256, or transport failure.
pub async fn resolve_mcp_oauth_plan(
    client: &McpOAuthHttpClient,
    endpoint: &McpEndpointUrl,
    explicit_profile: Option<&OperatorOAuthClient>,
    server_scopes: Option<&str>,
) -> Result<McpOAuthPlan, McpOAuthError> {
    resolve_plan_inner(client, endpoint.url(), explicit_profile, server_scopes).await
}

/// URL variant of [`resolve_mcp_oauth_plan`] for callers that already validated
/// the endpoint (and for test-support wiremock endpoints).
/// # Errors
/// Same as [`resolve_mcp_oauth_plan`].
pub async fn resolve_mcp_oauth_plan_for_url(
    client: &McpOAuthHttpClient,
    endpoint: &Url,
    explicit_profile: Option<&OperatorOAuthClient>,
    server_scopes: Option<&str>,
) -> Result<McpOAuthPlan, McpOAuthError> {
    resolve_plan_inner(client, endpoint, explicit_profile, server_scopes).await
}

pub(crate) async fn resolve_plan_inner(
    client: &McpOAuthHttpClient,
    endpoint: &Url,
    explicit_profile: Option<&OperatorOAuthClient>,
    server_scopes: Option<&str>,
) -> Result<McpOAuthPlan, McpOAuthError> {
    let (prm, header_scope) = fetch_prm(client, endpoint).await?;

    // Strict issuer binding for explicit profiles when a PRM exists.
    if let (Some(profile), Some(prm_ref)) = (explicit_profile, prm.as_ref())
        && !prm_ref
            .authorization_servers
            .iter()
            .any(|s| s == &profile.issuer)
    {
        return Err(McpOAuthError::Discovery(format!(
            "operator profile `{}` issuer `{}` is not advertised by the protected resource metadata",
            profile.profile, profile.issuer
        )));
    }

    // No auto-matching (issue #309): the PRM must never grant an operator
    // profile; only the admin's oauth_client_profile names one.
    let profile = explicit_profile;

    let resource = prm
        .as_ref()
        .map_or_else(|| endpoint.as_str().to_owned(), |p| p.resource.clone());
    // #522: the scope the resource server asked for in WWW-Authenticate
    // is preferred over the PRM's scopes_supported.
    let prm_scopes: Option<Vec<String>> =
        header_scope.or_else(|| prm.as_ref().and_then(|p| p.scopes_supported.clone()));

    // Operator-profile short-circuit: explicit endpoints skip RFC 8414 + S256 gate.
    if let Some(p) = profile
        && let (Some(auth_ep), Some(token_ep)) = (&p.authorization_endpoint, &p.token_endpoint)
    {
        let scopes = resolve_oauth_scopes(Some(p), server_scopes, prm_scopes.as_deref())
            .map_err(|e| McpOAuthError::Discovery(e.to_string()))?;
        return Ok(McpOAuthPlan {
            issuer: p.issuer.clone(),
            resource,
            authorization_endpoint: auth_ep.as_str().to_owned(),
            token_endpoint: token_ep.as_str().to_owned(),
            registration_endpoint: None,
            scopes,
            operator_profile: Some(p.profile.clone()),
            client_id: Some(p.client_id.clone()),
            authorization_response_iss_parameter_supported: None,
        });
    }

    let issuer = match profile {
        Some(p) => p.issuer.clone(),
        None => prm
            .as_ref()
            .and_then(|p| p.authorization_servers.first().cloned())
            .ok_or_else(|| {
                McpOAuthError::Discovery(
                    "no protected resource metadata and no operator profile".into(),
                )
            })?,
    };

    let meta = fetch_as_metadata(client, &issuer).await?;
    // #307.5: only the resource (PRM) scopes; AS scopes_supported describes
    // everything the provider offers any client, not this resource.
    // #522: within those, the WWW-Authenticate scope wins.
    let scope_source = prm_scopes.clone();
    let scopes = resolve_oauth_scopes(profile, server_scopes, scope_source.as_deref())
        .map_err(|e| McpOAuthError::Discovery(e.to_string()))?;
    Ok(McpOAuthPlan {
        issuer,
        resource,
        authorization_endpoint: meta.authorization_endpoint,
        token_endpoint: meta.token_endpoint,
        registration_endpoint: meta.registration_endpoint,
        scopes,
        operator_profile: profile.map(|p| p.profile.clone()),
        client_id: profile.map(|p| p.client_id.clone()),
        authorization_response_iss_parameter_supported: meta
            .authorization_response_iss_parameter_supported,
    })
}
