use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use secrecy::{ExposeSecret as _, SecretString};
use std::fmt::Write as _;
use url::Url;

use super::REDACTED;

impl std::fmt::Display for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.segment())
    }
}

/// LLM provider reachable through the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provider {
    Anthropic,
    OpenAi,
    OpenRouter,
    Google,
    Bedrock,
}

/// Short-lived federated AWS credentials for one Bedrock grant
/// (issue #52 Phase 3): materialized per task via `sts:AssumeRole`,
/// SigV4-signing every upstream request. Never persisted worker-side.
#[derive(Clone)]
pub struct BedrockAuth {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
    pub region: factory_core::llm_bedrock::AwsRegion,
}

impl std::fmt::Debug for BedrockAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BedrockAuth")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &REDACTED)
            .field("session_token", &REDACTED)
            .field("region", &self.region)
            .finish()
    }
}

impl BedrockAuth {
    /// Every secret-bearing value, for per-task output redaction.
    #[must_use]
    pub fn secret_values(&self) -> Vec<String> {
        let mut values = vec![self.secret_access_key.expose_secret().to_owned()];
        if let Some(token) = &self.session_token {
            values.push(token.expose_secret().to_owned());
        }
        values
    }

    /// Core caller credentials for `SigV4` signing.
    #[must_use]
    pub fn caller_credentials(&self) -> factory_core::llm_bedrock::AwsCallerCredentials {
        factory_core::llm_bedrock::AwsCallerCredentials {
            access_key_id: self.access_key_id.clone(),
            secret_access_key: self.secret_access_key.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl Provider {
    pub const ALL: [Self; 5] = [
        Self::Anthropic,
        Self::OpenAi,
        Self::OpenRouter,
        Self::Google,
        Self::Bedrock,
    ];

    /// Path segment identifying this provider in proxy URLs (`/<segment>/...`).
    #[must_use]
    pub const fn segment(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::OpenRouter => "openrouter",
            Self::Google => "google",
            Self::Bedrock => "bedrock",
        }
    }

    pub(crate) fn from_segment(segment: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.segment() == segment)
    }

    /// Stable index into [`Provider::ALL`]-parallel arrays (usage counters).
    #[must_use]
    pub const fn idx(self) -> usize {
        match self {
            Self::Anthropic => 0,
            Self::OpenAi => 1,
            Self::OpenRouter => 2,
            Self::Google => 3,
            Self::Bedrock => 4,
        }
    }

    /// Maps a tenant connection kind (`llm_providers.kind`, issue #52) to
    /// a proxy provider. `gemini` aliases Google; unknown/federation
    /// kinds (`bedrock`, …) return `None` until Phase 3 materializes them.
    #[must_use]
    pub fn from_kind_str(kind: &str) -> Option<Self> {
        match kind {
            "anthropic" => Some(Self::Anthropic),
            "openai" => Some(Self::OpenAi),
            "openrouter" => Some(Self::OpenRouter),
            "google" | "gemini" => Some(Self::Google),
            "bedrock" => Some(Self::Bedrock),
            _ => None,
        }
    }

    /// Environment variable holding the real key in the worker process.
    #[must_use]
    pub const fn env_var(self) -> &'static str {
        match self {
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::OpenAi => "OPENAI_API_KEY",
            Self::OpenRouter => "OPENROUTER_API_KEY",
            Self::Google => "GEMINI_API_KEY",
            // No env-global key: Bedrock tenant connections are
            // federated per task (Phase 3); `from_env` skips Bedrock.
            Self::Bedrock => "",
        }
    }

    /// Fixed upstream origin (no path) requests are forwarded to.
    #[must_use]
    pub const fn default_upstream(self) -> &'static str {
        match self {
            Self::Anthropic => "https://api.anthropic.com",
            Self::OpenAi => "https://api.openai.com",
            Self::OpenRouter => "https://openrouter.ai",
            Self::Google => "https://generativelanguage.googleapis.com",
            // Region-specific in practice (`bedrock-runtime.<region>…`);
            // tenant configs carry their region's URL. This default is
            // only the placeholder for env-global construction, which
            // Bedrock never takes.
            Self::Bedrock => "https://bedrock-runtime.us-east-1.amazonaws.com",
        }
    }

    /// Suffix appended to the proxy origin to form the `baseUrl` given to `omp`.
    #[must_use]
    pub const fn base_url_suffix(self) -> &'static str {
        match self {
            Self::Anthropic => "",
            Self::OpenAi => "/v1",
            Self::OpenRouter => "/api/v1",
            Self::Google => "/v1beta",
            // Bedrock Runtime's OpenAI-compatible surface lives under
            // `/openai/v1`; omp speaks OpenAI dialect to the proxy and
            // the proxy SigV4-signs it through verbatim.
            Self::Bedrock => "/openai/v1",
        }
    }

    /// Whether `(method, rest)` is an allowed upstream route for this
    /// provider. Exact (method, path) allowlist — no prefix joining: the
    /// only parameterized segment is a single validated model id (plus
    /// `OpenRouter`'s slash-carrying discovery ids, GET only). Generation
    /// routes are POST-only, discovery (`models`) routes GET-only; the
    /// model allowlist check happens separately.
    pub(crate) fn route_allowed(self, method: &Method, rest: &str, query: Option<&str>) -> bool {
        let post = method == Method::POST;
        let get = method == Method::GET;
        if !post && !get {
            return false;
        }
        match self {
            Self::Anthropic => {
                (post && (rest == "v1/messages" || rest == "v1/messages/count_tokens"))
                    || Self::is_models_route(rest, "v1/models", get)
            }
            Self::OpenAi => {
                (post
                    && (rest == "v1/responses"
                        || rest == "v1/chat/completions"
                        || rest == "v1/embeddings"))
                    || Self::is_models_route(rest, "v1/models", get)
            }
            Self::OpenRouter => {
                (post
                    && (rest == "api/v1/responses"
                        || rest == "api/v1/chat/completions"
                        || rest == "api/v1/embeddings"))
                    || (get
                        && (rest == "api/v1/images/models"
                            || rest == "api/v1/videos/models"
                            || rest == "api/v1/embeddings/models"
                            || Self::is_openrouter_models_route(rest)))
            }
            Self::Google => Self::google_route(method, rest, query),
            Self::Bedrock => {
                (post && rest == "openai/v1/chat/completions")
                    || Self::is_models_route(rest, "openai/v1/models", get)
            }
        }
    }

    /// `GET <base>` or `GET <base>/<id>` with a single validated id segment.
    fn is_models_route(rest: &str, base: &str, get: bool) -> bool {
        get && (rest == base
            || rest
                .strip_prefix(base)
                .and_then(|tail| tail.strip_prefix('/'))
                .is_some_and(Self::is_id_segment))
    }

    /// `OpenRouter` model ids contain `/` (`vendor/model`); discovery only.
    fn is_openrouter_models_route(rest: &str) -> bool {
        rest == "api/v1/models"
            || rest
                .strip_prefix("api/v1/models/")
                .is_some_and(|tail| !tail.is_empty() && tail.split('/').all(Self::is_id_segment))
    }

    /// Google routes carry the model in the path:
    /// `GET v1beta/models[/<id>]`, or
    /// `POST v1beta/models/<id>:<verb>` where streaming requires `alt=sse`.
    fn google_route(method: &Method, rest: &str, query: Option<&str>) -> bool {
        for base in ["v1beta/models", "v1/models"] {
            if rest == base {
                return method == Method::GET;
            }
            let Some(tail) = rest.strip_prefix(base).and_then(|t| t.strip_prefix('/')) else {
                continue;
            };
            if method == Method::GET {
                return Self::is_id_segment(tail);
            }
            if method != Method::POST {
                return false;
            }
            let Some((id, verb)) = tail.split_once(':') else {
                return false;
            };
            if !Self::is_id_segment(id) {
                return false;
            }
            return match verb {
                "generateContent" | "countTokens" | "embedContent" => true,
                "streamGenerateContent" => Self::is_sse_alt(query),
                _ => false,
            };
        }
        false
    }

    /// Streaming requires exactly one `alt=sse` parameter; conflicting
    /// duplicates (`alt=sse&alt=json`) are rejected, never first-match wins.
    fn is_sse_alt(query: Option<&str>) -> bool {
        let Some(query) = query else { return false };
        let mut alts = query.split('&').filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (key == "alt").then_some(value)
        });
        alts.next() == Some("sse") && alts.next().is_none()
    }

    /// A single path segment usable as a model id: no slashes, dots-only
    /// segments, or characters that could alter routing upstream.
    fn is_id_segment(segment: &str) -> bool {
        !segment.is_empty()
            && segment.len() <= 128
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    /// Whether an allowed `(method, rest)` is a billable generation/embedding
    /// route whose 2xx responses are expected to report usage (as opposed to
    /// discovery GETs or free `count_tokens` / `countTokens` routes).
    pub(crate) fn expects_usage(self, method: &Method, rest: &str) -> bool {
        if method != Method::POST {
            return false;
        }
        match self {
            Self::Anthropic => rest == "v1/messages",
            Self::OpenAi => matches!(
                rest,
                "v1/responses" | "v1/chat/completions" | "v1/embeddings"
            ),
            Self::OpenRouter => matches!(
                rest,
                "api/v1/responses" | "api/v1/chat/completions" | "api/v1/embeddings"
            ),
            Self::Google => ["v1beta/models/", "v1/models/"].iter().any(|prefix| {
                rest.strip_prefix(prefix)
                    .and_then(|tail| tail.split_once(':'))
                    .is_some_and(|(id, verb)| {
                        Self::is_id_segment(id)
                            && matches!(
                                verb,
                                "generateContent" | "streamGenerateContent" | "embedContent"
                            )
                    })
            }),
            Self::Bedrock => rest == "openai/v1/chat/completions",
        }
    }

    /// Model identifier for an allowed request: from the JSON body, or from
    /// the path for Google (`v1beta/models/<id>:<verb>`).
    pub(crate) fn request_model(
        self,
        rest: &str,
        body_json: Option<&serde_json::Value>,
    ) -> Option<String> {
        if matches!(self, Self::Google) {
            let tail = rest
                .strip_prefix("v1beta/models/")
                .or_else(|| rest.strip_prefix("v1/models/"))?;
            let id = tail.split([':', '/']).next().filter(|s| !s.is_empty())?;
            return Some(id.to_owned());
        }
        body_json
            .and_then(|v| v.get("model"))
            .and_then(serde_json::Value::as_str)
            .filter(|model| !model.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                body_json
                    .and_then(|v| v.get("models"))
                    .and_then(serde_json::Value::as_array)
                    .and_then(|models| models.first())
                    .and_then(serde_json::Value::as_str)
                    .filter(|model| !model.is_empty())
                    .map(ToOwned::to_owned)
            })
    }

    /// Headers that authenticate (or could authenticate) the sandbox to the
    /// proxy/upstream and must be consumed — never forwarded upstream, so
    /// the ephemeral token (or any sandbox-supplied credential) cannot leak
    /// to the provider or a redirected host.
    pub(crate) fn is_credential_header(name: &str) -> bool {
        matches!(
            name,
            "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "x-goog-api-key"
                | "api-key"
                | "x-amz-security-token"
                | "cookie"
        )
    }

    pub(crate) fn inject_auth(self, headers: &mut HeaderMap, key: &SecretString) {
        let value = key.expose_secret();
        match self {
            Self::Anthropic => {
                if let Ok(v) = HeaderValue::from_str(&format!("Bearer {value}")) {
                    headers.insert(axum::http::header::AUTHORIZATION, v);
                }
                if let Ok(v) = HeaderValue::from_str(value) {
                    headers.insert(HeaderName::from_static("x-api-key"), v);
                }
            }
            Self::OpenAi | Self::OpenRouter => {
                if let Ok(v) = HeaderValue::from_str(&format!("Bearer {value}")) {
                    headers.insert(axum::http::header::AUTHORIZATION, v);
                }
            }
            Self::Google => {
                if let Ok(v) = HeaderValue::from_str(value) {
                    headers.insert(HeaderName::from_static("x-goog-api-key"), v);
                }
            }
            // Bedrock authenticates by SigV4, computed per request in
            // the proxy server (depends on method/URL/body/time) — no
            // static header injection here.
            Self::Bedrock => {}
        }
    }
}

/// Real credential + upstream for one provider, held only by the proxy.
#[derive(Clone)]
pub struct ProviderConfig {
    pub provider: Provider,
    pub upstream_base: Url,
    pub api_key: SecretString,
    /// Federated Bedrock credentials (Phase 3); `None` for every
    /// bearer-key provider.
    pub bedrock: Option<BedrockAuth>,
}

impl ProviderConfig {
    /// All secret-bearing values (api key + federated components), for
    /// per-task output redaction.
    #[must_use]
    pub fn secret_values(&self) -> Vec<String> {
        let mut values = vec![self.api_key.expose_secret().to_owned()];
        if let Some(bedrock) = &self.bedrock {
            values.extend(bedrock.secret_values());
        }
        values
    }
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("provider", &self.provider)
            .field("upstream_base", &self.upstream_base.as_str())
            .field("api_key", &REDACTED)
            .field("bedrock", &self.bedrock)
            .finish()
    }
}

impl ProviderConfig {
    /// Loads every provider whose real key is present in the process env.
    #[must_use]
    pub fn from_env() -> Vec<Self> {
        Provider::ALL
            .iter()
            // Bedrock has no env-global key (federated per tenant, Phase 3).
            .filter(|&&provider| provider != Provider::Bedrock)
            .filter_map(|&provider| {
                let key = std::env::var(provider.env_var()).ok()?;
                if key.trim().is_empty() {
                    return None;
                }
                let upstream_base = Url::parse(provider.default_upstream()).ok()?;
                Some(Self {
                    provider,
                    upstream_base,
                    api_key: SecretString::from(key),
                    bedrock: None,
                })
            })
            .collect()
    }
}

/// Renders the per-task `models.yml` pointing every configured provider at
/// the proxy with the ephemeral token as its literal `apiKey`. Contains no
/// real provider key.
#[must_use]
pub fn render_models_yml(proxy_base_url: &str, token: &str, providers: &[Provider]) -> String {
    let mut out = String::from("providers:\n");
    for provider in providers {
        // Writing to a `String` is infallible.
        let write_result = write!(
            out,
            "  {}:\n    baseUrl: {}/{}{}\n    apiKey: {}\n",
            provider.segment(),
            proxy_base_url,
            provider.segment(),
            provider.base_url_suffix(),
            token
        );
        debug_assert!(write_result.is_ok(), "writing to a String cannot fail");
    }
    out
}

/// Why a model selector could not be resolved to a grant scope
/// (issue #52 Phase 2: scope resolution fails closed).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantScopeError {
    #[error(
        "no LLM providers are bound for this task: bind a tenant LLM provider connection to the workflow with `factory workflow bind-llm <workflow> --provider <kind>` (or pass it on an inline run; the worker needs FACTORY_SECRET_DECRYPTION_KEYS), or restart the worker with FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true and a provider key in its environment (OPENROUTER_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY, or GEMINI_API_KEY — loopback `factory dev` trusts these by default) — keys set only in the `factory run` client shell are not visible to the worker"
    )]
    NoProvidersBound,
    #[error(
        "LLM provider `{provider}` named by model selector `{model}` is not bound for this task"
    )]
    UnboundProvider { provider: Provider, model: String },
    #[error(
        "model selector `{model}` must name an explicit provider as `<provider>/<model>` \
         (anthropic, openai, openrouter, google/gemini, or bedrock)"
    )]
    MissingProvider { model: String },
}

/// Resolves the grant scope for a harness model selector, failing closed
/// (issue #52 Phase 2): only an explicit `<provider>/<model>` selector is
/// accepted (including the `gemini` alias and the
/// `openrouter/<vendor>/<model>` disambiguation, where the full remainder
/// is the model id). It pins that provider — [`GrantScopeError::UnboundProvider`]
/// when no credential is materialized for it, never a reroute to another
/// provider — and allows exactly the remainder as the request model.
/// Bare ids and fuzzy vendor prefixes (`meta/…`) are
/// [`GrantScopeError::MissingProvider`]: there is no "any bound provider"
/// scope. An empty available set is [`GrantScopeError::NoProvidersBound`].
///
/// # Errors
/// See [`GrantScopeError`].
pub fn resolve_grant_scope(
    model: &str,
    available: &[Provider],
) -> Result<(Vec<Provider>, String), GrantScopeError> {
    if available.is_empty() {
        return Err(GrantScopeError::NoProvidersBound);
    }
    let Some((prefix, rest)) = model.split_once('/') else {
        return Err(GrantScopeError::MissingProvider {
            model: model.to_owned(),
        });
    };
    let named = if prefix == Provider::OpenRouter.segment() {
        Some(Provider::OpenRouter)
    } else {
        Provider::ALL.iter().copied().find(|p| {
            p.segment() == prefix || (matches!(p, Provider::Google) && prefix == "gemini")
        })
    };
    let Some(provider) = named.filter(|_| !rest.trim().is_empty()) else {
        return Err(GrantScopeError::MissingProvider {
            model: model.to_owned(),
        });
    };
    if available.contains(&provider) {
        Ok((vec![provider], rest.to_owned()))
    } else {
        Err(GrantScopeError::UnboundProvider {
            provider,
            model: model.to_owned(),
        })
    }
}

/// Replaces every occurrence of each secret (len >= 4) in `text`.
#[must_use]
pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    // Longest first: a shorter substring secret must not break matching of
    // a longer one that contains it.
    let mut sorted: Vec<&str> = secrets
        .iter()
        .map(String::as_str)
        .filter(|s| s.len() >= 4)
        .collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let mut out = text.to_owned();
    for secret in sorted {
        out = out.replace(secret, REDACTED);
    }
    out
}

/// Byte-slice version of [`redact_secrets`] for binary artifacts: replaces
/// every occurrence of each secret (len >= 4, longest first) with
/// `[REDACTED]` without UTF-8 lossy conversion, so non-UTF-8 bytes pass
/// through unchanged. The caller must re-check any size cap afterwards —
/// replacing a short secret with the longer placeholder can expand the
/// buffer.
#[must_use]
pub fn redact_bytes(bytes: &[u8], secrets: &[String]) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut sorted: Vec<&[u8]> = secrets
        .iter()
        .map(std::string::String::as_bytes)
        .filter(|s| s.len() >= 4)
        .collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.len()));
    sorted.dedup();
    if sorted.is_empty() {
        return bytes.to_vec();
    }
    let mut current = bytes.to_vec();
    for secret in sorted {
        if !current.windows(secret.len()).any(|w| w == secret) {
            continue;
        }
        let mut out = Vec::with_capacity(current.len());
        let mut i = 0;
        while i < current.len() {
            if current
                .get(i..i.saturating_add(secret.len()))
                .is_some_and(|w| w == secret)
            {
                out.extend_from_slice(REDACTED.as_bytes());
                i = i.saturating_add(secret.len());
            } else if let Some(&byte) = current.get(i) {
                out.push(byte);
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
        current = out;
    }
    current
}

/// Recursively scrubs secret values from JSON string values.
pub fn redact_json_value(value: &mut serde_json::Value, secrets: &[String]) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact_secrets(s, secrets);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, secrets);
            }
        }
        serde_json::Value::Object(map) => {
            // Keys can carry secrets too (e.g. a secret used as a field name).
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if let Some(mut value) = map.remove(&key) {
                    redact_json_value(&mut value, secrets);
                    map.insert(redact_secrets(&key, secrets), value);
                }
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}
