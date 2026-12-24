use super::*;

#[test]
fn redaction_scrubs_canary_secret() {
    let text = format!("leaked {REAL_KEY} and factory-proxy.abc123 in output");
    let secrets = vec![REAL_KEY.to_owned(), "factory-proxy.abc123".to_owned()];
    let scrubbed = redact_secrets(&text, &secrets);
    assert!(!scrubbed.contains(REAL_KEY));
    assert!(!scrubbed.contains("factory-proxy.abc123"));
    assert!(scrubbed.contains(REDACTED));
}

#[test]
fn redaction_longest_first_and_json_keys() {
    // A shorter substring secret (REAL_KEY) must not break a longer one.
    let secrets = vec!["key".to_owned(), REAL_KEY.to_owned()];
    let text = format!("x {REAL_KEY} y key z");
    let scrubbed = redact_secrets(&text, &secrets);
    assert_eq!(scrubbed, format!("x {REDACTED} y key z"));
    let mut value = serde_json::json!({"field": "v", REAL_KEY: 1});
    redact_json_value(&mut value, &secrets);
    let obj = value.as_object().unwrap();
    assert!(obj.keys().all(|k| !k.contains(REAL_KEY)));
    assert!(
        obj.values()
            .all(|v| !v.as_str().unwrap_or("").contains(REAL_KEY))
    );
}

#[test]
fn redact_bytes_preserves_binary_and_replaces_secret_bytes() {
    // Non-UTF-8 bytes pass through unchanged; only secret bytes are replaced.
    let binary = vec![0xff, 0xfe, 0x00, b'x', 0x80];
    let mut input = binary.clone();
    input.extend_from_slice(REAL_KEY.as_bytes());
    input.extend_from_slice(&[0xff, 0x00]);
    let out = redact_bytes(&input, &[REAL_KEY.to_owned()]);
    assert_eq!(&out[..5], &binary[..]);
    assert_eq!(&out[out.len() - 2..], &[0xff, 0x00][..]);
    assert!(
        !out.windows(REAL_KEY.len())
            .any(|w| w == REAL_KEY.as_bytes())
    );
    assert!(
        out.windows(REDACTED.len())
            .any(|w| w == REDACTED.as_bytes())
    );
    // No secrets: identity.
    assert_eq!(redact_bytes(&input, &[]), input);
    // Short secret expands to the placeholder (caller re-checks the cap).
    let expanded = redact_bytes(b"abcd", &["abcd".to_owned()]);
    assert_eq!(expanded, REDACTED.as_bytes());
    assert!(expanded.len() > 4);
}

#[test]
fn bedrock_routes_and_scope() {
    use crate::proxy::response::pricing_for;
    // OpenAI-compatible Bedrock surface only (Phase 3): native
    // InvokeModel routes are not exposed to the sandbox.
    assert!(Provider::Bedrock.route_allowed(
        &axum::http::Method::POST,
        "openai/v1/chat/completions",
        None
    ));
    assert!(!Provider::Bedrock.route_allowed(
        &axum::http::Method::POST,
        "model/amazon.nova-pro-v1:0/invoke",
        None
    ));
    assert_eq!(Provider::from_kind_str("bedrock"), Some(Provider::Bedrock));
    let (providers, model) =
        resolve_grant_scope("bedrock/amazon.nova-pro-v1:0", &[Provider::Bedrock])
            .expect("bedrock scoped");
    assert_eq!(providers, vec![Provider::Bedrock]);
    assert_eq!(model, "amazon.nova-pro-v1:0");
    assert!(matches!(
        resolve_grant_scope("bedrock/amazon.nova-pro-v1:0", &[Provider::OpenAi]),
        Err(GrantScopeError::UnboundProvider {
            provider: Provider::Bedrock,
            ..
        })
    ));
    // Bedrock model ids price from the table.
    for model in [
        "amazon.nova-pro-v1:0",
        "us.amazon.nova-pro-v1:0",
        "anthropic.claude-sonnet-4-5",
        "anthropic.claude-sonnet-4-5-20250929-v1:0",
        "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
        "in.anthropic.claude-haiku-4-5-20251001-v1:0",
        "apac.amazon.nova-lite-v1:0",
        "global.anthropic.claude-opus-4-5-20251101-v1:0",
    ] {
        assert!(pricing_for(model).is_some(), "{model} must be priced");
    }
    // A version the table does not list must not borrow v1 rates.
    assert!(pricing_for("us.amazon.nova-pro-v2:0").is_none());
}

#[test]
fn grant_scope_pins_prefixed_provider_and_model() {
    let available = vec![Provider::Anthropic, Provider::OpenRouter];
    let (providers, model) =
        resolve_grant_scope("openrouter/anthropic/claude-sonnet-4.5", &available).expect("scoped");
    assert_eq!(providers, vec![Provider::OpenRouter]);
    assert_eq!(model, "anthropic/claude-sonnet-4.5");

    // No fuzzy scope: bare ids and vendor prefixes without an explicit
    // provider are rejected, never "any bound provider".
    for selector in [
        "deepseek/deepseek-v4",
        "claude-sonnet-4-5",
        "anthropic/",
        "",
    ] {
        assert_eq!(
            resolve_grant_scope(selector, &available),
            Err(GrantScopeError::MissingProvider {
                model: selector.to_owned(),
            }),
            "selector {selector:?}"
        );
    }
}

#[test]
fn grant_scope_fails_closed_on_unbound_provider() {
    let available = vec![Provider::OpenRouter];
    // Explicit anthropic selector with only OpenRouter materialized: never
    // a reroute (issue #52 Phase 2).
    assert_eq!(
        resolve_grant_scope("anthropic/claude-sonnet-4", &available),
        Err(GrantScopeError::UnboundProvider {
            provider: Provider::Anthropic,
            model: "anthropic/claude-sonnet-4".to_owned(),
        })
    );
    assert_eq!(
        resolve_grant_scope("openrouter/vendor/model", &[]),
        Err(GrantScopeError::NoProvidersBound)
    );
    // The operator-facing message must name both remediation paths, not
    // just restate the failure (regression: local `factory run` failed
    // with only "no LLM providers are bound for this task").
    let message = GrantScopeError::NoProvidersBound.to_string();
    assert!(
        message.contains("FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED"),
        "{message}"
    );
    assert!(
        message.contains("FACTORY_SECRET_DECRYPTION_KEYS"),
        "{message}"
    );
}

#[test]
fn egress_allowlist_parses_and_matches() {
    let entries = parse_egress_allowlist("mcp.example.com, *.mcp.internal:8443, api.other.dev")
        .expect("allowlist parses");
    assert_eq!(entries.len(), 3);
    assert!(entries[0].matches("mcp.example.com", 443));
    assert!(!entries[0].matches("mcp.example.com", 8443));
    assert!(entries[1].matches("a.mcp.internal", 8443));
    assert!(!entries[1].matches("mcp.internal", 8443));
    assert!(!entries[1].matches("a.mcp.internal", 443));
    assert!(EgressHost::parse("https://mcp.example.com").is_err());
    assert!(EgressHost::parse("mcp.example.com:notaport").is_err());
    assert!(EgressHost::parse("").is_err());
}

#[test]
fn egress_wildcard_requires_literal_dot_and_normalizes() {
    let entry = EgressHost::parse("*.Example.COM.").expect("wildcard parses");
    assert!(entry.matches("a.example.com", 443));
    assert!(entry.matches("a.b.example.com", 443));
    assert!(entry.matches("A.EXAMPLE.COM.", 443));
    // No literal dot before the suffix / bare suffix: never a wildcard hit.
    assert!(!entry.matches("evil-example.com", 443));
    assert!(!entry.matches("example.com", 443));
    assert!(!entry.matches("example.com.", 443));

    let exact = EgressHost::parse("MCP.Example.com.").expect("exact parses");
    assert!(exact.matches("mcp.example.com.", 443));
    assert!(exact.matches("MCP.EXAMPLE.COM", 443));
    assert!(!exact.matches("xmcp.example.com", 443));
}

#[test]
fn egress_parse_rejects_broad_or_malformed_entries() {
    for raw in [
        "*",
        "*.com",
        "*.internal",
        "*example.com",
        "example.*.com",
        "*.example.com:0",
        "mcp.example.com:0",
        "mcp.example.com:99999",
        "mcp_example.com",
        "-bad.example.com",
        "bad-.example.com",
        "a..example.com",
        "*.127.0.0.1",
        "user@mcp.example.com",
        "[::1",
        "::1:443:extra",
    ] {
        assert!(EgressHost::parse(raw).is_err(), "expected rejection: {raw}");
    }
    // IP literals (incl. bracketed IPv6) parse; they are refused later, at
    // connect time, by the non-public-address gate — not silently matched.
    let v4 = EgressHost::parse("127.0.0.1:8443").expect("v4 literal parses");
    assert!(v4.matches("127.0.0.1", 8443));
    assert!(!v4.matches("127.0.0.2", 8443));
    let v6 = EgressHost::parse("[::ffff:127.0.0.1]:8443").expect("v6 literal parses");
    assert!(v6.matches("::ffff:127.0.0.1", 8443));
    assert!(v6.matches("[::ffff:127.0.0.1]", 8443));
}

#[test]
fn blocked_egress_ip_covers_non_public_ranges() {
    use std::net::IpAddr;
    let is_blocked_egress_ip = |ip: IpAddr| {
        factory_core::egress::is_always_blocked_ip(ip) || factory_core::egress::is_private_ip(ip)
    };

    for raw in [
        "127.0.0.1",
        "127.5.0.9",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "febf::ffff",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::127.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "2002:7f00:1::1",
        "2001::7f00:1",
    ] {
        let ip: IpAddr = raw.parse().expect("ip parses");
        assert!(is_blocked_egress_ip(ip), "expected blocked: {raw}");
    }
    for raw in [
        "8.8.8.8",
        "1.1.1.1",
        "93.184.216.34",
        "172.32.0.1",
        "100.128.0.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "::ffff:8.8.8.8",
    ] {
        let ip: IpAddr = raw.parse().expect("ip parses");
        assert!(!is_blocked_egress_ip(ip), "expected public: {raw}");
    }
}

#[test]
fn request_model_falls_back_to_first_models_entry() {
    let body = serde_json::json!({ "models": ["gpt-5.2", "gpt-4o"] });
    assert_eq!(
        Provider::OpenRouter.request_model("v1/chat/completions", Some(&body)),
        Some("gpt-5.2".to_owned())
    );
    let empty = serde_json::json!({ "models": [] });
    assert_eq!(
        Provider::OpenRouter.request_model("v1/chat/completions", Some(&empty)),
        None
    );
}

#[test]
fn upstream_headers_force_identity_and_strip_bedrock_amz() {
    let config = ProviderConfig {
        provider: Provider::Bedrock,
        upstream_base: url::Url::parse("https://bedrock-runtime.us-east-1.amazonaws.com")
            .expect("url"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("accept-encoding", "gzip".parse().expect("header"));
    headers.insert("x-amz-date", "20000101T000000Z".parse().expect("header"));
    headers.insert("x-amz-target", "evil".parse().expect("header"));
    headers.insert("x-custom", "kept".parse().expect("header"));
    let upstream = upstream::build_upstream_headers(&headers, Provider::Bedrock, &config);
    assert_eq!(
        upstream
            .get(axum::http::header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("identity")
    );
    assert!(!upstream.contains_key("x-amz-date"));
    assert!(!upstream.contains_key("x-amz-target"));
    assert_eq!(
        upstream.get("x-custom").and_then(|v| v.to_str().ok()),
        Some("kept")
    );
}

#[test]
fn expects_usage_distinguishes_generation_from_discovery_and_count_tokens() {
    assert!(Provider::Anthropic.expects_usage(&Method::POST, "v1/messages"));
    assert!(!Provider::Anthropic.expects_usage(&Method::POST, "v1/messages/count_tokens"));
    assert!(!Provider::Anthropic.expects_usage(&Method::GET, "v1/models"));

    assert!(Provider::OpenAi.expects_usage(&Method::POST, "v1/responses"));
    assert!(Provider::OpenAi.expects_usage(&Method::POST, "v1/chat/completions"));
    assert!(Provider::OpenAi.expects_usage(&Method::POST, "v1/embeddings"));
    assert!(!Provider::OpenAi.expects_usage(&Method::GET, "v1/models/gpt-5.2"));

    assert!(Provider::OpenRouter.expects_usage(&Method::POST, "api/v1/chat/completions"));
    assert!(!Provider::OpenRouter.expects_usage(&Method::GET, "api/v1/models"));

    assert!(Provider::Google.expects_usage(
        &Method::POST,
        "v1beta/models/gemini-2.5-flash:generateContent"
    ));
    assert!(Provider::Google.expects_usage(
        &Method::POST,
        "v1beta/models/gemini-2.5-flash:streamGenerateContent"
    ));
    assert!(
        !Provider::Google
            .expects_usage(&Method::POST, "v1beta/models/gemini-2.5-flash:countTokens")
    );
    assert!(!Provider::Google.expects_usage(&Method::GET, "v1beta/models/gemini-2.5-flash"));

    assert!(Provider::Bedrock.expects_usage(&Method::POST, "openai/v1/chat/completions"));
    assert!(!Provider::Bedrock.expects_usage(&Method::GET, "openai/v1/models"));
}
