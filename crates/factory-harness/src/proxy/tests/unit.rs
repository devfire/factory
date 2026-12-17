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
fn grant_scope_pins_prefixed_provider_and_model() {
    let available = vec![Provider::Anthropic, Provider::OpenRouter];
    let (providers, model) =
        resolve_grant_scope(Some("openrouter/anthropic/claude-sonnet-4.5"), &available);
    assert_eq!(providers, vec![Provider::OpenRouter]);
    assert_eq!(model.as_deref(), Some("anthropic/claude-sonnet-4.5"));

    let (providers, model) = resolve_grant_scope(Some("deepseek/deepseek-v4"), &available);
    assert_eq!(providers, available);
    assert_eq!(model.as_deref(), Some("deepseek/deepseek-v4"));

    let (providers, model) = resolve_grant_scope(None, &available);
    assert_eq!(providers, available);
    assert_eq!(model, None);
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
