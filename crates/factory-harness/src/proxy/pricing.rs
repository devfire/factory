//! Built-in model pricing table and operator overrides (`FACTORY_PRICING_JSON`).

use std::collections::HashMap;

use serde::Deserialize;

use super::provider::Provider;
use super::usage::TokenUsage;

/// Environment variable carrying operator JSON pricing overrides.
pub const PRICING_ENV_VAR: &str = "FACTORY_PRICING_JSON";

/// Byte cap on `FACTORY_PRICING_JSON` before JSON parsing.
const MAX_PRICING_JSON_BYTES: usize = 1024 * 1024;
/// Maximum number of model override entries accepted in `FACTORY_PRICING_JSON`.
const MAX_PRICING_ENTRIES: usize = 10_000;

/// Per-model pricing in micro-USD per million tokens. Cache-write rates
/// follow each provider's convention (Anthropic 5-minute cache writes bill
/// at 1.25x input and 1-hour cache writes at 2x input; OpenAI/Google cache
/// writes bill at the input rate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ModelPricing {
    pub(crate) input: u64,
    pub(crate) output: u64,
    pub(crate) cache_read: u64,
    pub(crate) cache_write: u64,
    pub(crate) cache_write_1h: u64,
}

const fn price(input: u64, output: u64, cache_read: u64, cache_write: u64) -> ModelPricing {
    ModelPricing {
        input,
        output,
        cache_read,
        cache_write,
        cache_write_1h: cache_write,
    }
}

const fn price_with_1h(
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
    cache_write_1h: u64,
) -> ModelPricing {
    ModelPricing {
        input,
        output,
        cache_read,
        cache_write,
        cache_write_1h,
    }
}

const fn anthropic_price(input: u64, output: u64) -> ModelPricing {
    price_with_1h(input, output, input / 10, input + input / 4, input * 2)
}

/// Rate for models missing from the pricing table: Claude Opus 4 list price
/// ($15/$75 per `MTok`, 5m cache write $18.75, 1h cache write $30), above
/// standard table entries so an unpriced model exhausts its budget early
/// rather than never.
pub(crate) const FALLBACK_PRICING: ModelPricing = anthropic_price(15_000_000, 75_000_000);

/// Built-in list-price table used to price token usage the provider did not
/// already price itself (only `OpenRouter` reports USD). **Drifts**:
/// providers change prices and add models — operators can override or extend
/// entries via `FACTORY_PRICING_JSON`; unpriced models are charged at
/// [`FALLBACK_PRICING`] (logged once per grant and flagged via
/// `GrantUsageSnapshot::cost_authoritative`).
/// Keys match the id after any provider prefix (`anthropic/claude-…`,
/// `models/gemini-…` are normalized before lookup).
const PRICING_TABLE: &[(&str, ModelPricing)] = &[
    // Anthropic Claude 4.6 / 4.5 / 4.x / 3.x (5m write 1.25x, 1h write 2x, read 0.1x).
    ("claude-sonnet-4-6", anthropic_price(3_000_000, 15_000_000)),
    ("claude-sonnet-4.6", anthropic_price(3_000_000, 15_000_000)),
    ("claude-opus-4-6", anthropic_price(5_000_000, 25_000_000)),
    ("claude-opus-4.6", anthropic_price(5_000_000, 25_000_000)),
    ("claude-sonnet-4-5", anthropic_price(3_000_000, 15_000_000)),
    ("claude-sonnet-4.5", anthropic_price(3_000_000, 15_000_000)),
    ("claude-opus-4-5", anthropic_price(5_000_000, 25_000_000)),
    ("claude-opus-4.5", anthropic_price(5_000_000, 25_000_000)),
    ("claude-haiku-4-5", anthropic_price(1_000_000, 5_000_000)),
    ("claude-haiku-4.5", anthropic_price(1_000_000, 5_000_000)),
    ("claude-sonnet-4-0", anthropic_price(3_000_000, 15_000_000)),
    ("claude-sonnet-4", anthropic_price(3_000_000, 15_000_000)),
    ("claude-opus-4-1", anthropic_price(15_000_000, 75_000_000)),
    ("claude-opus-4.1", anthropic_price(15_000_000, 75_000_000)),
    ("claude-opus-4-0", anthropic_price(15_000_000, 75_000_000)),
    ("claude-opus-4", anthropic_price(15_000_000, 75_000_000)),
    ("claude-3-7-sonnet", anthropic_price(3_000_000, 15_000_000)),
    ("claude-3.7-sonnet", anthropic_price(3_000_000, 15_000_000)),
    ("claude-3-5-sonnet", anthropic_price(3_000_000, 15_000_000)),
    ("claude-3.5-sonnet", anthropic_price(3_000_000, 15_000_000)),
    ("claude-3-5-haiku", anthropic_price(800_000, 4_000_000)),
    ("claude-3.5-haiku", anthropic_price(800_000, 4_000_000)),
    // OpenAI GPT-5.x, GPT-4.x, o-series.
    ("gpt-5.4", price(2_500_000, 15_000_000, 250_000, 2_500_000)),
    ("gpt-5.4-mini", price(750_000, 4_500_000, 75_000, 750_000)),
    ("gpt-5.4-nano", price(200_000, 1_250_000, 20_000, 200_000)),
    (
        "gpt-5.3-codex",
        price(1_750_000, 14_000_000, 175_000, 1_750_000),
    ),
    ("gpt-5.2", price(1_750_000, 14_000_000, 175_000, 1_750_000)),
    (
        "gpt-5.2-codex",
        price(1_750_000, 14_000_000, 175_000, 1_750_000),
    ),
    (
        "gpt-5.2-pro",
        price(21_000_000, 168_000_000, 21_000_000, 21_000_000),
    ),
    ("gpt-5.1", price(1_250_000, 10_000_000, 125_000, 1_250_000)),
    (
        "gpt-5.1-codex",
        price(1_250_000, 10_000_000, 125_000, 1_250_000),
    ),
    ("gpt-5", price(1_250_000, 10_000_000, 125_000, 1_250_000)),
    ("gpt-5-mini", price(250_000, 2_000_000, 25_000, 250_000)),
    ("gpt-5-nano", price(50_000, 400_000, 5_000, 50_000)),
    ("gpt-4.1", price(2_000_000, 8_000_000, 500_000, 2_000_000)),
    ("gpt-4.1-mini", price(400_000, 1_600_000, 100_000, 400_000)),
    ("gpt-4.1-nano", price(100_000, 400_000, 25_000, 100_000)),
    ("gpt-4o", price(2_500_000, 10_000_000, 1_250_000, 2_500_000)),
    ("gpt-4o-mini", price(150_000, 600_000, 75_000, 150_000)),
    ("o3", price(2_000_000, 8_000_000, 500_000, 2_000_000)),
    ("o3-mini", price(1_100_000, 4_400_000, 550_000, 1_100_000)),
    ("o4-mini", price(1_100_000, 4_400_000, 275_000, 1_100_000)),
    // Google Gemini 3.x / 2.5 / 2.0.
    (
        "gemini-3.1-pro-preview",
        price(2_000_000, 12_000_000, 200_000, 2_000_000),
    ),
    (
        "gemini-3-pro-preview",
        price(2_000_000, 12_000_000, 200_000, 2_000_000),
    ),
    (
        "gemini-3-flash-preview",
        price(500_000, 3_000_000, 50_000, 500_000),
    ),
    (
        "gemini-2.5-flash",
        price(300_000, 2_500_000, 30_000, 300_000),
    ),
    (
        "gemini-2.5-flash-lite",
        price(100_000, 400_000, 10_000, 100_000),
    ),
    (
        "gemini-2.5-pro",
        price(1_250_000, 10_000_000, 125_000, 1_250_000),
    ),
    ("gemini-2.0-flash", price(100_000, 400_000, 25_000, 100_000)),
    // Bedrock: Anthropic Claude 4.6 / 4.5 / 4.x, Amazon Nova v1 & v2, DeepSeek R1.
    (
        "anthropic.claude-sonnet-4-6",
        anthropic_price(3_000_000, 15_000_000),
    ),
    (
        "anthropic.claude-opus-4-6",
        anthropic_price(5_000_000, 25_000_000),
    ),
    (
        "anthropic.claude-sonnet-4-5",
        anthropic_price(3_000_000, 15_000_000),
    ),
    (
        "anthropic.claude-opus-4-5",
        anthropic_price(5_000_000, 25_000_000),
    ),
    (
        "anthropic.claude-haiku-4-5",
        anthropic_price(1_000_000, 5_000_000),
    ),
    (
        "anthropic.claude-sonnet-4",
        anthropic_price(3_000_000, 15_000_000),
    ),
    (
        "anthropic.claude-opus-4-1",
        anthropic_price(15_000_000, 75_000_000),
    ),
    (
        "anthropic.claude-opus-4",
        anthropic_price(15_000_000, 75_000_000),
    ),
    (
        "amazon.nova-pro-v1:0",
        price(800_000, 3_200_000, 800_000, 800_000),
    ),
    (
        "amazon.nova-lite-v1:0",
        price(60_000, 240_000, 60_000, 60_000),
    ),
    (
        "amazon.nova-micro-v1:0",
        price(35_000, 140_000, 35_000, 35_000),
    ),
    (
        "amazon.nova-2-pro-v1:0",
        price(1_250_000, 10_000_000, 1_250_000, 1_250_000),
    ),
    (
        "amazon.nova-2-lite-v1:0",
        price(300_000, 2_500_000, 300_000, 300_000),
    ),
    (
        "deepseek.r1-v1:0",
        price(1_350_000, 5_400_000, 1_350_000, 1_350_000),
    ),
];

/// Errors parsing operator-supplied `FACTORY_PRICING_JSON`.
#[derive(Debug, thiserror::Error)]
pub enum PricingConfigError {
    #[error("{PRICING_ENV_VAR} exceeds {MAX_PRICING_JSON_BYTES} bytes")]
    TooLarge,
    #[error("{PRICING_ENV_VAR} contains more than {MAX_PRICING_ENTRIES} entries")]
    TooManyEntries,
    #[error("failed to parse {PRICING_ENV_VAR} as JSON map of model prices: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("invalid model id {model:?} in {PRICING_ENV_VAR}")]
    InvalidModelId { model: String },
    #[error("invalid non-finite or negative price for {model:?}.{field} in {PRICING_ENV_VAR}")]
    InvalidRate { model: String, field: &'static str },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PricingOverrideEntry {
    /// USD per million uncached input tokens.
    input: f64,
    /// USD per million output tokens.
    output: f64,
    /// USD per million cached input read tokens (defaults to `input`).
    cache_read: Option<f64>,
    /// USD per million 5-minute cache write tokens (defaults to `input`).
    cache_write: Option<f64>,
    /// USD per million 1-hour cache write tokens (defaults to `max(cache_write, 2 * input)`).
    cache_write_1h: Option<f64>,
}

/// Operator-overridable model pricing lookup table.
#[derive(Debug, Clone, Default)]
pub(crate) struct PricingTable {
    overrides: HashMap<String, ModelPricing>,
}

impl PricingTable {
    /// Built-in pricing table with no operator overrides.
    #[must_use]
    pub(crate) fn builtin() -> Self {
        Self::default()
    }

    /// Loads operator overrides from `FACTORY_PRICING_JSON` when set and non-empty.
    pub(crate) fn from_env() -> Result<Self, PricingConfigError> {
        match std::env::var(PRICING_ENV_VAR) {
            Ok(raw) if !raw.trim().is_empty() => Self::from_json(&raw),
            Ok(_) | Err(std::env::VarError::NotPresent) => Ok(Self::builtin()),
            Err(std::env::VarError::NotUnicode(_)) => Err(PricingConfigError::InvalidModelId {
                model: "<non-utf8 env>".to_owned(),
            }),
        }
    }

    /// Parses operator overrides from a JSON object mapping model id to USD/MTok rates.
    pub(crate) fn from_json(raw: &str) -> Result<Self, PricingConfigError> {
        if raw.len() > MAX_PRICING_JSON_BYTES {
            return Err(PricingConfigError::TooLarge);
        }
        let parsed: HashMap<String, PricingOverrideEntry> = serde_json::from_str(raw)?;
        if parsed.len() > MAX_PRICING_ENTRIES {
            return Err(PricingConfigError::TooManyEntries);
        }
        let mut overrides = HashMap::with_capacity(parsed.len());
        for (model, entry) in parsed {
            let key = normalize_model_key(&model);
            if key.is_empty() {
                return Err(PricingConfigError::InvalidModelId { model });
            }
            let input = parse_rate_micros(&model, "input", entry.input)?;
            let output = parse_rate_micros(&model, "output", entry.output)?;
            let cache_read = match entry.cache_read {
                Some(v) => parse_rate_micros(&model, "cache_read", v)?,
                None => input,
            };
            let cache_write = match entry.cache_write {
                Some(v) => parse_rate_micros(&model, "cache_write", v)?,
                None => input,
            };
            let cache_write_1h = match entry.cache_write_1h {
                Some(v) => parse_rate_micros(&model, "cache_write_1h", v)?,
                None => cache_write.max(input.saturating_mul(2)),
            };
            overrides.insert(
                key,
                ModelPricing {
                    input,
                    output,
                    cache_read,
                    cache_write,
                    cache_write_1h,
                },
            );
        }
        Ok(Self { overrides })
    }

    /// Looks up pricing for `model`, checking operator overrides before the
    /// built-in table.
    pub(crate) fn pricing_for(&self, model: &str) -> Option<ModelPricing> {
        let key = normalize_model_key(model);
        let stripped = strip_date_suffix(strip_bedrock_version(&key));
        self.overrides
            .get(&key)
            .copied()
            .or_else(|| self.overrides.get(stripped).copied())
            .or_else(|| builtin_lookup(&key))
            .or_else(|| builtin_lookup(stripped))
    }
}

fn parse_rate_micros(
    model: &str,
    field: &'static str,
    usd: f64,
) -> Result<u64, PricingConfigError> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(PricingConfigError::InvalidRate {
            model: model.to_owned(),
            field,
        });
    }
    Ok(usd_f64_to_micros(usd))
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn usd_f64_to_micros(usd: f64) -> u64 {
    if usd.is_finite() && usd > 0.0 {
        (usd * 1_000_000.0).round() as u64
    } else {
        0
    }
}

/// Strips a trailing dated-snapshot suffix (`-20250929`, `-2025-09-29`)
/// so dated pins price like their base model.
pub(crate) fn strip_date_suffix(model: &str) -> &str {
    // `-YYYY-MM-DD` (11 chars incl. the leading dash). `split_at_checked`, not
    // `split_at`: a multibyte char straddling the cut is not a char boundary
    // and `split_at` would panic on untrusted model ids.
    if model.len() > 11
        && let Some((base, suffix)) = model.split_at_checked(model.len() - 11)
    {
        let bytes = suffix.as_bytes();
        let dashed = bytes.first() == Some(&b'-')
            && bytes.get(5) == Some(&b'-')
            && bytes.get(8) == Some(&b'-');
        let numeric = [1, 2, 3, 4, 6, 7, 9, 10]
            .iter()
            .all(|i| bytes.get(*i).is_some_and(u8::is_ascii_digit));
        if dashed && numeric {
            return base;
        }
    }
    // `-YYYYMMDD`.
    if let Some((base, suffix)) = model.rsplit_once('-')
        && suffix.len() == 8
        && suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return base;
    }
    model
}

/// Geography prefixes Bedrock puts on cross-Region inference profile ids
/// (`us.anthropic.claude-…`).
const BEDROCK_GEO_PREFIXES: &[&str] = &[
    "global.", "us.", "us-gov.", "eu.", "apac.", "jp.", "au.", "ca.", "in.",
];

fn strip_bedrock_geo_prefix(model: &str) -> &str {
    BEDROCK_GEO_PREFIXES
        .iter()
        .find_map(|prefix| model.strip_prefix(prefix))
        .unwrap_or(model)
}

/// Strips Bedrock's trailing `-vN:M` model version.
fn strip_bedrock_version(model: &str) -> &str {
    let is_number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match model.rsplit_once("-v") {
        Some((base, version))
            if version
                .split_once(':')
                .is_some_and(|(major, minor)| is_number(major) && is_number(minor)) =>
        {
            base
        }
        Some(_) | None => model,
    }
}

fn normalize_model_key(model: &str) -> String {
    let normalized = model.trim().to_ascii_lowercase();
    let id = normalized
        .rsplit_once('/')
        .map_or(normalized.as_str(), |(_, id)| id);
    strip_bedrock_geo_prefix(id).to_owned()
}

fn builtin_lookup(id: &str) -> Option<ModelPricing> {
    PRICING_TABLE
        .iter()
        .find_map(|(key, pricing)| (*key == id).then_some(*pricing))
}

/// Built-in table pricing for a request model id, tolerating provider prefixes
/// (`openrouter/anthropic/claude-sonnet-4.5`, `models/gemini-2.5-flash`),
/// dated snapshot suffixes (`claude-sonnet-4-5-20250929`), and Bedrock's
/// geography prefix and version suffix
/// (`us.anthropic.claude-sonnet-4-5-20250929-v1:0`).
#[cfg(test)]
pub(crate) fn pricing_for(model: &str) -> Option<ModelPricing> {
    PricingTable::builtin().pricing_for(model)
}

/// Prices one response's token usage in micro-USD, honouring each
/// provider's cache accounting and 1-hour cache-write rates: Anthropic
/// reports uncached input apart from cache tokens; OpenAI/Google input
/// counts include the cached subset, and Google bills thought tokens as
/// output on top of candidates.
pub(crate) fn price_usage_micros_with_1h(
    provider: Provider,
    pricing: ModelPricing,
    usage: &TokenUsage,
    cache_write_1h_tokens: u64,
) -> u64 {
    let bill = |tokens: u64, per_mtok_micros: u64| -> u64 {
        u64::try_from(u128::from(tokens) * u128::from(per_mtok_micros) / 1_000_000)
            .unwrap_or(u64::MAX)
    };
    let (uncached_input, billable_output) = match provider {
        Provider::Anthropic => (usage.input_tokens, usage.output_tokens),
        Provider::OpenAi | Provider::OpenRouter | Provider::Bedrock => (
            // Bedrock's OpenAI-compatible usage mirrors OpenAI's
            // (prompt tokens include the cached subset).
            usage.input_tokens.saturating_sub(usage.cache_read_tokens),
            usage.output_tokens,
        ),
        Provider::Google => (
            usage.input_tokens.saturating_sub(usage.cache_read_tokens),
            usage.output_tokens.saturating_add(usage.reasoning_tokens),
        ),
    };
    let hourly_writes = cache_write_1h_tokens.min(usage.cache_write_tokens);
    let standard_writes = usage.cache_write_tokens.saturating_sub(hourly_writes);
    bill(uncached_input, pricing.input)
        .saturating_add(bill(usage.cache_read_tokens, pricing.cache_read))
        .saturating_add(bill(standard_writes, pricing.cache_write))
        .saturating_add(bill(hourly_writes, pricing.cache_write_1h))
        .saturating_add(bill(billable_output, pricing.output))
}

/// Prices one response's token usage assuming 5-minute cache writes.
#[cfg(test)]
pub(crate) fn price_usage_micros(
    provider: Provider,
    pricing: ModelPricing,
    usage: &TokenUsage,
) -> u64 {
    price_usage_micros_with_1h(provider, pricing, usage, 0)
}
