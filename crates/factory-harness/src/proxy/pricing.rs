use super::provider::Provider;
use super::usage::TokenUsage;

/// Per-model pricing in micro-USD per million tokens. Cache-write rates
/// follow each provider's convention (Anthropic 5-minute cache writes bill
/// at 1.25x input; OpenAI/Google cache writes bill at the input rate).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ModelPricing {
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
}

const fn price(input: u64, output: u64, cache_read: u64, cache_write: u64) -> ModelPricing {
    ModelPricing {
        input,
        output,
        cache_read,
        cache_write,
    }
}

/// List-price table used to price token usage the provider did not already
/// price itself (only `OpenRouter` reports USD). **Drifts**: providers change
/// prices and add models — review against provider pricing pages when
/// adding models; unpriced models fall back to `omp`'s self-reported cost
/// (documented gap, flagged via `GrantUsageSnapshot::cost_authoritative`).
/// Keys match the id after any provider prefix (`anthropic/claude-…`,
/// `models/gemini-…` are normalized before lookup).
const PRICING_TABLE: &[(&str, ModelPricing)] = &[
    // Anthropic (USD/MTok: $3/$15 Sonnet, $5/$25 Opus, $1/$5 Haiku).
    (
        "claude-sonnet-4-5",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "claude-sonnet-4.5",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "claude-opus-4-5",
        price(5_000_000, 25_000_000, 500_000, 6_250_000),
    ),
    (
        "claude-opus-4.5",
        price(5_000_000, 25_000_000, 500_000, 6_250_000),
    ),
    (
        "claude-haiku-4-5",
        price(1_000_000, 5_000_000, 100_000, 1_250_000),
    ),
    (
        "claude-haiku-4.5",
        price(1_000_000, 5_000_000, 100_000, 1_250_000),
    ),
    // OpenAI ($1.75/$14 GPT-5.2, $0.25/$2 mini, $2.50/$10 4o, $0.15/$0.60 4o-mini).
    ("gpt-5.2", price(1_750_000, 14_000_000, 175_000, 1_750_000)),
    ("gpt-5-mini", price(250_000, 2_000_000, 25_000, 250_000)),
    ("gpt-4o", price(2_500_000, 10_000_000, 1_250_000, 2_500_000)),
    ("gpt-4o-mini", price(150_000, 600_000, 75_000, 150_000)),
    // Google ($0.30/$2.50 Flash, $1.25/$10 Pro, $0.10/$0.40 2.0 Flash).
    (
        "gemini-2.5-flash",
        price(300_000, 2_500_000, 30_000, 300_000),
    ),
    (
        "gemini-2.5-pro",
        price(1_250_000, 10_000_000, 125_000, 1_250_000),
    ),
    ("gemini-2.0-flash", price(100_000, 400_000, 25_000, 100_000)),
    // Bedrock (same list prices as direct Anthropic for Claude;
    // Nova: pro $0.80/$3.20, lite $0.06/$0.24, micro $0.035/$0.14).
    (
        "anthropic.claude-sonnet-4-5",
        price(3_000_000, 15_000_000, 300_000, 3_750_000),
    ),
    (
        "anthropic.claude-opus-4-5",
        price(5_000_000, 25_000_000, 500_000, 6_250_000),
    ),
    (
        "anthropic.claude-haiku-4-5",
        price(1_000_000, 5_000_000, 100_000, 1_250_000),
    ),
    ("amazon.nova-pro-v1:0", price(800_000, 3_200_000, 800_000, 800_000)),
    ("amazon.nova-lite-v1:0", price(60_000, 240_000, 60_000, 60_000)),
    (
        "amazon.nova-micro-v1:0",
        price(35_000, 140_000, 35_000, 35_000),
    ),
];

/// Strips a trailing dated-snapshot suffix (`-20250929`, `-2025-09-29`)
/// so dated pins price like their base model.
fn strip_date_suffix(model: &str) -> &str {
    // `-YYYY-MM-DD` (11 chars incl. the leading dash). `get`, not
    // `split_at`: a multibyte char straddling the cut is not a char
    // boundary and `split_at` would panic on untrusted model ids.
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

/// Table pricing for a request model id, tolerating provider prefixes
/// and dated snapshot suffixes (`claude-sonnet-4-5-20250929`).
/// (`openrouter/anthropic/claude-sonnet-4.5`, `models/gemini-2.5-flash`).
pub(crate) fn pricing_for(model: &str) -> Option<ModelPricing> {
    let normalized = model
        .trim()
        .trim_start_matches("models/")
        .to_ascii_lowercase();
    let normalized = strip_date_suffix(&normalized);
    PRICING_TABLE.iter().find_map(|(id, pricing)| {
        (normalized == *id || normalized.ends_with(&format!("/{id}"))).then_some(*pricing)
    })
}

/// Prices one response's token usage in micro-USD, honouring each
/// provider's cache accounting: Anthropic reports uncached input apart
/// from cache tokens; OpenAI/Google input counts include the cached
/// subset, and Google bills thought tokens as output on top of candidates.
pub(crate) fn price_usage_micros(
    provider: Provider,
    pricing: ModelPricing,
    usage: &TokenUsage,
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
    bill(uncached_input, pricing.input)
        .saturating_add(bill(usage.cache_read_tokens, pricing.cache_read))
        .saturating_add(bill(usage.cache_write_tokens, pricing.cache_write))
        .saturating_add(bill(billable_output, pricing.output))
}

#[cfg(test)]
mod tests {
    use super::strip_date_suffix;

    #[test]
    fn strip_date_suffix_never_panics_on_multibyte_input() {
        // Multibyte chars straddling the 11-byte cut are not a char
        // boundary; the suffix must pass through unchanged.
        assert_eq!(strip_date_suffix("éééééé"), "éééééé");
        assert_eq!(strip_date_suffix("model-é-20250929"), "model-é");
    }
}
