use std::time::Duration;

/// Bounded exponential-backoff retry policy with full jitter.
#[derive(Debug, Clone, PartialEq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub initial_interval: Duration,
    pub max_interval: Duration,
    pub backoff_multiplier: f64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_interval: Duration::from_secs(5),
            max_interval: Duration::from_secs(60),
            backoff_multiplier: 2.0,
        }
    }
}

impl RetryPolicy {
    /// Computes capped exponential backoff with full jitter (`unit_random` in `[0.0, 1.0]`).
    #[must_use]
    pub fn backoff_with_unit_jitter(&self, attempt_number: u32, unit_random: f64) -> Duration {
        let exp = i32::try_from(attempt_number.saturating_sub(1)).unwrap_or(i32::MAX);
        let mult = self.backoff_multiplier.max(1.0).powi(exp);
        // `0.0 * inf` is NaN (and `NaN.min(..)` returns the cap): a zero
        // initial interval must stay zero, and a non-finite product must
        // saturate to the cap rather than propagating NaN.
        let raw = self.initial_interval.as_secs_f64() * mult;
        let base_secs = if raw == 0.0 || !raw.is_finite() && self.initial_interval.is_zero() {
            0.0
        } else if !raw.is_finite() {
            self.max_interval.as_secs_f64()
        } else {
            raw.min(self.max_interval.as_secs_f64()).max(0.0)
        };
        let jittered = base_secs * unit_random.clamp(0.0, 1.0);
        Duration::from_secs_f64(if jittered.is_finite() { jittered } else { 0.0 })
    }

    /// Computes capped exponential backoff using OS-backed entropy (`Uuid::new_v4`).
    #[must_use]
    pub fn next_delay(&self, attempt_number: u32) -> Duration {
        let raw = u32::try_from(uuid::Uuid::new_v4().as_u128() & 0xFFFF_FFFF).unwrap_or(0);
        let unit = f64::from(raw) / f64::from(u32::MAX);
        self.backoff_with_unit_jitter(attempt_number, unit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_initial_interval_with_infinite_multiplier_stays_zero() {
        let policy = RetryPolicy {
            max_attempts: 3,
            initial_interval: Duration::ZERO,
            max_interval: Duration::from_secs(60),
            backoff_multiplier: f64::INFINITY,
        };
        assert_eq!(policy.backoff_with_unit_jitter(10, 0.5), Duration::ZERO);
    }
}
