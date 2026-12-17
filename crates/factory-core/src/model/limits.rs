use crate::error::DomainError;
use serde::{Deserialize, Serialize};

use super::CostUsd;

/// Finite resource budgets enforced per workflow run.
// Serialized `max_*` field names are the persisted limits/API contract; renaming would break stored data.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRunLimits")]
pub struct RunLimits {
    max_transitions: u32,
    max_agent_invocations: u32,
    max_repair_iterations: u32,
    max_cost_usd: CostUsd,
    max_active_seconds: u64,
    max_wall_clock_seconds: u64,
}

// Stored in PostgreSQL `limits_json`; intentionally omits `deny_unknown_fields`
// for forward compatibility with stored rows across schema additions.
// Mirrors the serialized `max_*` names of `RunLimits` for deserialization; see its allow.
#[allow(clippy::struct_field_names)]
#[derive(Deserialize)]
struct RawRunLimits {
    max_transitions: u32,
    max_agent_invocations: u32,
    max_repair_iterations: u32,
    max_cost_usd: CostUsd,
    max_active_seconds: u64,
    max_wall_clock_seconds: u64,
}

impl TryFrom<RawRunLimits> for RunLimits {
    type Error = DomainError;

    fn try_from(raw: RawRunLimits) -> Result<Self, Self::Error> {
        Self::new(
            raw.max_transitions,
            raw.max_agent_invocations,
            raw.max_repair_iterations,
            raw.max_cost_usd,
            raw.max_active_seconds,
            raw.max_wall_clock_seconds,
        )
    }
}

impl RunLimits {
    pub const MAX_TRANSITIONS_CAP: u32 = 1000;
    pub const MAX_AGENT_INVOCATIONS_CAP: u32 = 200;
    pub const MAX_REPAIR_ITERATIONS_CAP: u32 = 50;
    pub const MAX_COST_USD_CAP: CostUsd = CostUsd::from_usd_whole(10_000);
    pub const MAX_ACTIVE_SECONDS_CAP: u64 = 86_400;
    pub const MAX_WALL_CLOCK_SECONDS_CAP: u64 = 2_592_000;

    /// Constructs validated run limits, enforcing finite positive bounds and upper caps.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::InvalidRunLimits` when any limit is zero (except
    /// `max_repair_iterations`, which may be zero) or exceeds its `*_CAP` bound,
    /// including a zero or over-cap `max_cost_usd`.
    pub fn new(
        max_transitions: u32,
        max_agent_invocations: u32,
        max_repair_iterations: u32,
        max_cost_usd: CostUsd,
        max_active_seconds: u64,
        max_wall_clock_seconds: u64,
    ) -> Result<Self, DomainError> {
        if max_transitions == 0 || max_transitions > Self::MAX_TRANSITIONS_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_transitions must be in 1..={}",
                    Self::MAX_TRANSITIONS_CAP
                ),
            });
        }
        if max_agent_invocations == 0 || max_agent_invocations > Self::MAX_AGENT_INVOCATIONS_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_agent_invocations must be in 1..={}",
                    Self::MAX_AGENT_INVOCATIONS_CAP
                ),
            });
        }
        if max_repair_iterations > Self::MAX_REPAIR_ITERATIONS_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_repair_iterations must be in 0..={}",
                    Self::MAX_REPAIR_ITERATIONS_CAP
                ),
            });
        }
        if max_cost_usd.is_zero() || max_cost_usd > Self::MAX_COST_USD_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_cost_usd must be in ($0.0000, ${}]",
                    Self::MAX_COST_USD_CAP
                ),
            });
        }
        if max_active_seconds == 0 || max_active_seconds > Self::MAX_ACTIVE_SECONDS_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_active_seconds must be in 1..={}",
                    Self::MAX_ACTIVE_SECONDS_CAP
                ),
            });
        }
        if max_wall_clock_seconds == 0 || max_wall_clock_seconds > Self::MAX_WALL_CLOCK_SECONDS_CAP
        {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_wall_clock_seconds must be in 1..={}",
                    Self::MAX_WALL_CLOCK_SECONDS_CAP
                ),
            });
        }

        Ok(Self {
            max_transitions,
            max_agent_invocations,
            max_repair_iterations,
            max_cost_usd,
            max_active_seconds,
            max_wall_clock_seconds,
        })
    }

    pub fn builder() -> RunLimitsBuilder {
        RunLimitsBuilder::default()
    }

    #[must_use]
    pub const fn max_transitions(&self) -> u32 {
        self.max_transitions
    }

    #[must_use]
    pub const fn max_agent_invocations(&self) -> u32 {
        self.max_agent_invocations
    }

    #[must_use]
    pub const fn max_repair_iterations(&self) -> u32 {
        self.max_repair_iterations
    }

    #[must_use]
    pub const fn max_cost_usd(&self) -> CostUsd {
        self.max_cost_usd
    }

    #[must_use]
    pub const fn max_active_seconds(&self) -> u64 {
        self.max_active_seconds
    }

    #[must_use]
    pub const fn max_wall_clock_seconds(&self) -> u64 {
        self.max_wall_clock_seconds
    }
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_transitions: 50,
            max_agent_invocations: 10,
            max_repair_iterations: 3,
            max_cost_usd: CostUsd::from_usd_whole(25),
            max_active_seconds: 7200,
            max_wall_clock_seconds: 172_800,
        }
    }
}

/// Builder for [`RunLimits`] initialized with default budgets; validated on [`Self::build`].
// Setter/field names mirror the serialized `max_*` limits contract; see `RunLimits`.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone)]
#[must_use = "call .build() to validate and construct RunLimits"]
pub struct RunLimitsBuilder {
    max_transitions: u32,
    max_agent_invocations: u32,
    max_repair_iterations: u32,
    max_cost_usd: CostUsd,
    max_active_seconds: u64,
    max_wall_clock_seconds: u64,
}

impl Default for RunLimitsBuilder {
    fn default() -> Self {
        let RunLimits {
            max_transitions,
            max_agent_invocations,
            max_repair_iterations,
            max_cost_usd,
            max_active_seconds,
            max_wall_clock_seconds,
        } = RunLimits::default();
        Self {
            max_transitions,
            max_agent_invocations,
            max_repair_iterations,
            max_cost_usd,
            max_active_seconds,
            max_wall_clock_seconds,
        }
    }
}

impl RunLimitsBuilder {
    pub const fn max_transitions(mut self, value: u32) -> Self {
        self.max_transitions = value;
        self
    }

    pub const fn max_agent_invocations(mut self, value: u32) -> Self {
        self.max_agent_invocations = value;
        self
    }

    pub const fn max_repair_iterations(mut self, value: u32) -> Self {
        self.max_repair_iterations = value;
        self
    }

    pub const fn max_cost_usd(mut self, value: CostUsd) -> Self {
        self.max_cost_usd = value;
        self
    }

    pub const fn max_active_seconds(mut self, value: u64) -> Self {
        self.max_active_seconds = value;
        self
    }

    pub const fn max_wall_clock_seconds(mut self, value: u64) -> Self {
        self.max_wall_clock_seconds = value;
        self
    }

    /// # Errors
    ///
    /// Returns `DomainError::InvalidRunLimits` under the same conditions as
    /// [`RunLimits::new`] when a builder value is zero or exceeds its cap.
    pub fn build(self) -> Result<RunLimits, DomainError> {
        RunLimits::new(
            self.max_transitions,
            self.max_agent_invocations,
            self.max_repair_iterations,
            self.max_cost_usd,
            self.max_active_seconds,
            self.max_wall_clock_seconds,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DomainError;

    #[test]
    fn run_limits_rejects_invalid_values() {
        let invalid = [
            RunLimits::builder().max_transitions(0).build(),
            RunLimits::builder()
                .max_transitions(RunLimits::MAX_TRANSITIONS_CAP + 1)
                .build(),
            RunLimits::builder().max_agent_invocations(0).build(),
            RunLimits::builder()
                .max_agent_invocations(RunLimits::MAX_AGENT_INVOCATIONS_CAP + 1)
                .build(),
            RunLimits::builder()
                .max_repair_iterations(RunLimits::MAX_REPAIR_ITERATIONS_CAP + 1)
                .build(),
            RunLimits::builder().max_cost_usd(CostUsd::ZERO).build(),
            RunLimits::builder()
                .max_cost_usd(
                    RunLimits::MAX_COST_USD_CAP
                        .checked_add(CostUsd::try_from_micros(1).unwrap())
                        .unwrap(),
                )
                .build(),
            RunLimits::builder().max_active_seconds(0).build(),
            RunLimits::builder()
                .max_active_seconds(RunLimits::MAX_ACTIVE_SECONDS_CAP + 1)
                .build(),
            RunLimits::builder().max_wall_clock_seconds(0).build(),
            RunLimits::builder()
                .max_wall_clock_seconds(RunLimits::MAX_WALL_CLOCK_SECONDS_CAP + 1)
                .build(),
        ];
        for res in invalid {
            assert!(matches!(res, Err(DomainError::InvalidRunLimits { .. })));
        }

        let bad_json = r#"{"max_transitions":0,"max_agent_invocations":10,"max_repair_iterations":3,"max_cost_usd":25000000,"max_active_seconds":7200,"max_wall_clock_seconds":172800}"#;
        assert!(serde_json::from_str::<RunLimits>(bad_json).is_err());
    }

    #[test]
    fn run_limits_accepts_boundaries_and_roundtrips_serde() {
        let min = RunLimits::new(1, 1, 0, CostUsd::try_from_micros(10_000).unwrap(), 1, 1).unwrap();
        assert_eq!(min.max_repair_iterations(), 0);

        let max = RunLimits::new(
            RunLimits::MAX_TRANSITIONS_CAP,
            RunLimits::MAX_AGENT_INVOCATIONS_CAP,
            RunLimits::MAX_REPAIR_ITERATIONS_CAP,
            RunLimits::MAX_COST_USD_CAP,
            RunLimits::MAX_ACTIVE_SECONDS_CAP,
            RunLimits::MAX_WALL_CLOCK_SECONDS_CAP,
        )
        .unwrap();
        let json = serde_json::to_string(&max).unwrap();
        assert_eq!(serde_json::from_str::<RunLimits>(&json).unwrap(), max);
    }
}
