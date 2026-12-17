use crate::error::DomainError;
use serde::{Deserialize, Serialize};

/// Non-negative USD monetary amount stored as exact integer micro-USD (`1 USD = 1_000_000`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "i64", into = "i64")]
pub struct CostUsd(i64);

impl CostUsd {
    pub const ZERO: Self = Self(0);
    pub const MICROS_PER_USD: i64 = 1_000_000;
    const MAX_F64_USD: f64 = 9_000_000_000_000.0;

    /// Constructs a `CostUsd` from whole US dollars (`u32` cannot overflow `i64` micro-USD).
    #[must_use]
    pub const fn from_usd_whole(dollars: u32) -> Self {
        Self((dollars as i64) * Self::MICROS_PER_USD)
    }

    /// Constructs a `CostUsd` from non-negative micro-USD.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::InvalidCost` when `micros` is negative.
    pub fn try_from_micros(micros: i64) -> Result<Self, DomainError> {
        if micros < 0 {
            return Err(DomainError::InvalidCost {
                reason: format!("cost micro-USD must be non-negative, got {micros}"),
            });
        }
        Ok(Self(micros))
    }

    /// Converts a finite, non-negative USD `f64` from an external boundary (CLI / `omp` stdout)
    /// into exact micro-USD, rounding to the nearest micro-USD.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::InvalidCost` when `usd` is non-finite, negative, or
    /// exceeds the `MAX_F64_USD` bound, or when the rounded micro-USD is negative.
    // MICROS_PER_USD (1_000_000) is exactly representable in f64, well below 2^53.
    #[allow(clippy::cast_precision_loss)]
    pub fn try_from_usd_f64(usd: f64) -> Result<Self, DomainError> {
        if !usd.is_finite() || usd < 0.0 || usd > Self::MAX_F64_USD {
            return Err(DomainError::InvalidCost {
                reason: format!(
                    "cost_usd must be finite and in [0.0, {}], got {usd}",
                    Self::MAX_F64_USD
                ),
            });
        }
        let scaled = (usd * (Self::MICROS_PER_USD as f64)).round();
        #[allow(clippy::cast_possible_truncation)]
        let micros = scaled as i64;
        Self::try_from_micros(micros)
    }

    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[must_use]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    #[must_use]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        let diff = self.0.saturating_sub(rhs.0);
        Self(if diff < 0 { 0 } else { diff })
    }
}

impl TryFrom<i64> for CostUsd {
    type Error = DomainError;

    fn try_from(micros: i64) -> Result<Self, Self::Error> {
        Self::try_from_micros(micros)
    }
}

impl From<CostUsd> for i64 {
    fn from(cost: CostUsd) -> Self {
        cost.0
    }
}

impl std::iter::Sum for CostUsd {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, Self::saturating_add)
    }
}

impl std::fmt::Display for CostUsd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ten_thousandths = self.0.saturating_add(50) / 100;
        let whole = ten_thousandths / 10_000;
        let frac = ten_thousandths % 10_000;
        write!(f, "{whole}.{frac:04}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_usd_is_integer_exact_and_rejects_invalid() {
        let tenth = CostUsd::try_from_usd_f64(0.1).unwrap();
        let sum: CostUsd = [tenth, tenth, tenth].into_iter().sum();
        assert_eq!(sum, CostUsd::try_from_usd_f64(0.3).unwrap());
        assert_eq!(sum.to_string(), "0.3000");
        assert_eq!(sum.saturating_sub(tenth).as_micros(), 200_000);
        assert!(CostUsd::try_from_micros(-1).is_err());
        assert!(CostUsd::try_from_usd_f64(-0.01).is_err());
        assert!(CostUsd::try_from_usd_f64(f64::NAN).is_err());
        assert!(CostUsd::try_from_usd_f64(f64::INFINITY).is_err());
        assert!(serde_json::from_str::<CostUsd>("-5").is_err());
    }
}
