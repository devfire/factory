//! Rerunning transactions `PostgreSQL` aborted for reasons a retry can resolve.

use factory_core::error::RunStoreError;

use crate::db::sqlstate;

const MAX_ATTEMPTS: u8 = 3;

/// Runs `op` until it succeeds, fails for a non-retryable reason, or has been
/// tried [`MAX_ATTEMPTS`] times.
///
/// `op` must be a whole transaction and return what it did, not mutate shared
/// state: an aborted attempt then leaves nothing behind.
pub(crate) async fn retry_on_deadlock<T, Fut>(
    mut op: impl FnMut() -> Fut,
) -> Result<T, RunStoreError>
where
    Fut: Future<Output = Result<T, RunStoreError>>,
{
    let mut attempt = 1;
    loop {
        match op().await {
            Err(err) if attempt < MAX_ATTEMPTS && is_retryable_store_error(&err) => attempt += 1,
            result => return result,
        }
    }
}

/// SQLSTATEs where retrying the transaction can succeed (deadlock / serialization failure).
fn is_retryable_sqlstate(code: &str) -> bool {
    matches!(code, "40P01" | "40001")
}

/// True when `err` is a deadlock/serialization failure; other backend errors
/// must not be retried blindly.
fn is_retryable_store_error(err: &RunStoreError) -> bool {
    let RunStoreError::Backend { source, .. } = err else {
        return false;
    };
    source
        .as_deref()
        .and_then(|e| e.downcast_ref::<sqlx::Error>())
        .and_then(sqlstate)
        .is_some_and(|code| is_retryable_sqlstate(&code))
}

#[cfg(test)]
mod tests {
    use super::is_retryable_sqlstate;

    #[test]
    fn only_deadlock_and_serialization_sqlstates_are_retryable() {
        assert!(is_retryable_sqlstate("40P01"));
        assert!(is_retryable_sqlstate("40001"));
        assert!(!is_retryable_sqlstate("23505"));
        assert!(!is_retryable_sqlstate("57P01"));
    }
}
