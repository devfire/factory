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
    use super::{is_retryable_sqlstate, retry_on_deadlock};
    use crate::db::map_sqlx_err;
    use factory_core::error::RunStoreError;
    use std::fmt;

    #[derive(Debug)]
    struct FakeDbError {
        code: &'static str,
    }

    impl fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "fake pg error {}", self.code)
        }
    }

    impl std::error::Error for FakeDbError {}

    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            self.code
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(std::borrow::Cow::Borrowed(self.code))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn deadlock() -> RunStoreError {
        map_sqlx_err(sqlx::Error::Database(Box::new(FakeDbError {
            code: "40P01",
        })))
        .into()
    }

    #[tokio::test]
    async fn retries_deadlock_then_succeeds() {
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_ref = std::sync::Arc::clone(&attempts);
        let result = retry_on_deadlock(|| {
            let attempts_ref = std::sync::Arc::clone(&attempts_ref);
            async move {
                let n = attempts_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if n < 3 { Err(deadlock()) } else { Ok("done") }
            }
        })
        .await;
        assert_eq!(result.unwrap(), "done");
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn does_not_retry_other_errors() {
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_ref = std::sync::Arc::clone(&attempts);
        let result: Result<(), RunStoreError> = retry_on_deadlock(|| {
            let attempts_ref = std::sync::Arc::clone(&attempts_ref);
            async move {
                attempts_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(RunStoreError::RunNotFound(factory_core::ids::RunId::new()))
            }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn only_deadlock_and_serialization_sqlstates_are_retryable() {
        assert!(is_retryable_sqlstate("40P01"));
        assert!(is_retryable_sqlstate("40001"));
        assert!(!is_retryable_sqlstate("23505"));
        assert!(!is_retryable_sqlstate("57P01"));
    }
}
