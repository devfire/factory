//! Local username/password authentication (no external `IdP`).
//!
//! Passwords are hashed with Argon2id (PHC string, per-password salt from
//! the OS CSPRNG via the `argon2` crate's `getrandom` feature) and never
//! stored or logged in plaintext. Verification is constant-time inside
//! `argon2`'s `verify_password`.

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LocalAuthError {
    #[error("invalid local username")]
    InvalidUsername,
    #[error("password must be 8..=128 characters")]
    InvalidPassword,
    #[error("password hashing failed")]
    HashFailed,
}

/// Normalizes a local username: trimmed, lowercased, 1..=64 chars of
/// `[a-z0-9._-]`, starting with an alphanumeric. Returns `None` if invalid.
/// The normalized form is the identity subject (`provider = "local"`), so
/// it must be stable and unambiguous.
#[must_use]
pub fn normalize_username(raw: &str) -> Option<String> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > 64 {
        return None;
    }
    let mut chars = name.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return None;
    }
    Some(name)
}

/// Validates a plaintext password length (bounded so Argon2 work and
/// storage stay sane). Content rules are deliberately minimal: length only.
///
/// # Errors
/// Returns [`LocalAuthError::InvalidPassword`] outside 8..=128 characters.
pub fn validate_password(password: &str) -> Result<(), LocalAuthError> {
    if (8..=128).contains(&password.chars().count()) {
        Ok(())
    } else {
        Err(LocalAuthError::InvalidPassword)
    }
}

/// Hashes `password` with Argon2id and a fresh random salt, returning the
/// PHC string to persist. CPU/memory-expensive: call via `spawn_blocking`
/// on async paths.
///
/// # Errors
/// Returns [`LocalAuthError::HashFailed`] if the KDF or CSPRNG fails.
pub fn hash_password(password: &str) -> Result<String, LocalAuthError> {
    let mut salt_bytes = [0u8; 16];
    getrandom::fill(&mut salt_bytes).map_err(|_| LocalAuthError::HashFailed)?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| LocalAuthError::HashFailed)?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| LocalAuthError::HashFailed)
}

/// Constant-time verification of `password` against a stored PHC hash.
/// Malformed hashes verify as `false`, never panic. Expensive: call via
/// `spawn_blocking` on async paths.
#[must_use]
pub fn verify_password(password: &str, phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Generates a 24-character password from an unambiguous alphabet
/// (120 bits from the OS CSPRNG). Shown to the operator exactly once when
/// a local account is auto-provisioned; only its hash is persisted.
///
/// # Panics
/// Panics if the OS CSPRNG is unavailable: falling back to anything weaker
/// would mint a guessable password, so there is no recoverable path.
#[must_use]
#[allow(clippy::expect_used)]
pub fn generate_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).expect("OS CSPRNG must be available to generate a password");
    bytes
        .iter()
        .filter_map(|b| {
            ALPHABET
                .get(usize::from(*b) % ALPHABET.len())
                .map(|c| char::from(*c))
        })
        .collect()
}

/// Dummy PHC hash verified against when the username does not exist, so
/// unknown-user and wrong-password take comparable time and return the
/// same response (no account enumeration via timing).
#[must_use]
pub fn dummy_password_hash() -> &'static str {
    // Argon2id PHC for a random throwaway password; the plaintext is
    // irrelevant because the result is always discarded on this path.
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZS1kdW1teS1zYWx0$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_normalization() {
        assert_eq!(normalize_username("  Admin ").as_deref(), Some("admin"));
        assert_eq!(normalize_username("a.b-c_d").as_deref(), Some("a.b-c_d"));
        assert_eq!(normalize_username(""), None);
        assert_eq!(normalize_username("-admin"), None);
        assert_eq!(normalize_username("ad min"), None);
        assert_eq!(normalize_username("ad/min"), None);
        assert_eq!(normalize_username(&"a".repeat(65)), None);
    }

    #[test]
    fn hash_round_trip_and_wrong_password() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(!hash.contains("correct horse"));
        assert!(verify_password("correct horse battery", &hash));
        assert!(!verify_password("wrong password here", &hash));
        assert!(!verify_password("anything", "not-a-phc-hash"));
        assert!(!verify_password("anything", dummy_password_hash()));
    }

    #[test]
    fn generated_password_shape() {
        let pw = generate_password();
        assert_eq!(pw.chars().count(), 24);
        assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(pw, generate_password());
    }

    #[test]
    fn password_length_bounds() {
        assert!(validate_password("1234567").is_err());
        assert!(validate_password("12345678").is_ok());
        assert!(validate_password(&"a".repeat(129)).is_err());
    }
}
