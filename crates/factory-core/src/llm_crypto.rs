//! Asymmetric envelope encryption for stored LLM provider secrets (issue #52).
//!
//! `factory serve` holds only a [`SecretEncryption`] (public key) and seals
//! each freshly minted provider key in memory during the connect callback;
//! it can never decrypt a stored row. `factory worker` holds a
//! [`SecretDecryptionRing`] (private keys by `key_id`) and opens rows at
//! grant-mint time. HPKE (RFC 9180) with DHKEM(X25519, HKDF-SHA256), HKDF-
//! SHA256, and ChaCha20-Poly1305. The canonical AAD binds ciphertext to
//! `(tenant_id, id, kind, key_id)`, so copied ciphertext fails to open.

use std::collections::HashMap;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256,
};
use secrecy::{SecretBox, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

type KemImpl = X25519HkdfSha256;
type KdfImpl = HkdfSha256;
type AeadImpl = ChaCha20Poly1305;

const HPKE_INFO: &[u8] = b"factory-llm-v1";
/// X25519 encapped-key length in bytes (both sides of the sealed box).
const ENCAPPED_KEY_LEN: usize = 32;

/// Errors from sealing/opening stored provider secrets. Messages never
/// include key material or plaintext.
#[derive(Debug, thiserror::Error)]
pub enum LlmCryptoError {
    #[error("invalid {what} key: {reason}")]
    InvalidKey { what: &'static str, reason: String },
    #[error("unknown decryption key id `{0}`")]
    UnknownKeyId(String),
    #[error("sealed credential is malformed")]
    MalformedCiphertext,
    #[error("failed to seal credential")]
    SealFailed,
    #[error("failed to open credential (wrong key or AAD mismatch)")]
    OpenFailed,
}

fn canonical_aad_for_domain(
    domain: &str,
    tenant_id: Uuid,
    id: Uuid,
    field: &str,
    key_id: &str,
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(domain.len() + 4 + 16 + 4 + 16 + 4 + field.len() + 4 + key_id.len());
    aad.extend_from_slice(domain.as_bytes());
    for value in [tenant_id.as_bytes().as_slice(), id.as_bytes().as_slice()] {
        aad.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
        aad.extend_from_slice(value);
    }
    for value in [field.as_bytes(), key_id.as_bytes()] {
        aad.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
        aad.extend_from_slice(value);
    }
    aad
}

/// Canonical AEAD AAD: domain prefix + length-prefixed fields (UUIDs as raw
/// bytes) so field boundaries cannot be blurred by concatenation.
#[must_use]
pub fn canonical_aad(tenant_id: Uuid, id: Uuid, kind: &str, key_id: &str) -> Vec<u8> {
    canonical_aad_for_domain("factory-llm-v1", tenant_id, id, kind, key_id)
}

/// Canonical MCP AEAD AAD: domain prefix `factory-mcp-v1`, length-prefixed
/// fields — domain-separated from [`canonical_aad`].
#[must_use]
pub fn canonical_mcp_aad(tenant_id: Uuid, id: Uuid, auth_mode: &str, key_id: &str) -> Vec<u8> {
    canonical_aad_for_domain("factory-mcp-v1", tenant_id, id, auth_mode, key_id)
}

/// AAD of trace export headers, domain `factory-trace-v1`. It binds the
/// endpoint, so a credential is never sent anywhere but where it was given for.
#[must_use]
pub fn canonical_trace_aad(tenant_id: Uuid, id: Uuid, endpoint: &str, key_id: &str) -> Vec<u8> {
    canonical_aad_for_domain("factory-trace-v1", tenant_id, id, endpoint, key_id)
}

fn decode_key(what: &'static str, encoded: &str) -> Result<Zeroizing<Vec<u8>>, LlmCryptoError> {
    BASE64
        .decode(encoded.trim())
        .map(Zeroizing::new)
        .map_err(|e| LlmCryptoError::InvalidKey {
            what,
            reason: e.to_string(),
        })
}

/// Generates a fresh X25519 HPKE keypair as base64 (standard alphabet,
/// padded) raw 32-byte encodings: `(public, private)`. The private key is
/// a [`SecretString`] so it cannot leak through `Debug`/logs.
#[must_use]
pub fn generate_keypair() -> (String, SecretString) {
    let (private_key, public_key) = KemImpl::gen_keypair();
    (
        BASE64.encode(public_key.to_bytes().as_slice()),
        SecretString::from(BASE64.encode(private_key.to_bytes().as_slice())),
    )
}

/// Validates a secret-encryption key id: it must survive the
/// `key_id=base64,...` ring format, so it is non-empty and free of `,`, `=`,
/// and whitespace.
///
/// # Errors
/// Returns [`LlmCryptoError::InvalidKey`] otherwise.
pub fn parse_key_id(raw: &str) -> Result<String, LlmCryptoError> {
    if raw.is_empty() || raw.contains(|c: char| matches!(c, ',' | '=') || c.is_whitespace()) {
        return Err(LlmCryptoError::InvalidKey {
            what: "encryption",
            reason: "key_id must be non-empty without `,`, `=`, or whitespace".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

/// Serve-side sealer: public key + current `key_id` only. Incapable of
/// decryption by construction.
#[derive(Clone)]
pub struct SecretEncryption {
    key_id: String,
    public_key: <KemImpl as KemTrait>::PublicKey,
}

impl SecretEncryption {
    /// Builds from the `FACTORY_SECRET_ENCRYPTION_PUBKEY` /
    /// `FACTORY_SECRET_ENCRYPTION_KEY_ID` configuration.
    ///
    /// # Errors
    /// Returns [`LlmCryptoError::InvalidKey`] for malformed base64 or a
    /// non-X25519 key encoding.
    pub fn from_base64(key_id: &str, public_key_base64: &str) -> Result<Self, LlmCryptoError> {
        let key_id = parse_key_id(key_id.trim())?;
        let bytes = decode_key("public", public_key_base64)?;
        let public_key =
            <KemImpl as KemTrait>::PublicKey::from_bytes(bytes.as_slice()).map_err(|e| {
                LlmCryptoError::InvalidKey {
                    what: "public",
                    reason: e.to_string(),
                }
            })?;
        Ok(Self { key_id, public_key })
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Seals `plaintext` for the holder of the matching private key.
    /// Output layout: `encapped_key (32) || ciphertext+tag`.
    ///
    /// # Errors
    /// Returns [`LlmCryptoError::SealFailed`] if HPKE encapsulation fails.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, LlmCryptoError> {
        let (encapped_key, mut sender) = hpke::setup_sender::<AeadImpl, KdfImpl, KemImpl>(
            &OpModeS::Base,
            &self.public_key,
            HPKE_INFO,
        )
        .map_err(|_| LlmCryptoError::SealFailed)?;
        let sealed = sender
            .seal(plaintext, aad)
            .map_err(|_| LlmCryptoError::SealFailed)?;
        let mut out = Vec::with_capacity(ENCAPPED_KEY_LEN + sealed.len());
        out.extend_from_slice(encapped_key.to_bytes().as_slice());
        out.extend_from_slice(&sealed);
        Ok(out)
    }
}

impl std::fmt::Debug for SecretEncryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretEncryption")
            .field("key_id", &self.key_id)
            .field("public_key", &"[REDACTED]")
            .finish()
    }
}

/// Worker-side decryption ring: `key_id → private key` (current + previous
/// keys during rotation).
#[derive(Clone)]
pub struct SecretDecryptionRing {
    keys: HashMap<String, <KemImpl as KemTrait>::PrivateKey>,
}

impl SecretDecryptionRing {
    #[must_use]
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Parses `FACTORY_SECRET_DECRYPTION_KEYS` format:
    /// `key_id=base64privatekey[,key_id=base64...,]`.
    ///
    /// # Errors
    /// Returns [`LlmCryptoError::InvalidKey`] on malformed entries or a
    /// repeated `key_id`.
    pub fn parse_ring(input: &str) -> Result<Self, LlmCryptoError> {
        let mut ring = Self::new();
        for entry in input.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let Some((key_id, encoded)) = entry.split_once('=') else {
                return Err(LlmCryptoError::InvalidKey {
                    what: "decryption ring",
                    reason: "entry is not `key_id=base64`".to_owned(),
                });
            };
            ring.insert_base64(key_id, encoded)?;
        }
        Ok(ring)
    }

    /// Adds one base64-encoded private key under `key_id`.
    ///
    /// # Errors
    /// Returns [`LlmCryptoError::InvalidKey`] on malformed input or a
    /// `key_id` already in the ring.
    pub fn insert_base64(&mut self, key_id: &str, encoded: &str) -> Result<(), LlmCryptoError> {
        let key_id = parse_key_id(key_id.trim())?;
        if self.keys.contains_key(&key_id) {
            return Err(LlmCryptoError::InvalidKey {
                what: "decryption ring",
                reason: format!("duplicate key_id `{key_id}`"),
            });
        }
        let bytes = decode_key("private", encoded)?;
        let private_key =
            <KemImpl as KemTrait>::PrivateKey::from_bytes(bytes.as_slice()).map_err(|e| {
                LlmCryptoError::InvalidKey {
                    what: "private",
                    reason: e.to_string(),
                }
            })?;
        self.keys.insert(key_id, private_key);
        Ok(())
    }

    /// Re-seals under the exact `key_id` the row was opened with: derives the
    /// X25519 public key from this ring's private key and delegates to
    /// [`SecretEncryption::seal`]. No key migration / `preferred_key_id`.
    ///
    /// # Errors
    /// [`LlmCryptoError::UnknownKeyId`] if the ring has no such key.
    pub fn seal_with_key_id(
        &self,
        key_id: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, LlmCryptoError> {
        let private_key = self
            .keys
            .get(key_id)
            .ok_or_else(|| LlmCryptoError::UnknownKeyId(key_id.to_owned()))?;
        let public_key = <KemImpl as KemTrait>::sk_to_pk(private_key);
        let sealer = SecretEncryption {
            key_id: key_id.to_owned(),
            public_key,
        };
        sealer.seal(plaintext, aad)
    }

    #[cfg(test)]
    #[must_use]
    pub fn derived_public_key_bytes(&self, key_id: &str) -> Option<Vec<u8>> {
        use hpke::Serializable as _;
        self.keys.get(key_id).map(|sk| {
            <KemImpl as KemTrait>::sk_to_pk(sk)
                .to_bytes()
                .as_slice()
                .to_vec()
        })
    }

    /// Opens a sealed credential. The caller supplies the canonical AAD (see
    /// [`canonical_aad`]); a mismatch — swapped ciphertext, wrong row —
    /// fails here, never silently.
    ///
    /// # Errors
    /// [`LlmCryptoError::UnknownKeyId`] if the ring has no such key;
    /// [`LlmCryptoError::MalformedCiphertext`] for truncated input;
    /// [`LlmCryptoError::OpenFailed`] on authentication failure.
    pub fn open(
        &self,
        key_id: &str,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<SecretBox<[u8]>, LlmCryptoError> {
        let private_key = self
            .keys
            .get(key_id)
            .ok_or_else(|| LlmCryptoError::UnknownKeyId(key_id.to_owned()))?;
        let Some((encapped_bytes, sealed)) = ciphertext.split_at_checked(ENCAPPED_KEY_LEN) else {
            return Err(LlmCryptoError::MalformedCiphertext);
        };
        let encapped_key = <KemImpl as KemTrait>::EncappedKey::from_bytes(encapped_bytes)
            .map_err(|_| LlmCryptoError::MalformedCiphertext)?;
        let mut receiver = hpke::setup_receiver::<AeadImpl, KdfImpl, KemImpl>(
            &OpModeR::Base,
            private_key,
            &encapped_key,
            HPKE_INFO,
        )
        .map_err(|_| LlmCryptoError::OpenFailed)?;
        let plaintext = receiver
            .open(sealed, aad)
            .map_err(|_| LlmCryptoError::OpenFailed)?;
        // Move the buffer into the `SecretBox` without an intermediate
        // copy: `Box::from(Vec)` may shrink-to-fit and abandon the
        // decrypted bytes in freed heap memory.
        let mut plaintext = Zeroizing::new(plaintext);
        Ok(SecretBox::new(
            std::mem::take(&mut *plaintext).into_boxed_slice(),
        ))
    }
}

impl Default for SecretDecryptionRing {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SecretDecryptionRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretDecryptionRing")
            .field("key_ids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret as _;

    use super::*;

    fn aad() -> Vec<u8> {
        canonical_aad(Uuid::from_u128(1), Uuid::from_u128(2), "openrouter", "v1")
    }

    #[test]
    fn roundtrip_and_aad_binding() {
        let (public_key, private_key) = generate_keypair();
        let sealer = SecretEncryption::from_base64("v1", &public_key).expect("sealer");
        let mut ring = SecretDecryptionRing::new();
        ring.insert_base64("v1", private_key.expose_secret())
            .expect("ring");

        let ciphertext = sealer.seal(b"sk-or-test", &aad()).expect("seal");
        let plaintext = ring.open("v1", &ciphertext, &aad()).expect("open");
        assert_eq!(plaintext.expose_secret(), b"sk-or-test");

        // Wrong AAD (ciphertext swapped onto another row) fails.
        let swapped = canonical_aad(Uuid::from_u128(9), Uuid::from_u128(2), "openrouter", "v1");
        assert!(matches!(
            ring.open("v1", &ciphertext, &swapped),
            Err(LlmCryptoError::OpenFailed)
        ));
        // Unknown key id fails closed; truncation is malformed.
        assert!(matches!(
            ring.open("v9", &ciphertext, &aad()),
            Err(LlmCryptoError::UnknownKeyId(_))
        ));
        assert!(matches!(
            ring.open("v1", &ciphertext[..10], &aad()),
            Err(LlmCryptoError::MalformedCiphertext)
        ));
    }

    #[test]
    fn mcp_aad_domain_separated_from_llm_aad() {
        let tenant = Uuid::from_u128(1);
        let id = Uuid::from_u128(2);
        assert_ne!(
            canonical_mcp_aad(tenant, id, "oauth2", "v1"),
            canonical_aad(tenant, id, "oauth2", "v1")
        );
        // An MCP-sealed ciphertext must not open under the LLM AAD and vice versa.
        let (public_key, private_key) = generate_keypair();
        let sealer = SecretEncryption::from_base64("v1", &public_key).expect("sealer");
        let mut ring = SecretDecryptionRing::new();
        ring.insert_base64("v1", private_key.expose_secret())
            .expect("ring");
        let mcp_aad = canonical_mcp_aad(tenant, id, "oauth2", "v1");
        let ct = sealer.seal(b"token", &mcp_aad).expect("seal");
        assert!(ring.open("v1", &ct, &mcp_aad).is_ok());
        assert!(matches!(
            ring.open("v1", &ct, &canonical_aad(tenant, id, "oauth2", "v1")),
            Err(LlmCryptoError::OpenFailed)
        ));
    }

    #[test]
    fn seal_with_key_id_roundtrip_and_derived_pubkey() {
        let (public_key, private_key) = generate_keypair();
        let mut ring = SecretDecryptionRing::new();
        ring.insert_base64("v1", private_key.expose_secret())
            .expect("ring");
        // Derived pubkey equals serve-configured pubkey byte-for-byte.
        let serve_pub = BASE64.decode(&public_key).expect("b64");
        assert_eq!(ring.derived_public_key_bytes("v1"), Some(serve_pub));
        let aad = canonical_mcp_aad(Uuid::from_u128(1), Uuid::from_u128(2), "oauth2", "v1");
        let ct = ring.seal_with_key_id("v1", b"rotated", &aad).expect("seal");
        assert_eq!(
            ring.open("v1", &ct, &aad).expect("open").expose_secret(),
            b"rotated"
        );
        assert!(matches!(
            ring.seal_with_key_id("v9", b"x", &aad),
            Err(LlmCryptoError::UnknownKeyId(_))
        ));
        assert!(matches!(
            ring.open("v9", &ct, &aad),
            Err(LlmCryptoError::UnknownKeyId(_))
        ));
    }

    #[test]
    fn ring_rotation_opens_old_and_new() {
        let (pub1, priv1) = generate_keypair();
        let (pub2, priv2) = generate_keypair();
        let sealed_v1 = SecretEncryption::from_base64("v1", &pub1)
            .expect("s1")
            .seal(b"one", &aad())
            .expect("seal1");
        let aad2 = canonical_aad(Uuid::from_u128(1), Uuid::from_u128(2), "openrouter", "v2");
        let sealed_v2 = SecretEncryption::from_base64("v2", &pub2)
            .expect("s2")
            .seal(b"two", &aad2)
            .expect("seal2");
        let ring = SecretDecryptionRing::parse_ring(&format!(
            "v1={},v2={}",
            priv1.expose_secret(),
            priv2.expose_secret()
        ))
        .expect("ring");
        assert_eq!(
            ring.open("v1", &sealed_v1, &aad())
                .expect("o1")
                .expose_secret(),
            b"one"
        );
        assert_eq!(
            ring.open("v2", &sealed_v2, &aad2)
                .expect("o2")
                .expose_secret(),
            b"two"
        );
    }

    #[test]
    fn key_ids_that_break_the_ring_format_are_rejected() {
        for bad in ["", "a,b", "a=b", "a b", " v1", "v1\n"] {
            assert!(parse_key_id(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_key_id("v2-2026.12").expect("valid"), "v2-2026.12");
        let (public, private) = generate_keypair();
        assert!(SecretEncryption::from_base64("a b", &public).is_err());
        let ring = format!("a b={}", private.expose_secret());
        assert!(SecretDecryptionRing::parse_ring(&ring).is_err());
    }

    #[test]
    fn duplicate_ring_key_id_is_rejected() {
        let (_, first) = generate_keypair();
        let (_, second) = generate_keypair();
        let ring = format!(
            "v1={}, v1 ={}",
            first.expose_secret(),
            second.expose_secret()
        );
        assert!(matches!(
            SecretDecryptionRing::parse_ring(&ring),
            Err(LlmCryptoError::InvalidKey { reason, .. }) if reason.contains("duplicate")
        ));
    }
}
