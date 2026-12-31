//! How an export request authenticates: a token Factory signs, or headers the
//! tenant supplies, such as an API key. Supplied values are HPKE-boxed by the
//! server and opened only by a worker.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use secrecy::{ExposeSecret as _, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ids::TraceDestinationId;
use crate::llm_crypto::{
    LlmCryptoError, SecretDecryptionRing, SecretEncryption, canonical_trace_aad,
};

pub const MAX_AUTH_HEADERS: usize = 8;
pub const MAX_AUTH_HEADER_NAME_BYTES: usize = 64;
pub const MAX_AUTH_HEADER_VALUE_BYTES: usize = 4_096;

const AUTHORIZATION: &str = "authorization";
/// Headers that frame the request or belong to the connection.
const RESERVED_HEADERS: [&str; 10] = [
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "expect",
    "host",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Why supplied headers were refused. Messages never include a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("basic authentication needs a username without `:` and a password")]
    Basic,
    #[error("give 1 to {MAX_AUTH_HEADERS} headers")]
    Count,
    #[error("`{0}` is not a header name an export may set")]
    Name(String),
    #[error("header `{0}` is given twice")]
    Duplicate(String),
    #[error(
        "header `{0}` needs a value of at most {MAX_AUTH_HEADER_VALUE_BYTES} visible ASCII bytes"
    )]
    Value(String),
}

/// What the tenant chose, kept only so it can be shown back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticAuthKind {
    Basic,
    Headers,
}

/// Validated request headers. Names are lowercase.
#[derive(Debug, Clone)]
pub struct AuthHeaders {
    kind: StaticAuthKind,
    entries: Vec<(String, SecretString)>,
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn header_name(raw: &str) -> Result<String, CredentialError> {
    let name = raw.to_ascii_lowercase();
    if name.is_empty()
        || name.len() > MAX_AUTH_HEADER_NAME_BYTES
        || !name.bytes().all(is_token_byte)
        || name.starts_with("proxy-")
        || RESERVED_HEADERS.contains(&name.as_str())
    {
        return Err(CredentialError::Name(
            raw.chars().take(MAX_AUTH_HEADER_NAME_BYTES).collect(),
        ));
    }
    Ok(name)
}

fn header_value(name: &str, raw: &str) -> Result<SecretString, CredentialError> {
    // A value read from a file or variable often ends in a newline.
    let value = raw.trim();
    if value.is_empty()
        || value.len() > MAX_AUTH_HEADER_VALUE_BYTES
        || !value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
    {
        return Err(CredentialError::Value(name.to_owned()));
    }
    Ok(SecretString::from(value))
}

fn parse_entries(
    headers: &BTreeMap<String, SecretString>,
) -> Result<Vec<(String, SecretString)>, CredentialError> {
    let mut entries: Vec<(String, SecretString)> = Vec::with_capacity(headers.len());
    for (raw, value) in headers {
        let name = header_name(raw)?;
        if entries.iter().any(|(held, _)| *held == name) {
            return Err(CredentialError::Duplicate(name));
        }
        let value = header_value(&name, value.expose_secret())?;
        entries.push((name, value));
    }
    Ok(entries)
}

impl AuthHeaders {
    /// `Authorization: Basic …` plus any `extra` headers.
    ///
    /// # Errors
    /// [`CredentialError`] for an unusable username, password or header.
    pub fn basic(
        username: &str,
        password: &SecretString,
        extra: &BTreeMap<String, SecretString>,
    ) -> Result<Self, CredentialError> {
        let username = username.trim();
        let password = password.expose_secret().trim();
        if username.is_empty() || username.contains(':') || password.is_empty() {
            return Err(CredentialError::Basic);
        }
        let mut entries = parse_entries(extra)?;
        if entries.iter().any(|(name, _)| name == AUTHORIZATION) {
            return Err(CredentialError::Duplicate(AUTHORIZATION.to_owned()));
        }
        let pair = Zeroizing::new(format!("{username}:{password}"));
        let encoded = Zeroizing::new(BASE64.encode(pair.as_bytes()));
        let value = Zeroizing::new(format!("Basic {}", encoded.as_str()));
        entries.push((
            AUTHORIZATION.to_owned(),
            header_value(AUTHORIZATION, &value)?,
        ));
        Self::bounded(StaticAuthKind::Basic, entries)
    }

    /// The headers as given.
    ///
    /// # Errors
    /// [`CredentialError`] for an unusable header, or none.
    pub fn headers(headers: &BTreeMap<String, SecretString>) -> Result<Self, CredentialError> {
        Self::bounded(StaticAuthKind::Headers, parse_entries(headers)?)
    }

    fn bounded(
        kind: StaticAuthKind,
        entries: Vec<(String, SecretString)>,
    ) -> Result<Self, CredentialError> {
        if entries.is_empty() || entries.len() > MAX_AUTH_HEADERS {
            return Err(CredentialError::Count);
        }
        Ok(Self { kind, entries })
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(name, value)| (name.as_str(), value.expose_secret()))
    }

    /// Seals the headers to one destination of one tenant at one endpoint, so
    /// ciphertext moved to another row or address does not open.
    ///
    /// # Errors
    /// Returns [`LlmCryptoError::SealFailed`] if HPKE encapsulation fails.
    pub fn seal(
        &self,
        sealer: &SecretEncryption,
        tenant_id: Uuid,
        destination: TraceDestinationId,
        endpoint: &str,
    ) -> Result<SealedHeaders, LlmCryptoError> {
        // One `name:value` line each: neither part can hold a newline.
        let mut plaintext = Zeroizing::new(String::new());
        for (name, value) in self.iter() {
            for part in [name, ":", value, "\n"] {
                plaintext.push_str(part);
            }
        }
        let aad = canonical_trace_aad(tenant_id, destination.as_uuid(), endpoint, sealer.key_id());
        Ok(SealedHeaders {
            kind: self.kind,
            header_names: self.entries.iter().map(|(name, _)| name.clone()).collect(),
            ciphertext: sealer.seal(plaintext.as_bytes(), &aad)?,
            key_id: sealer.key_id().to_owned(),
        })
    }
}

/// Headers as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedHeaders {
    pub kind: StaticAuthKind,
    pub header_names: Vec<String>,
    pub ciphertext: Vec<u8>,
    pub key_id: String,
}

impl SealedHeaders {
    /// # Errors
    /// [`LlmCryptoError`] if the ring has no such key, the ciphertext belongs
    /// to another destination, or its content is not a header list.
    pub fn open(
        &self,
        ring: &SecretDecryptionRing,
        tenant_id: Uuid,
        destination: TraceDestinationId,
        endpoint: &str,
    ) -> Result<AuthHeaders, LlmCryptoError> {
        let aad = canonical_trace_aad(tenant_id, destination.as_uuid(), endpoint, &self.key_id);
        let plaintext = ring.open(&self.key_id, &self.ciphertext, &aad)?;
        let text = std::str::from_utf8(plaintext.expose_secret())
            .map_err(|_| LlmCryptoError::MalformedCiphertext)?;
        let entries = text
            .lines()
            .map(|line| {
                line.split_once(':')
                    .map(|(name, value)| (name.to_owned(), SecretString::from(value)))
                    .ok_or(LlmCryptoError::MalformedCiphertext)
            })
            .collect::<Result<_, _>>()?;
        Ok(AuthHeaders {
            kind: self.kind,
            entries,
        })
    }
}

/// How a destination authenticates, as written and as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredAuth {
    /// A short-lived token signed by the worker; `issuer` is its `iss`.
    SignedToken {
        issuer: String,
    },
    Static(SealedHeaders),
}

/// How a destination authenticates, as shown: never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationAuth {
    SignedToken {
        issuer: String,
    },
    Static {
        kind: StaticAuthKind,
        header_names: Vec<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm_crypto::generate_keypair;

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, SecretString> {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_owned(), SecretString::from(*value)))
            .collect()
    }

    fn pairs(headers: &AuthHeaders) -> Vec<(&str, &str)> {
        headers.iter().collect()
    }

    #[test]
    fn basic_encodes_the_pair_after_the_extra_headers() -> Result<(), CredentialError> {
        let headers = AuthHeaders::basic(
            "pk-lf-1",
            &SecretString::from("sk-lf-2\n"),
            &map(&[("X-Langfuse-Ingestion-Version", "4")]),
        )?;
        assert_eq!(
            pairs(&headers),
            [
                ("x-langfuse-ingestion-version", "4"),
                ("authorization", "Basic cGstbGYtMTpzay1sZi0y"),
            ]
        );
        Ok(())
    }

    #[test]
    fn unusable_headers_are_refused_without_echoing_a_value() {
        for (entries, error) in [
            (&[][..], CredentialError::Count),
            (&[("host", "x")][..], CredentialError::Name("host".into())),
            (
                &[("Proxy-Authorization", "x")][..],
                CredentialError::Name("Proxy-Authorization".into()),
            ),
            (&[("a b", "x")][..], CredentialError::Name("a b".into())),
            (
                &[("x-key", "a\r\nb")][..],
                CredentialError::Value("x-key".into()),
            ),
            (
                &[("x-key", " ")][..],
                CredentialError::Value("x-key".into()),
            ),
            (
                &[("X-Key", "a"), ("x-key", "b")][..],
                CredentialError::Duplicate("x-key".into()),
            ),
        ] {
            assert_eq!(
                AuthHeaders::headers(&map(entries)).map(|_| ()),
                Err(error),
                "{entries:?}"
            );
        }
        let password = SecretString::from("p");
        for (username, extra, error) in [
            ("a:b", map(&[]), CredentialError::Basic),
            (
                "a",
                map(&[("Authorization", "x")]),
                CredentialError::Duplicate("authorization".into()),
            ),
        ] {
            assert_eq!(
                AuthHeaders::basic(username, &password, &extra).map(|_| ()),
                Err(error)
            );
        }
    }

    #[test]
    fn sealed_headers_open_only_for_their_destination_and_endpoint()
    -> Result<(), Box<dyn std::error::Error>> {
        let (public, private) = generate_keypair();
        let sealer = SecretEncryption::from_base64("v1", &public)?;
        let mut ring = SecretDecryptionRing::new();
        ring.insert_base64("v1", private.expose_secret())?;
        let (tenant, id, endpoint) = (
            Uuid::new_v4(),
            TraceDestinationId::new(),
            "https://otel.example.com/",
        );
        let headers =
            AuthHeaders::headers(&map(&[("authorization", "Bearer a:b"), ("x-project", "p")]))?;
        let boxed = headers.seal(&sealer, tenant, id, endpoint)?;
        assert_eq!(boxed.header_names, ["authorization", "x-project"]);

        let opened = boxed.open(&ring, tenant, id, endpoint)?;
        assert_eq!(pairs(&opened), pairs(&headers));
        for refused in [
            boxed.open(&ring, Uuid::new_v4(), id, endpoint),
            boxed.open(&ring, tenant, TraceDestinationId::new(), endpoint),
            boxed.open(&ring, tenant, id, "https://elsewhere.example.com/"),
        ] {
            assert!(refused.is_err());
        }
        Ok(())
    }
}
