//! Ed25519 tokens from a key that lives only in this process. The public half
//! is stored before anything is signed.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use factory_core::trace::{
    ExportError, ExportTarget, TraceSigningKey, TraceSigningKeyStore, destination_audience,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tokio::sync::Mutex;
use uuid::Uuid;

/// A key is replaced once it is this old, when an export needs one.
const KEY_ROTATION: TimeDelta = TimeDelta::minutes(60);
/// How long the public half verifies: longer than the last token it signed.
const KEY_LIFETIME: TimeDelta = TimeDelta::minutes(75);
const TOKEN_LIFETIME: TimeDelta = TimeDelta::minutes(5);

struct Key {
    kid: Uuid,
    pair: Ed25519KeyPair,
    created_at: DateTime<Utc>,
}

pub(crate) struct Signer {
    keys: Arc<dyn TraceSigningKeyStore>,
    current: Mutex<Option<Key>>,
}

fn encode(json: &serde_json::Value) -> String {
    URL_SAFE_NO_PAD.encode(json.to_string())
}

impl Signer {
    pub(crate) fn new(keys: Arc<dyn TraceSigningKeyStore>) -> Self {
        Self {
            keys,
            current: Mutex::new(None),
        }
    }

    async fn generate(&self, now: DateTime<Utc>) -> Result<Key, ExportError> {
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| ExportError::Signing)?;
        let pair =
            Ed25519KeyPair::from_pkcs8(document.as_ref()).map_err(|_| ExportError::Signing)?;
        let kid = Uuid::new_v4();
        let public = TraceSigningKey {
            kid,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        self.keys
            .publish_signing_key(&public, now + KEY_LIFETIME)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "failed to publish a trace signing key");
                ExportError::Signing
            })?;
        Ok(Key {
            kid,
            pair,
            created_at: now,
        })
    }

    /// A token for one request to `target`, valid for five minutes.
    pub(crate) async fn token(
        &self,
        target: &ExportTarget,
        issuer: &str,
        now: DateTime<Utc>,
    ) -> Result<String, ExportError> {
        let mut current = self.current.lock().await;
        let key = match current.take() {
            Some(key) if now - key.created_at < KEY_ROTATION => key,
            Some(_) | None => self.generate(now).await?,
        };
        let header = serde_json::json!({"alg": "EdDSA", "typ": "JWT", "kid": key.kid});
        let claims = serde_json::json!({
            "iss": issuer,
            "sub": target.tenant_id,
            "tenant_id": target.tenant_id,
            "aud": destination_audience(target.id),
            "iat": now.timestamp(),
            "exp": (now + TOKEN_LIFETIME).timestamp(),
        });
        let message = format!("{}.{}", encode(&header), encode(&claims));
        let signature = URL_SAFE_NO_PAD.encode(key.pair.sign(message.as_bytes()));
        *current = Some(key);
        Ok(format!("{message}.{signature}"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use async_trait::async_trait;
    use factory_core::error::RunStoreError;
    use factory_core::ids::TraceDestinationId;
    use factory_core::trace::StoredAuth;
    use ring::signature::{ED25519, UnparsedPublicKey};

    use super::*;

    const ISSUER: &str = "https://factory.example.com";

    #[derive(Default)]
    struct Keys(StdMutex<Vec<(TraceSigningKey, DateTime<Utc>)>>);

    #[async_trait]
    impl TraceSigningKeyStore for Keys {
        async fn publish_signing_key(
            &self,
            key: &TraceSigningKey,
            expires_at: DateTime<Utc>,
        ) -> Result<(), RunStoreError> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((key.clone(), expires_at));
            Ok(())
        }
    }

    fn verify(keys: &Keys, token: &str, at: DateTime<Utc>) -> serde_json::Value {
        let parts: Vec<&str> = token.split('.').collect();
        let [header, claims, signature] = parts.as_slice() else {
            panic!("{token}");
        };
        let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).expect("base64");
        let header_json: serde_json::Value =
            serde_json::from_slice(&decode(header)).expect("header");
        let keys = keys
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (key, _) = keys
            .iter()
            .find(|(key, expires)| header_json["kid"] == key.kid.to_string() && *expires > at)
            .expect("the key is published and unexpired");
        UnparsedPublicKey::new(&ED25519, &key.public_key)
            .verify(format!("{header}.{claims}").as_bytes(), &decode(signature))
            .expect("signature");
        serde_json::from_slice(&decode(claims)).expect("claims")
    }

    #[tokio::test]
    async fn tokens_verify_until_they_expire_across_a_rotation() {
        let keys = Arc::new(Keys::default());
        let signer = Signer::new(keys.clone());
        let target = ExportTarget {
            id: TraceDestinationId::new(),
            tenant_id: Uuid::new_v4(),
            endpoint: "https://otel.example.com".to_owned(),
            auth: StoredAuth::SignedToken {
                issuer: ISSUER.to_owned(),
            },
            capture_content: false,
        };
        let start = Utc::now();
        signer.token(&target, ISSUER, start).await.expect("token");
        let last = start + KEY_ROTATION - TimeDelta::seconds(1);
        let before = signer.token(&target, ISSUER, last).await.expect("token");
        let after = signer
            .token(&target, ISSUER, start + KEY_ROTATION)
            .await
            .expect("token");

        let expiry = last + TOKEN_LIFETIME;
        let claims = verify(&keys, &before, expiry);
        assert_eq!(claims["exp"], expiry.timestamp());
        assert_eq!(claims["aud"], destination_audience(target.id));
        assert_eq!(claims["iss"], ISSUER);
        assert_eq!(claims["sub"], target.tenant_id.to_string());
        verify(&keys, &after, start + KEY_ROTATION);
        let published = keys
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert_eq!(published, 2, "one key per hour");
    }
}
