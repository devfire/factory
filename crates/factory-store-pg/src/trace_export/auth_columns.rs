//! How a destination's authentication is laid out in `trace_destinations`.

use factory_core::error::SharedStoreError;
use factory_core::trace::{DestinationAuth, SealedHeaders, StaticAuthKind, StoredAuth};

const SIGNED_TOKEN: &str = "signed_token";
const BASIC: &str = "basic";
const HEADERS: &str = "headers";

#[derive(Default)]
pub(super) struct AuthColumns {
    pub(super) auth_type: String,
    pub(super) issuer: Option<String>,
    pub(super) header_names: Vec<String>,
    pub(super) credential: Option<Vec<u8>>,
    pub(super) credential_key_id: Option<String>,
}

impl From<StoredAuth> for AuthColumns {
    fn from(auth: StoredAuth) -> Self {
        match auth {
            StoredAuth::SignedToken { issuer } => Self {
                auth_type: SIGNED_TOKEN.to_owned(),
                issuer: Some(issuer),
                header_names: Vec::new(),
                credential: None,
                credential_key_id: None,
            },
            StoredAuth::Static(sealed) => Self {
                auth_type: match sealed.kind {
                    StaticAuthKind::Basic => BASIC,
                    StaticAuthKind::Headers => HEADERS,
                }
                .to_owned(),
                issuer: None,
                header_names: sealed.header_names,
                credential: Some(sealed.ciphertext),
                credential_key_id: Some(sealed.key_id),
            },
        }
    }
}

impl AuthColumns {
    pub(super) fn stored(self) -> Result<StoredAuth, SharedStoreError> {
        let kind = match self.auth_type.as_str() {
            SIGNED_TOKEN => None,
            BASIC => Some(StaticAuthKind::Basic),
            HEADERS => Some(StaticAuthKind::Headers),
            _ => return Err(self.decode_error()),
        };
        match (kind, self.issuer, self.credential, self.credential_key_id) {
            (None, Some(issuer), None, None) => Ok(StoredAuth::SignedToken { issuer }),
            (Some(kind), None, Some(ciphertext), Some(key_id)) => {
                Ok(StoredAuth::Static(SealedHeaders {
                    kind,
                    header_names: self.header_names,
                    ciphertext,
                    key_id,
                }))
            }
            (None | Some(_), _, _, _) => Err(SharedStoreError::Decode {
                entity: "trace_destination",
                message: "authentication columns disagree".to_owned(),
                source: None,
            }),
        }
    }

    fn decode_error(&self) -> SharedStoreError {
        SharedStoreError::Decode {
            entity: "trace_destination",
            message: format!("unknown auth type {:?}", self.auth_type),
            source: None,
        }
    }
}

/// The stored form without its ciphertext.
pub(super) fn shown(auth: StoredAuth) -> DestinationAuth {
    match auth {
        StoredAuth::SignedToken { issuer } => DestinationAuth::SignedToken { issuer },
        StoredAuth::Static(sealed) => DestinationAuth::Static {
            kind: sealed.kind,
            header_names: sealed.header_names,
        },
    }
}
