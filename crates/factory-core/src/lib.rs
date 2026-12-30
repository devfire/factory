/// Generates bidirectional DB/wire string conversions for a fieldless enum from
/// a single `Variant => "str"` table, preventing serialization/parsing drift.
macro_rules! db_enum {
    (
        $ty:ident, kind = $kind:literal {
            $($variant:ident => $str:literal),+ $(,)?
        }
    ) => {
        impl $ty {
            #[must_use]
            pub const fn as_db_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $str,)+
                }
            }
        }

        impl core::str::FromStr for $ty {
            type Err = $crate::error::ParseEnumError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($str => Ok(Self::$variant),)+
                    other => Err($crate::error::ParseEnumError {
                        kind: $kind,
                        value: other.to_owned(),
                    }),
                }
            }
        }
    };
    (
        $ty:ident, parse_opt {
            $($variant:ident => $str:literal),+ $(,)?
        }
    ) => {
        impl $ty {
            #[must_use]
            pub const fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $str,)+
                }
            }

            #[must_use]
            pub fn parse(raw: &str) -> Option<Self> {
                match raw {
                    $($str => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

pub mod dsl_exec;
pub mod egress;
pub mod error;
pub mod events;
pub mod forge;
pub mod identity;
pub mod identity_admin;
#[cfg(any(test, feature = "test-support"))]
pub mod identity_memory;
pub mod ids;
pub mod intake;
pub mod llm_bedrock;
pub mod llm_crypto;
pub mod llm_enrollment;
pub mod llm_provider;
pub mod local_auth;
pub mod mcp;
pub mod mcp_oauth;
pub mod model;
pub mod percent_encoding;
pub mod ports;
pub mod repository;
pub mod skill;
pub mod store_error;
#[cfg(test)]
pub(crate) mod test_support;
pub mod text;
pub mod trace;
pub mod worker;
