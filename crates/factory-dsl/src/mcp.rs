use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Maximum byte length of an MCP server name referenced by a task.
pub const MAX_MCP_SERVER_NAME_LEN: usize = 64;
/// Maximum byte length of an MCP tool name.
pub const MAX_MCP_TOOL_NAME_LEN: usize = 128;

/// Returns whether `s` matches `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`.
#[must_use]
pub fn validate_mcp_server_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_MCP_SERVER_NAME_LEN
        && s != "."
        && s != ".."
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Alias matching the naming used for other DSL name validators.
#[must_use]
pub fn is_valid_mcp_server_name(s: &str) -> bool {
    validate_mcp_server_name(s)
}

/// Returns whether `s` is a valid MCP tool name: non-empty, at most
/// [`MAX_MCP_TOOL_NAME_LEN`] bytes, all bytes ASCII graphic (no controls,
/// spaces, DEL, or non-ASCII).
#[must_use]
pub fn valid_mcp_tool_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_MCP_TOOL_NAME_LEN
        && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Alias matching the naming used for other DSL name validators.
#[must_use]
pub fn is_valid_mcp_tool_name(s: &str) -> bool {
    valid_mcp_tool_name(s)
}

/// Detailed `omp_yolo` MCP server reference: server name plus an optional
/// per-step tool allowlist that may only narrow the workflow binding ceiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct McpServerStepConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_tools: Option<Vec<String>>,
}

/// Reference to a tenant-configured remote MCP server on an `omp_yolo` step.
///
/// Hand-rolled `Deserialize` (not `#[serde(untagged)]`) so unknown fields and
/// duplicate keys in the mapping form are rejected deterministically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpServerRef {
    /// Shorthand: server name only (inherits the workflow binding's ceiling).
    Name(String),
    /// Detailed form with optional per-step tool allowlist.
    Detailed(McpServerStepConfig),
}

impl McpServerRef {
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Name(name) => name,
            Self::Detailed(cfg) => &cfg.name,
        }
    }

    #[must_use]
    pub fn allowed_tools(&self) -> Option<&[String]> {
        match self {
            Self::Name(_) => None,
            Self::Detailed(cfg) => cfg.allowed_tools.as_deref(),
        }
    }
}

impl Serialize for McpServerRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Name(name) => serializer.serialize_str(name),
            Self::Detailed(cfg) => cfg.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for McpServerRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct McpServerRefVisitor;

        impl<'de> Visitor<'de> for McpServerRefVisitor {
            type Value = McpServerRef;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an MCP server name string or a map with `name` and optional `allowed_tools`")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(McpServerRef::Name(value.to_owned()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(McpServerRef::Name(value))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut name: Option<String> = None;
                let mut allowed_tools: Option<Vec<String>> = None;
                let mut allowed_tools_seen = false;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => {
                            if name.is_some() {
                                return Err(de::Error::duplicate_field("name"));
                            }
                            name = Some(map.next_value()?);
                        }
                        "allowed_tools" => {
                            if allowed_tools_seen {
                                return Err(de::Error::duplicate_field("allowed_tools"));
                            }
                            allowed_tools_seen = true;
                            allowed_tools = map.next_value()?;
                        }
                        other => {
                            return Err(de::Error::unknown_field(
                                other,
                                &["name", "allowed_tools"],
                            ));
                        }
                    }
                }
                let name = name.ok_or_else(|| de::Error::missing_field("name"))?;
                Ok(McpServerRef::Detailed(McpServerStepConfig {
                    name,
                    allowed_tools,
                }))
            }
        }

        deserializer.deserialize_any(McpServerRefVisitor)
    }
}
