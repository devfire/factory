//! Schemas for constraints on array items and map keys, which field
//! attributes cannot express.

use factory_core::mcp::{MAX_MCP_ALLOWED_TOOLS, MAX_MCP_TOOL_NAME_LEN};
use factory_dsl::{MAX_ENV_KEY_LEN, MAX_ENV_VALUE_LEN, MAX_ENV_VARS};
use utoipa::openapi::schema::{Array, ArrayBuilder, Object, ObjectBuilder, SchemaType, Type};

use super::repositories::MAX_FORGE_NAME_BYTES;
use super::requests::{MAX_VERIFY_ARG_BYTES, MAX_VERIFY_ARGS};

fn string(max_length: usize) -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::String)
        .min_length(Some(1))
        .max_length(Some(max_length))
}

pub(super) fn verify_command() -> Array {
    ArrayBuilder::new()
        .items(string(MAX_VERIFY_ARG_BYTES))
        .max_items(Some(MAX_VERIFY_ARGS))
        .build()
}

/// Repository names in a bulk registration: same bounds and pattern the
/// single-create `name` publishes, applied to each item.
pub(super) fn forge_names() -> Array {
    ArrayBuilder::new()
        .items(string(MAX_FORGE_NAME_BYTES).pattern(Some("^[A-Za-z0-9._-]+$")))
        .min_items(Some(1))
        .max_items(Some(100))
        .description(Some("Repository names within the connection's account."))
        .build()
}

pub(super) fn allowed_tools() -> Array {
    ArrayBuilder::new()
        .schema_type(SchemaType::from_iter([Type::Array, Type::Null]))
        .items(string(MAX_MCP_TOOL_NAME_LEN).pattern(Some("^[!-~]+$")))
        .min_items(Some(1))
        .max_items(Some(MAX_MCP_ALLOWED_TOOLS))
        .unique_items(true)
        .description(Some("Tools to allow; `null` or omitted allows all."))
        .build()
}

fn environment_of(schema_type: SchemaType) -> Object {
    ObjectBuilder::new()
        .schema_type(schema_type)
        .property_names(Some(
            string(MAX_ENV_KEY_LEN).pattern(Some("^[A-Za-z_][A-Za-z0-9_]*$")),
        ))
        .additional_properties(Some(
            ObjectBuilder::new()
                .schema_type(Type::String)
                .max_length(Some(MAX_ENV_VALUE_LEN)),
        ))
        .max_properties(Some(MAX_ENV_VARS))
        .description(Some("Non-secret environment for `command` steps."))
        .build()
}

pub(super) fn environment() -> Object {
    environment_of(Type::Object.into())
}
