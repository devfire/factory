//! Remote-only MCP domain (issue #104): types, tool policy, split stores.

pub mod store;
pub mod types;

pub use store::{
    ConsumedMcpOAuthRequest, McpAdminStore, McpExecutionStore, McpOAuthFlowStore, McpServerPatch,
    NewMcpOAuthRequest, NewMcpServer, StoreMcpOAuthTokens, validate_binding_ceiling,
};
pub use types::{
    MAX_MCP_ALLOWED_TOOLS, MAX_MCP_ENDPOINT_BYTES, MAX_MCP_SERVER_NAME_LEN,
    MAX_MCP_SERVERS_PER_SET, MAX_MCP_TOOL_NAME_LEN, McpAuthMode, McpAuthStatus, McpEndpointUrl,
    McpOAuthMetadata, McpOAuthSecretBundle, McpServer, McpServerGrantOffer, McpServerId,
    McpServerName, McpServerRecord, McpToolPolicyError, McpTransport, McpValidationError,
    ResolvedMcpServerRef, RunMcpServerSnapshotEntry, WorkflowMcpBinding,
    effective_step_allowed_tools, valid_mcp_tool_name, validate_allowed_tools,
    validate_mcp_server_name,
};
