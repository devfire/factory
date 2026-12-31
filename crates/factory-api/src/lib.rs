pub mod auth;
pub mod auth_service;
pub mod client;
pub mod client_auth;
mod client_health;
mod client_identity;
pub mod client_intake;
mod client_llm;
mod client_logs;
mod client_mcp;
mod client_repositories;
mod client_resource_streams;
mod client_schedules;
mod client_skills;
mod client_stream;
mod client_trace_destinations;
pub mod client_traces;
mod client_workflows;
mod config;
mod device_auth;
pub mod dto;
pub mod error;
pub mod forge_connect;
pub mod github;
pub mod handlers;
mod intake_routes;
pub mod llm_connect;
pub mod llm_openrouter;
mod local_auth_routes;
pub mod mcp_connect;
pub mod mcp_engine;
pub mod mcp_oauth_client;
pub mod middleware;
pub mod openapi;
pub mod origin;
pub mod pkce;
mod router;
pub mod services;
mod state;
mod webhook_routes;
pub mod webhook_verify;

pub use crate::config::{ApiConfig, IpCidr, IpCidrParseError, ReadinessCheck};
pub use crate::openapi::ApiDoc;
pub use crate::router::{
    RouterBuildError, ServeError, build_router, build_router_and_openapi,
    serve_with_graceful_shutdown,
};
pub use state::{ApiState, ApiStateDeps, BrowserLogin};
