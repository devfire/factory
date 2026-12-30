//! OTLP/HTTP trace export with short-lived tokens. Worker side only.

mod exporter;
mod mapping;
mod signer;

pub use exporter::{OtlpConfig, OtlpError, OtlpExporter};
pub use mapping::encode_batch;
