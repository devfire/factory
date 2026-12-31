//! OTLP export: tenant-managed destinations and the workers' outbox.

mod auth_columns;
mod destinations;
mod outbox;
mod references;

pub(crate) use references::{named_destinations, require_destinations_tx};
