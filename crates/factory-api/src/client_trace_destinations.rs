//! Typed client for `/v1/trace-destinations`.

use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::client_stream::SnapshotStream;
use crate::dto::{
    CreateTraceDestinationRequest, RequeueTraceExportsResponse, TraceDestinationListResponse,
    TraceDestinationResponse, UpdateTraceDestinationRequest,
};

impl FactoryClient {
    /// Lists the destinations via `GET /v1/trace-destinations`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP, URL, or decode failure.
    pub async fn list_trace_destinations(
        &self,
    ) -> Result<TraceDestinationListResponse, ClientError> {
        self.get_json("v1/trace-destinations").await
    }

    /// Reads one destination via `GET /v1/trace-destinations/{id}`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::list_trace_destinations`], and `404` when missing.
    pub async fn get_trace_destination(
        &self,
        id: Uuid,
    ) -> Result<TraceDestinationResponse, ClientError> {
        self.get_json(&format!("v1/trace-destinations/{id}")).await
    }

    /// Adds a destination via `POST /v1/trace-destinations`.
    ///
    /// # Errors
    ///
    /// `403` for members, `409` for a taken name, `422` for a bad endpoint or
    /// credential, `503` without a configured issuer or encryption key.
    pub async fn create_trace_destination(
        &self,
        request: &CreateTraceDestinationRequest,
    ) -> Result<TraceDestinationResponse, ClientError> {
        self.request_json(Method::POST, "v1/trace-destinations", None, Some(request))
            .await
    }

    /// Changes a destination via `PATCH /v1/trace-destinations/{id}`.
    ///
    /// # Errors
    ///
    /// `403` for members, `404` when missing, `409` for a taken name, and as
    /// [`FactoryClient::create_trace_destination`] for a new credential.
    pub async fn update_trace_destination(
        &self,
        id: Uuid,
        request: &UpdateTraceDestinationRequest,
    ) -> Result<TraceDestinationResponse, ClientError> {
        self.request_json(
            Method::PATCH,
            &format!("v1/trace-destinations/{id}"),
            None,
            Some(request),
        )
        .await
    }

    /// Deletes a destination via `DELETE /v1/trace-destinations/{id}`.
    ///
    /// # Errors
    ///
    /// `403` for members, `404` when missing.
    pub async fn delete_trace_destination(&self, id: Uuid) -> Result<(), ClientError> {
        self.delete_empty(&format!("v1/trace-destinations/{id}"))
            .await
    }

    /// Queues dead letters again via
    /// `POST /v1/trace-destinations/{id}/requeue`.
    ///
    /// # Errors
    ///
    /// `403` for members, `404` when missing.
    pub async fn requeue_trace_exports(
        &self,
        id: Uuid,
    ) -> Result<RequeueTraceExportsResponse, ClientError> {
        self.request_json(
            Method::POST,
            &format!("v1/trace-destinations/{id}/requeue"),
            None,
            None::<&()>,
        )
        .await
    }

    /// Follows the destinations via
    /// `GET /v1/trace-destinations/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_trace_destinations(
        &self,
    ) -> Result<SnapshotStream<'_, TraceDestinationListResponse>, ClientError> {
        let url = self.join_url("v1/trace-destinations/events/stream")?;
        self.open_snapshots(url).await
    }
}
