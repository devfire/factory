//! Typed client helpers for task log discovery and download
//! (`/v1/runs/{run_id}/tasks/{task_id}/logs[/{log_id}]`).

use factory_core::model::MAX_ARTIFACT_BYTES;
use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::TaskLogListResponse;

/// One page of a task log download, with the server's paging headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskLogDownload {
    /// Raw log bytes in this page.
    pub bytes: Vec<u8>,
    /// Whether more bytes follow this page (`X-Has-More: true`).
    pub has_more: bool,
    /// Offset of the next page (`X-Next-Offset`), when the server sent it.
    pub next_offset: Option<u64>,
}

impl FactoryClient {
    /// Lists downloadable log metadata for a task via `GET /v1/runs/{run_id}/tasks/{task_id}/logs`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`404` when missing), URL, or decode failure.
    pub async fn list_task_logs(
        &self,
        run_id: Uuid,
        task_id: Uuid,
    ) -> Result<TaskLogListResponse, ClientError> {
        self.get_json(&format!("v1/runs/{run_id}/tasks/{task_id}/logs"))
            .await
    }

    /// Downloads raw task log bytes via `GET /v1/runs/{run_id}/tasks/{task_id}/logs/{log_id}`,
    /// optionally bounded by `offset` and `limit`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`404` when missing, `422` on invalid pagination),
    /// transport, or size-limit failure.
    pub async fn download_task_log(
        &self,
        run_id: Uuid,
        task_id: Uuid,
        log_id: &str,
        offset: Option<u64>,
        limit: Option<u64>,
    ) -> Result<TaskLogDownload, ClientError> {
        // `log_id` is caller-supplied: never interpolate it into the URL
        // string, where `../`, `?`, or `#` would traverse or inject a
        // query/fragment. Push it as a single (percent-encoded) segment.
        if log_id.is_empty() || log_id == ".." || log_id == "." || log_id.contains(['/', '\\']) {
            return Err(ClientError::InvalidUrl(format!(
                "log_id must be a single non-empty path segment, got `{log_id}`"
            )));
        }
        let mut url = self.join_url(&format!("v1/runs/{run_id}/tasks/{task_id}/logs"))?;
        url.path_segments_mut()
            .map_err(|()| ClientError::InvalidUrl("base URL cannot have path segments".to_owned()))?
            .push(log_id);
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(off) = offset {
                pairs.append_pair("offset", &off.to_string());
            }
            if let Some(lim) = limit {
                pairs.append_pair("limit", &lim.to_string());
            }
        }
        let resp = self
            .execute_with_retry(Method::GET, &url, None, None::<&()>)
            .await?;
        // Read the paging headers before the body is consumed. Absent
        // headers mean the whole log fit in this page.
        let has_more = resp
            .headers()
            .get("x-has-more")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let next_offset = resp
            .headers()
            .get("x-next-offset")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let bytes = factory_egress::read_body_capped(resp, MAX_ARTIFACT_BYTES)
            .await
            .map_err(|e| crate::client::map_body_error(MAX_ARTIFACT_BYTES, e))?;
        Ok(TaskLogDownload {
            bytes,
            has_more,
            next_offset,
        })
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::FactoryClient;
    use crate::client::ClientError;

    #[tokio::test]
    async fn download_task_log_rejects_path_traversal_log_id() {
        let client = FactoryClient::anonymous("http://127.0.0.1:9").unwrap();
        for bad in ["", "..", ".", "../x", "a/b", "a\\b"] {
            let err = client
                .download_task_log(Uuid::nil(), Uuid::nil(), bad, None, None)
                .await
                .unwrap_err();
            assert!(matches!(err, ClientError::InvalidUrl(_)), "{bad}: {err:?}");
        }
    }
}
