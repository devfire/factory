//! Live output of a run's steps, transport-free: `/v1` and the Web UI frame
//! the same items as SSE.

use std::time::Duration;

use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::model::LiveOutputChunk;
use tokio_stream::wrappers::ReceiverStream;

use crate::ApiState;
use crate::error::ApiError;
use crate::services::stream::{ActiveSseGuard, SessionRef, StreamLoop, StreamScope, WaitOutcome};

/// Chunks read per store query.
const OUTPUT_BATCH_LIMIT: u32 = 64;

/// One item of a run's live output stream.
#[derive(Debug)]
pub enum OutputStreamItem {
    Chunk(LiveOutputChunk),
    /// A read failed; the stream stays open and retries after this delay.
    Retry(Duration),
    /// The run is finished and all retained output up to `seq` was delivered.
    Done {
        seq: i64,
    },
}

impl ApiState {
    /// Follows the output of one run's steps with `seq > cursor` until the run
    /// finishes, the consumer goes away, the session or run stops being
    /// accessible, or the server shuts down.
    ///
    /// `503` when a stream cap is reached, `404` for a run the tenant cannot
    /// see.
    pub async fn follow_run_output(
        &self,
        auth: AuthContext,
        session: SessionRef,
        run_id: RunId,
        cursor: i64,
    ) -> Result<ReceiverStream<OutputStreamItem>, ApiError> {
        let permit = self.streams.quota.try_acquire(&auth, &session)?;
        self.runs().get(&auth, run_id).await?;
        let (stream, items) = self.stream_loop(StreamScope {
            auth,
            session,
            run_id: Some(run_id),
            min_read_gap: Duration::ZERO,
        });
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = ActiveSseGuard::enter();
            drive_output(stream, run_id, cursor).await;
        });
        Ok(items)
    }
}

async fn drive_output(mut stream: StreamLoop<OutputStreamItem>, id: RunId, mut cursor: i64) {
    let tenant = stream.auth().tenant_id;
    loop {
        if !stream.revalidate_if_due().await {
            break;
        }
        // Status before output, as for run events: a run already finished
        // here has written all of its output.
        let runs = stream.runs();
        let read = async {
            let run = runs.get(stream.auth(), id).await?;
            let chunks = runs
                .output_after(stream.auth(), id, cursor, OUTPUT_BATCH_LIMIT)
                .await?;
            Ok::<_, ApiError>((run.status.is_terminal(), chunks))
        };
        let (finished, chunks) = match read.await {
            Ok(read) => read,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant,
                    run_id = %id,
                    cursor,
                    error = %err.detail,
                    "run output stream read failed"
                );
                if !stream.backoff_and_sleep(OutputStreamItem::Retry).await {
                    break;
                }
                continue;
            }
        };
        stream.reset_backoff();
        let full_batch = chunks.len() >= usize::try_from(OUTPUT_BATCH_LIMIT).unwrap_or(usize::MAX);
        for chunk in chunks {
            cursor = chunk.seq;
            if !stream.send(OutputStreamItem::Chunk(chunk)).await {
                return;
            }
        }
        if full_batch {
            if stream.is_stopped() {
                break;
            }
            continue;
        }
        if finished {
            stream.send(OutputStreamItem::Done { seq: cursor }).await;
            break;
        }
        match stream
            .wait_for_change(|event| changes_output(event, tenant, id))
            .await
        {
            WaitOutcome::Changed => {}
            WaitOutcome::Stopped => break,
        }
    }
}

/// New output, or a run change that may have finished the run.
fn changes_output(event: &ChangeEvent, tenant: uuid::Uuid, id: RunId) -> bool {
    match event {
        ChangeEvent::TaskOutput { tenant_id, run_id }
        | ChangeEvent::Run {
            tenant_id, run_id, ..
        } => *tenant_id == tenant && *run_id == id,
        ChangeEvent::Resync => true,
        ChangeEvent::Workflow { .. }
        | ChangeEvent::WorkItem { .. }
        | ChangeEvent::Resource { .. }
        | ChangeEvent::TaskReady
        | ChangeEvent::CapacityFreed
        | ChangeEvent::TraceSpans { .. }
        | ChangeEvent::TraceExport => false,
    }
}
