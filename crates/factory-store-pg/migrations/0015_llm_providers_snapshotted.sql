-- Issue #83: distinguish "run created with no LLM bindings" (snapshot
-- taken, empty) from "legacy run created before snapshotting existed"
-- (no snapshot). `load_execution_connections` may only fall back to a
-- workflow's live bindings for legacy runs (`false`); snapshotted runs
-- (`true`) must never silently switch an in-flight run's billing to
-- newly bound providers, nor resurrect bindings when the snapshotted
-- provider was deleted (`run_llm_providers` cascades).
ALTER TABLE workflow_runs
    ADD COLUMN IF NOT EXISTS llm_providers_snapshotted BOOLEAN NOT NULL DEFAULT false;
