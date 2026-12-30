-- Issue #266: durable per-call trace records.

-- Allocates the per-run span order. Its row lock makes commit order equal
-- sequence order, so parallel steps cannot make a reader skip rows.
CREATE TABLE run_trace_cursors (
    run_id UUID PRIMARY KEY REFERENCES workflow_runs(id) ON DELETE CASCADE,
    next_seq BIGINT NOT NULL,
    -- Set when retention removed spans of this run.
    spans_pruned_at TIMESTAMPTZ
);

CREATE TABLE trace_spans (
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    seq BIGINT NOT NULL,
    id UUID NOT NULL UNIQUE,
    tenant_id UUID NOT NULL,
    task_id UUID NOT NULL,
    attempt_id UUID NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('llm', 'tool', 'mcp', 'git')),
    status TEXT NOT NULL CHECK (status IN ('ok', 'error', 'cancelled', 'aborted', 'refused')),
    started_at TIMESTAMPTZ NOT NULL,
    duration_ms BIGINT NOT NULL CHECK (duration_ms >= 0),
    error TEXT,
    cost_micros BIGINT NOT NULL DEFAULT 0 CHECK (cost_micros >= 0),
    detail JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE INDEX idx_trace_spans_retention ON trace_spans (tenant_id, created_at);

-- Never pruned with spans. #158 reads these totals; #132 must keep or
-- archive them before it deletes runs.
CREATE TABLE attempt_model_usage (
    attempt_id UUID NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL,
    calls BIGINT NOT NULL,
    input_tokens BIGINT NOT NULL,
    output_tokens BIGINT NOT NULL,
    cache_read_tokens BIGINT NOT NULL,
    cache_write_tokens BIGINT NOT NULL,
    reasoning_tokens BIGINT NOT NULL,
    cost_micros BIGINT NOT NULL,
    PRIMARY KEY (attempt_id, provider, model)
);

CREATE INDEX idx_attempt_model_usage_run ON attempt_model_usage (run_id);

CREATE TABLE tenant_trace_settings (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    retention_days INT NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 3650),
    updated_at TIMESTAMPTZ NOT NULL
);
