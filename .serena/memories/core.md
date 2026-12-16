# Dark Software Factory — core map

Single Rust binary `factory` (PostgreSQL + Git); no Redis/Kafka/Temporal/S3 in v1. Central invariant: no workflow belongs to a process — tasks claimed atomically in PG, inputs/outputs are immutable Git revisions + content-addressed artifacts, every replica replaceable.

## Crates (workspace root Cargo.toml, 7 members)
- `crates/factory-core` — domain newtypes/ids, model, ports (RunStore/ArtifactStore/HarnessRunner/Clock), worker loop (worker/{dispatch,lease,outcome,task_exec}), dsl_exec, thiserror errors. FakeRunStore for tests.
- `crates/factory-dsl` — Step Functions-inspired YAML parser/validator, canonical SHA-256 hashing, Choice evaluator. Fuzz crate excluded: crates/factory-dsl/fuzz.
- `crates/factory-store-pg` — sqlx PG adapter, embedded migrations (0001_init, 0002_phase2_indexes), tables: workflow_runs/tasks, task_attempts, task_dependencies, approval_requests, workspace_revisions, artifacts (BYTEA ≤10MiB), run_events (append-only), idempotency_keys PK(scope,key).
- `crates/factory-harness` — bwrap sandbox runner, omp YOLO invocation, Git worktree/revision manager, bounded logs, process-group cleanup.
- `crates/factory-api` — Axum REST control plane (dto/handlers/openapi), api/openapi.yaml.
- `crates/factory-web` — embedded Askama UI, SSE replay via run_events, sanitized Markdown.
- `crates/factory-cli` — single `factory` binary composition root (src/main.rs, client_cmds.rs, ops.rs).

## Five invariants
1. At-least-once + fencing: FOR UPDATE SKIP LOCKED, monotonic lease_epoch; intent persisted before harness launch; crash → Recovering / OutcomeUnknown (non-idempotent).
2. Immutable revisions: base_commit_sha/input_revision → disposable worktree; push refs/factory/runs/<run_id>/<task_id>; artifacts via ArtifactStore trait (PG BYTEA now, S3 later).
3. Crypto-bound approvals: bind (plan_artifact_id, plan_sha256, base_commit_sha, workflow_sha256); input change invalidates.
4. Independent verification via YAML primitives (immutable revisions, ro/rw inputs), not hardcoded agent roles.
5. Finite budgets, atomic PG enforcement: max_transitions/agent_invocations/repair_iterations/cost_usd/active_seconds (paused at approval)/wall_clock_seconds.

## Roles
- `factory dev` = serve+web+worker in-process; `factory serve` behind LB + N `factory worker` = active-active multi-instance.

Detail: `mem:tech_stack`, `mem:conventions`, `mem:suggested_commands`, `mem:task_completion`. Plan: implementation_plan.md (Phases 0-5 done per git log, Phase 6 deferred: Parallel branches, S3, K8s).
