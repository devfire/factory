# Conventions

- Defensive Rust enforced, not commented: workspace lints warn on indexing_slicing, wildcard_enum_match_arm, unneeded_field_pattern, unwrap_used, expect_used, let_underscore_must_use, fn_params_excessive_bools, cast_possible_truncation, fallible_impl_from. clippy.toml relaxes indexing/unwrap/expect in tests only. unsafe forbidden workspace-wide.
- Errors: thiserror, #[non_exhaustive] enums (factory-core/src/error.rs); anyhow only at CLI composition root (factory-cli).
- Untrusted input: #[serde(deny_unknown_fields)] on all DSL AST + API DTOs; byte-capped reads (MAX+1) in factory-dsl; RequestBodyLimitLayer on API; sqlx bound queries only, never format!-SQL.
- Invariants in types: domain newtypes (factory-core/src/ids.rs, model.rs), ports as traits in factory-core/src/ports.rs; adapters (PG, bwrap) implement ports — no domain logic in adapters. FakeRunStore kept contract-faithful to PgRunStore via shared contract tests.
- Harness safety: tokio::process::Command arg arrays, never sh -c; `--` separators; bwrap --clearenv, ro-bind vs bind explicit, --die-with-parent + --new-session, omp at /opt/factory/bin/omp (never /usr/local/bin — /usr is ro-bind).
- Files kept <500 LOC; split cohesive modules (e.g. worker/{dispatch,lease,outcome,task_exec}) instead of growing one file.
- Auth: reviewer/principal derived from API key, never from request body; constant-time subtle compare; secrets via secrecy.
- Git: conventional feat/fix/refactor/chore commits per phase.
