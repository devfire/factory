#!/bin/sh
# Opt-in end-to-end test: one run reaches Langfuse as a single trace with the
# right nesting, tokens and cost. Needs docker and jq, and no LLM key: the step
# is a command, and one model call is written to the database as the proxy would
# record it.
set -eu
cd "$(dirname "$0")"
./setup.sh

token=$(docker compose exec -T factory curl -fsS -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"demo-password-factory"}' \
    http://127.0.0.1:8888/auth/local/token | jq -r .access_token)

sha=$(docker compose exec -T factory sh -euc '
    rm -rf /tmp/demo && git init -q /tmp/demo && cd /tmp/demo
    git -c user.name=demo -c user.email=demo@example.com commit -q --allow-empty -m init
    git rev-parse HEAD')

workflow='version: "1"
name: trace-demo
trace_destinations: [langfuse]
start_at: Say
default_max_output_bytes: 65536
states:
  Say:
    type: task
    action:
      kind: command
      argv: ["echo", "hello"]
      workspace: read_only
      network: disabled
    idempotency: safe_to_repeat
    end: true
'
run=$(jq -n --arg sha "$sha" --arg yaml "$workflow" \
    '{repo_url: "/tmp/demo", base_commit_sha: $sha, prompt: "trace demo", workflow_yaml: $yaml}' |
    docker compose exec -T factory curl -fsS -H "Authorization: Bearer $token" \
        -H 'Content-Type: application/json' -H "Idempotency-Key: e2e-$$-$(date +%s)" \
        --data-binary @- http://127.0.0.1:8888/v1/runs | jq -r .id)
echo "run $run"

sql() {
    docker compose exec -T factory-db psql -qtA -v ON_ERROR_STOP=1 -U factory -d factory -c "$1"
}
wait_for() {
    what=$1
    shift
    for _ in $(seq 1 90); do
        if "$@"; then return 0; fi
        sleep 2
    done
    echo "timed out waiting for $what" >&2
    docker compose logs --tail 40 factory collector >&2
    exit 1
}
succeeded() {
    [ "$(sql "SELECT status FROM workflow_runs WHERE id = '$run'")" = succeeded ]
}
wait_for "the run to succeed" succeeded

# One model call of 1200 input and 34 output tokens costing $0.005. Raising the
# attempt's cost queues the attempt for sending again.
sql "
WITH a AS (
    SELECT a.id AS attempt_id, t.id AS task_id, r.id AS run_id, r.tenant_id, a.started_at
    FROM task_attempts a JOIN workflow_tasks t ON t.id = a.task_id
    JOIN workflow_runs r ON r.id = t.run_id WHERE r.id = '$run'
), span AS (
    INSERT INTO trace_spans (run_id, seq, id, tenant_id, task_id, attempt_id, kind, status,
        started_at, duration_ms, cost_micros, detail, created_at)
    SELECT run_id, 1000, gen_random_uuid(), tenant_id, task_id, attempt_id, 'llm', 'ok',
        started_at, 5, 5000,
        '{\"kind\":\"llm\",\"provider\":\"openai\",\"model\":\"gpt-demo\",\"response_model\":null,
          \"response_id\":\"demo-1\",\"finish_reason\":\"stop\",\"http_status\":200,
          \"tokens\":{\"input\":1200,\"output\":34,\"cache_read\":0,\"cache_write\":0,\"reasoning\":0},
          \"cost\":5000,\"time_to_first_token_ms\":1,\"estimated\":false}'::jsonb, NOW()
    FROM a
), usage AS (
    INSERT INTO attempt_model_usage
    SELECT attempt_id, 'openai', 'gpt-demo', run_id, tenant_id, 1, 1200, 34, 0, 0, 0, 5000 FROM a
), run_cost AS (
    UPDATE workflow_runs SET cost_usd = 5000 WHERE id = '$run'
)
UPDATE task_attempts SET cost_usd = 5000 WHERE id IN (SELECT attempt_id FROM a)"

delivered() {
    [ "$(sql "SELECT COUNT(*) FILTER (WHERE status <> 'delivered') || '/' || COUNT(*)
              FROM trace_exports WHERE run_id = '$run'")" = 0/2 ]
}
wait_for "both exports to be delivered" delivered

trace_id=$(printf '%s' "$run" | tr -d -)
trace() {
    docker compose exec -T factory curl -fsS -u pk-lf-demo:sk-lf-demo \
        "http://langfuse-web:3000/api/public/traces/$trace_id" 2>/dev/null
}
# The run and state spans, the attempt, and the model call.
ingested() {
    trace | jq -e 'any(.observations[]; .name == "chat gpt-demo")' >/dev/null
}
wait_for "Langfuse to ingest the trace" ingested
sleep 10
result=$(trace)
printf '%s' "$result" | jq '{name, totalCost,
    observations: [.observations[] | {id, parentObservationId, type, name, usageDetails, calculatedTotalCost}]}'
printf '%s' "$result" | jq -e '
    (.observations | map({key: .id, value: .}) | from_entries) as $by_id
    | (.observations | map(select((.parentObservationId // "") == "")) | length == 1)
    and (.observations | all((.parentObservationId // "") == "" or $by_id[.parentObservationId] != null))
    and (.observations | map(select(.name == "chat gpt-demo")) | .[0]
         | .usageDetails.input == 1200 and .usageDetails.output == 34)
    and ((.totalCost - 0.005) | fabs < 1e-9)' >/dev/null
echo "PASS: trace $trace_id"
