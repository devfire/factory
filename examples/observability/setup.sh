#!/bin/sh
# Starts the stack, adds the trace destination and starts its Collector with the
# configuration Factory prints for it.
set -eu
cd "$(dirname "$0")"
mkdir -p generated

docker compose up -d --build --wait factory
docker compose up -d langfuse-web langfuse-worker

api() {
    docker compose exec -T factory curl -fsS -H "Authorization: Bearer $token" "$@"
}
token=$(docker compose exec -T factory curl -fsS -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"demo-password-factory"}' \
    http://127.0.0.1:8888/auth/local/token | jq -r .access_token)

destination=$(api http://127.0.0.1:8888/v1/trace-destinations |
    jq '.trace_destinations[] | select(.name == "langfuse")')
if [ -z "$destination" ]; then
    destination=$(api -H 'Content-Type: application/json' \
        -d '{"name":"langfuse","endpoint":"https://collector:4318","capture_content":true}' \
        http://127.0.0.1:8888/v1/trace-destinations)
fi
# Only the address of Langfuse differs from the hosted service.
printf '%s' "$destination" | jq -r .collector_config |
    sed 's|https://cloud.langfuse.com/api/public/otel|http://langfuse-web:3000/api/public/otel|' \
        > generated/collector.yaml
docker compose --profile collector up -d --force-recreate collector

echo "Factory:  http://127.0.0.1:18888/ui  (admin / demo-password-factory)"
echo "Langfuse: http://127.0.0.1:13000     (demo@example.com / demo-password)"
