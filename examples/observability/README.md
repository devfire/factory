# Trace export to Langfuse

Factory, an OpenTelemetry Collector and a self-hosted Langfuse in one Compose
project, with a local certificate authority for the Collector. Demo credentials
only: do not expose it.

```sh
./setup.sh    # start, add the destination, start its Collector
./e2e.sh      # opt-in test: one run appears in Langfuse as one trace
docker compose --profile collector down -v
```

Factory is at <http://127.0.0.1:18888/ui> (`admin` / `demo-password-factory`)
and Langfuse at <http://127.0.0.1:13000> (`demo@example.com` /
`demo-password`). Both scripts need `docker` and `jq`; neither needs an LLM key.

The exporter refuses loopback receivers, so Factory reaches the Collector by its
Compose service name, which `FACTORY_OTLP_PRIVATE_ALLOWLIST` permits. The
Langfuse key is set on the Collector only.
