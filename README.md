# piton-gateway

A 7.6 MB single-binary Go proxy for production AI agents. One external dependency (`gopkg.in/yaml.v3`), zero database in the hot path, zero prompt bodies written to disk.

Point `OPENAI_BASE_URL` or `ANTHROPIC_BASE_URL` at Piton and it does four things:

1. **Stops runaway tool loops before you pay for turn 4.** Tracks canonicalized tool-call fingerprints (plus prompt-retry fallbacks) per `X-Piton-Run-Id` (or key-scoped default bucket if omitted). Warns on repeat 2, returns `HTTP 429` (`piton_loop_detected`) on repeat 3, hard-stops the run on repeat 5.
2. **Enforces per-run and per-day spend caps in integer microUSD.** Atomic pre-flight budget reservation prevents concurrent TOCTOU overspend, with exact `int64` accounting for OpenAI cached input tokens, Anthropic 5m/1h cache writes, and cumulative `message_delta` outputs. If a client disconnects mid-stream, Piton commits an estimated delta-text cost (`final: false`) instead of logging `$0`.
3. **Keeps raw API keys out of agent environments.** Agents only hold a `ptn_*` virtual key (passed via `Authorization: Bearer` or `x-api-key`). Piton strips inbound auth headers, disables 3xx redirects so `x-api-key` can never leak, and injects the real upstream key on egress.
4. **Passes provider payloads through untouched.** No cross-provider schema translation, no gateway-side retry storms. `cache_control`, `store: false`, `prompt_cache_key`, `anthropic-beta`, mid-conversation `role: "system"`, and vLLM fields pass straight through.

## Why build another gateway?

Most teams rip out Python LLM gateways for the same handful of reasons: 100+ MB dependency trees, p99 latency tails under burst, Postgres bottlenecks in the request path, silent prompt-cache breakage from schema translation, or supply-chain scares.

Piton takes the opposite design:
- **Single compiled Go binary** (`~7.6 MB`), distroless container ready.
- **Native pass-through only** (`POST /openai/v1/chat/completions`, `POST /v1/chat/completions`, `POST /anthropic/v1/messages`, `POST /v1/messages`, plus authenticated `GET /metrics`). Every other route returns `404` so a compromised agent can't hit `/v1/files` or `/v1/batches`.
- **Non-blocking bounded SSE streaming.** Flushes upstream chunks directly with `X-Accel-Buffering: no`, strips `Accept-Encoding` on inspected routes so Go handles transport compression cleanly, and drains oversized (`>64 KB`) SSE lines without blocking the client stream.
- **Shadow mode first.** Run `mode: shadow` to see what Piton *would* block via `X-Piton-Shadow-Would-Block` headers and logs before turning on `mode: enforce`.
- **Verifiable zero data retention.** The async JSONL audit log records metadata only (spend, tokens, model, loop state, status). Prompt and completion text never touch disk, non-2xx upstream errors log structured `error.type`/`error.code` only (never prompt-echoing `error.message`), and `ScrubSecrets` redacts `Bearer`, `Basic`, `sk-*`, `ptn_*`, `AIza*`, `AKIA*`, JWTs, and 520+ char stateless GitHub `ghs_*` tokens.

## Quick start (zero-config local mode)

```bash
export OPENAI_API_KEY="sk-..."
export ANTHROPIC_API_KEY="sk-ant-..."

go build -trimpath -ldflags="-s -w" -o piton ./cmd/piton
./piton serve --mode shadow
```

Piton boots on `http://127.0.0.1:4040`, generates an ephemeral `ptn_local_*` key, and prints the exact env exports for your agent:

```bash
export NO_PROXY=127.0.0.1,localhost,::1
export OPENAI_BASE_URL=http://127.0.0.1:4040/openai/v1
export OPENAI_API_KEY=ptn_local_...
export ANTHROPIC_BASE_URL=http://127.0.0.1:4040/anthropic
export ANTHROPIC_API_KEY=ptn_local_...
```

When you're ready to block runaway loops and overspend, restart with `--mode enforce` (or set `mode: enforce` per virtual key in `piton.yaml`).

## Production config (`piton.yaml`)

Generate a virtual key and its SHA-256 hash:

```bash
./piton keygen
```

Copy `piton.example.yaml` to `piton.yaml`, paste the `key_sha256`, and run:

```bash
./piton serve --config piton.yaml
```

### Headers

**Send on requests:**
- `Authorization: Bearer ptn_...` or `x-api-key: ptn_...` (required)
- `X-Piton-Run-Id` (recommended; falls back to W3C `traceparent` trace ID)
- `X-Piton-Agent-Id` (optional attribution)

**Returned on every response (safe before SSE flush):**
- `X-Piton-Mode` (`shadow` or `enforce`)
- `X-Piton-Run-Spend-Usd` (settled spend entering this turn)
- `X-Piton-Budget-Remaining-Usd`
- `X-Piton-Loop-State` (`ok`, `warn`, `blocked`, `stopped`)
- `X-Piton-Shadow-Would-Block` (present in `shadow` mode when a limit trips)
- `X-Accel-Buffering: no` (on SSE streams)

**Returned on non-streaming responses:**
- `X-Piton-Cost-Usd`
- `X-Piton-Cache-Hit-Ratio`

### Observability & Docker

- `GET /healthz` returns `{"status":"ok"}`.
- `GET /metrics` exposes Prometheus counters (`piton_requests_total`, `piton_spend_micro_usd_total`, `piton_blocks_total`, `piton_telemetry_dropped_total`) with bounded low-cardinality labels.

```bash
docker build -t piton-gateway:0.1.0 .
docker run -p 4040:4040 -e OPENAI_API_KEY -e ANTHROPIC_API_KEY piton-gateway:0.1.0
```

## Running tests

```bash
go test -v -count=1 ./...
```

The test suite covers secretless header stripping, strict route allowlisting, pass-through fidelity (`store: false`, `prompt_cache_key`, vLLM fields), `>64 KB` oversized SSE frames, `shadow` vs `enforce` doom-loop blocking, mid-stream abort billing, and ZDR / 540-char `ghs_*` log scrubbing.

## Roadmap (`v0.2`)

Intentionally left out of `v0.1` to keep the hot path small:
- Remote Streamable HTTP MCP proxy (2026-07-28 spec: SHA-256 `tools/list` manifest pinning + mutating `Idempotency-Key` dedupe)
- Redis state backend for multi-replica HA
- Ed25519 signed run receipts and hash-chained audit logs
- `piton migrate --from-litellm` config importer

## License

MIT
