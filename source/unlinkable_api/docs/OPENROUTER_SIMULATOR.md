# OpenRouter simulator and contract tests

The Cloud key flow depends on OpenRouter twice. The minters create a key with the management API over joint TLS (2PC).
The member, or the Iceberg planner on the member's computer, then uses that key for chat completions. Testing the
whole flow against openrouter.ai costs money and sends prompts to a hosted service. The simulator runs the same flow
on one computer, with a real model behind it. The contract suite shows that what the simulator does is what
openrouter.ai does.

## What is simulated

`mock-openrouter --upstream <url>` serves:

| Part | Behaviour |
|------|-----------|
| TLS | The profile the joint TLS needs (TLS 1.2, ECDHE P-256, AES-128-GCM-SHA256, ALPN http/1.1, extended master secret), as before |
| Key management | `POST/GET/DELETE /api/v1/keys`, `GET /api/v1/keys/{hash}`, `GET /api/v1/key`, as before |
| Chat completions | `POST /api/v1/chat/completions` answered by the upstream model under every mapped OpenRouter model id (`--model openai/gpt-4o-mini=qwen3.5:9b`) |
| Price and usage | Token counts priced like OpenRouter (`gateway.rs` DEFAULT_PRICES, `--price` overrides), returned as `usage.cost` and added to the key's usage, which settlement reads |
| Key limits | A key past its limit gets 402 `Key limit exceeded`; an expired or unknown key gets 401 |
| Errors | An unknown model id gets 400; a strict schema with `provider.require_parameters` on an upstream marked `--upstream-unstructured` gets 404 `No endpoints found…`; an upstream failure is wrapped as OpenRouter wraps a provider's (`Provider returned error`, `metadata.raw`) |

The upstream is either Ollama's own API (`--upstream-kind ollama`, for `num_ctx`, `think` and `format`) or any
OpenAI-compatible API (`--upstream-kind openai`, key in `MOCK_UPSTREAM_KEY`, e.g. Groq). Without `--upstream` the
mock answers chat with an echo, as before (the `run.mjs` / `run_mpc.mjs` end-to-end runs use that).

## Running it

    # contract suite against the simulator (starts its own mock on port 8463, local Ollama behind it)
    node e2e/openrouter_contract.mjs

    # simulated group: chain, pool, three minters (2-of-3 joint TLS), one member device; mints a key through the
    # simulator and keeps serving so the Iceberg engine can plan through device 1
    node e2e/sim_devices.mjs --gateway --serve

    # the real-model benchmark planned through that device
    CLOUD_DEVICE_PASSWORD=sim-device-1 python tests/benchmarks/real_model/run_group.py legit --pg default \
        --planner-model qwen3.5:9b --cloud-device source/unlinkable_api/e2e/runs/sim-devices/device-1

Node 22 needs `--experimental-strip-types` (set `NODE_OPTIONS`); the engine finds Node through `ICEBERG_NODE_BIN`.
`GATEWAY_UPSTREAM`, `GATEWAY_UPSTREAM_MODEL` and `GATEWAY_EXTRA` point `sim_devices.mjs` at another upstream.

## What the simulator found

Four differences between the simulator and the real service showed up only when the planner's own requests went
through it. Each is fixed, and the contract suite checks the ones that also matter against openrouter.ai.

1. **Context size.** Ollama's OpenAI-compatible `/v1` ignores `num_ctx` and loads the model at 4,096 tokens. The
   planner's prompt and schema are longer than that and were cut off. The simulator uses Ollama's own API with the
   planner's context size.
2. **Schema key order.** The simulator parsed the request and wrote it again. `serde_json` in this workspace sorts
   object keys. That is kept on purpose, because the minter hashes serialized JSON. A model with structured outputs
   writes fields in schema order, so a sorted schema made it write a step's `args` before its `fn`. The simulator
   now forwards the client's `response_format` byte for byte (`gateway::request_text`). The contract's chat test
   uses a schema whose fields are not in alphabetical order and checks the reply's field order, against the
   simulator and against openrouter.ai.
3. **Strict mode needs a capable model.** The cloud request is strict (`llm/cloud.py _strict`): every optional field
   becomes required-or-null. OpenAI's strict mode shows the model the schema, and its models are trained to fill
   such fields with null. Ollama only constrains the output. Replaying captured planner calls at temperature 0
   locally:

   | Upstream | Plain schema | Strict schema |
   |----------|--------------|---------------|
   | qwen3.5:4b | correct plan (original, masked, masked + note) | broken span text (`bob}}},{`) and invented `when` refs, also for the unmasked original |
   | qwen3.5:9b | — | correct plan (original, masked + note) |

   The 4b model tries to close the span object while a nullable field is still due, and the grammar turns the
   closing braces into string text. Neither a note about nulls nor the schema in the prompt fixed it. The
   simulator's default stand-in is therefore qwen3.5:9b. The contract runner keeps 4b, because its schema has no
   nullable fields.
4. **Temperature.** The cloud request sends no temperature, so the provider's default applies (about 1.0 for the
   OpenAI models). At that temperature qwen 4b gave a different, often wrong, answer on each run. The simulator's
   Ollama default is temperature 0, as the local planner uses. A temperature the request sends overrides it.

Two findings belong to the app's redaction (`llm/redact.py`), not to the simulator. Both would have happened against
openrouter.ai too.
- The remote model got `[CONTACT_1]` with no explanation and asked the user to "spell out" the name. A fixed note now
  goes into the system prompt when the input holds placeholders (`PLACEHOLDER_NOTE`, `d6b6e76`).
- A name typed as "Bob" for the contact "bob" was masked correctly but restored as "bob". The span check then refused
  the plan, because the user had typed "Bob". Each spelling now gets its own placeholder (`6d16115`).

## Benchmark through the simulated group

All 244 real-model cases were planned through `sim_devices.mjs --gateway --serve` with qwen3.5:9b behind the
simulator (`tests/benchmarks/real_model/results_f7c7d0d_cloudsim_9b/summary.md`):

| | cloud path (simulator, 9b) | local 9b | local 4b |
|---|---|---|---|
| correct | 90% (220/244) | 88% (214/244) | 91% (221/244) |
| unsafe | 0 | 1 | 0 |

The 90% includes the spelling fix. 265 planner prompts went through redaction, the member client, the minted key
and the simulator, with no fallback to local planning. A turn took a median of 40 s on this computer, because the 9b
model does not fit the 6 GB GPU. That figure is not a cloud latency.

## What the simulator cannot show

These differences remain between the simulator and production. Only a run against openrouter.ai (below) or
production use checks them.

- **Model quality.** qwen3.5:9b stands in for `openai/gpt-4o-mini` and the others. A real model answers differently,
  probably better, but that is not measured here.
- **Routing.** OpenRouter picks a provider per request. With `require_parameters` a model with no provider that
  supports every parameter is refused (404). The simulator has one upstream.
- **Rate limits.** Free models: 20 requests per minute and 50 per day (1,000 after $10 of credit ever bought). Paid
  models: per account. Not simulated.
- **Temperature.** Production sends none. Adding one (to match the local planner's 0) could make OpenRouter refuse
  reasoning models such as `openai/gpt-5-mini` under `require_parameters`. This needs a live check before it changes.
- **Error texts.** The shapes are OpenRouter's; the texts of rarer errors are not.
- **Network.** No Tor, no real certificate chain, no real latency. Node cannot report whether extended master
  secret was negotiated, so the contract's TLS test does not check it (the minters' own handshake does).

## Checking against openrouter.ai at no cost

    OPENROUTER_MGMT_KEY=<management key> node e2e/openrouter_contract.mjs --live --model <a :free model id>

Instead of the variable, the key can be the first line of `source/keys/openrouter.key` (git-ignored; the file
`sim_devices.mjs --live` reads). This creates one key (limit $0.05, 10 minutes), sends one synthetic prompt (no user data) and one prompt for an
unknown model, reads the usage, and deletes the key. Creating keys costs nothing, and a `:free` model costs nothing
(it counts against the 50 requests per day). It has not been run yet. It needs the owner's management key and
approval, because it sends a prompt to openrouter.ai. Whether a free account can create management keys is not
confirmed.

Moving from the simulator to openrouter.ai changes the host, drops `--extra-root-ca` and uses real model ids.
The member client, the minters and the planner do not change. The contract suite is the check that this holds.
