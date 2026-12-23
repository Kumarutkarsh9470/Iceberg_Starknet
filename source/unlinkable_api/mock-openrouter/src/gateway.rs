//! Gateway mode: chat completions answered by a real model behind an OpenAI-compatible upstream (local Ollama,
//! or a free hosted API), with OpenRouter's request and reply shapes and its per-key accounting.
//!
//! TEST-ONLY, like the rest of the mock. The member client and the Iceberg app cannot tell the gateway from
//! `openrouter.ai` except by host name and certificate: no code path in them knows about it. What it reproduces
//! (each checked by `member/test/openrouter.contract.ts`, which runs unchanged against the real service):
//! - OpenRouter model ids (`openai/gpt-4o-mini`), mapped to an upstream model; an unknown id is a 400;
//! - a minted key only: unknown 401, expired 401, no limit left 402, as the echo mode does;
//! - `provider.require_parameters` with a strict `json_schema`: refused with 404 when the upstream cannot follow a
//!   schema, as OpenRouter refuses when no provider supports every parameter;
//! - a provider failure wrapped as OpenRouter does: `{"error": {"code", "message": "Provider returned error",
//!   "metadata": {"raw", "provider_name"}}}`;
//! - `usage.cost` in USD from the token counts and a price table, added to the key's usage, so `settle` pays an
//!   amount of the right size.
//!
//! Not reproduced: OpenRouter's provider routing and fallbacks, rate limits, model quality, its exact error texts.

// --- TUNABLE PARAMETERS ---
/// USD per million prompt and completion tokens for the ids the Iceberg cloud planner may pick
/// (`llm/cloud.py` CLOUD_MODELS): OpenRouter list prices when this was written (check openrouter.ai/models); only
/// the size of `usage.cost` depends on them. Ids not listed cost 0 unless `--price` sets them.
pub const DEFAULT_PRICES: &[(&str, f64, f64)] = &[
    ("openai/gpt-4o-mini", 0.15, 0.60),
    ("openai/gpt-4.1-mini", 0.40, 1.60),
    ("openai/gpt-4.1", 2.00, 8.00),
    ("openai/gpt-5-mini", 0.25, 2.00),
];
/// Seconds one upstream call may take (a local model on a laptop GPU can be slow).
pub const UPSTREAM_TIMEOUT_S: u64 = 170;
/// Characters of the upstream's error body kept in `error.metadata.raw`.
const RAW_ERROR_CHARS: usize = 600;
/// Request fields passed through to the upstream unchanged. Everything else (`provider`, `usage`, `transforms`,
/// `models`, `route`) is OpenRouter's own and is not forwarded.
const FORWARDED_FIELDS: &[&str] = &["messages", "response_format", "temperature", "max_tokens", "top_p", "seed", "stop"];
/// `provider_name` reported in a wrapped provider error.
const PROVIDER_NAME: &str = "simulator-upstream";

use std::collections::BTreeMap;

use hyper::StatusCode;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};

/// The upstream's API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// OpenAI-compatible: `POST {base}/chat/completions` (Groq, OpenRouter itself, Ollama's /v1).
    OpenAi,
    /// Ollama's own API: `POST {base}/api/chat`. Unlike Ollama's /v1 it takes `options` (num_ctx: the planner's
    /// prompt and schema do not fit the 4,096-token default, and a model loaded at another context size is
    /// reloaded) and `think`.
    Ollama,
}

/// Where chat completions go and how they are priced.
pub struct Upstream {
    pub kind: Kind,
    /// Base URL: an OpenAI-compatible API without `/chat/completions` (e.g. `https://api.groq.com/openai/v1`), or
    /// Ollama's root (`http://127.0.0.1:11434`).
    pub base_url: String,
    /// Bearer key of the upstream, if it needs one.
    pub api_key: Option<String>,
    /// OpenRouter model id -> upstream model name.
    pub models: BTreeMap<String, String>,
    /// OpenRouter model id -> USD per million (prompt, completion) tokens.
    pub prices: BTreeMap<String, (f64, f64)>,
    /// Fields merged into every upstream request (e.g. `{"reasoning_effort": "none"}`, or for Ollama
    /// `{"think": false, "options": {"num_ctx": 16384}}`).
    pub extra: Map<String, Value>,
    /// Whether the upstream follows a strict `json_schema` response format.
    pub structured: bool,
    pub client: reqwest::Client,
}

/// Parses `id=upstream-model`.
pub fn parse_model(text: &str) -> Result<(String, String), String> {
    match text.split_once('=') {
        Some((id, model)) if !id.is_empty() && !model.is_empty() => Ok((id.to_owned(), model.to_owned())),
        _ => Err(format!("--model wants <openrouter id>=<upstream model>, got {text:?}")),
    }
}

/// Parses `id=<prompt USD/M>,<completion USD/M>`.
pub fn parse_price(text: &str) -> Result<(String, (f64, f64)), String> {
    let bad = || format!("--price wants <openrouter id>=<prompt USD per M>,<completion USD per M>, got {text:?}");
    let (id, rates) = text.split_once('=').ok_or_else(bad)?;
    let (prompt, completion) = rates.split_once(',').ok_or_else(bad)?;
    let prompt: f64 = prompt.trim().parse().map_err(|_| bad())?;
    let completion: f64 = completion.trim().parse().map_err(|_| bad())?;
    if id.is_empty() || !(prompt >= 0.0 && completion >= 0.0) {
        return Err(bad());
    }
    Ok((id.to_owned(), (prompt, completion)))
}

/// The price table: the defaults, then the overrides.
pub fn prices(overrides: Vec<(String, (f64, f64))>) -> BTreeMap<String, (f64, f64)> {
    let mut table: BTreeMap<String, (f64, f64)> =
        DEFAULT_PRICES.iter().map(|(id, p, c)| ((*id).to_owned(), (*p, *c))).collect();
    table.extend(overrides);
    table
}

/// USD for this many tokens of `model`.
pub fn cost(prices: &BTreeMap<String, (f64, f64)>, model: &str, prompt_tokens: u64, completion_tokens: u64) -> f64 {
    let (p, c) = prices.get(model).copied().unwrap_or((0.0, 0.0));
    (prompt_tokens as f64 * p + completion_tokens as f64 * c) / 1_000_000.0
}

/// Whether the request asks for a strict schema and forbids providers that would ignore it.
pub fn requires_structured(request: &Value) -> bool {
    let schema = request.pointer("/response_format/type").and_then(Value::as_str) == Some("json_schema");
    let required = request.pointer("/provider/require_parameters").and_then(Value::as_bool) == Some(true);
    schema && required
}

/// The request's schema parts exactly as the client wrote them. A parsed `Value` sorts object keys (serde_json
/// here is built without preserve_order, which the minter's hashed JSON relies on), and a structured-output
/// model writes its reply's fields in schema order: a reordered schema makes it write a step's `args` before its
/// `fn`, or an answer before its `kind`. OpenRouter forwards the schema as sent, so the simulator does too.
#[derive(Deserialize)]
struct RawRequest<'a> {
    #[serde(borrow, default)]
    response_format: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct RawFormat<'a> {
    #[serde(borrow, default)]
    json_schema: Option<RawJsonSchema<'a>>,
}

#[derive(Deserialize)]
struct RawJsonSchema<'a> {
    #[serde(borrow, default)]
    schema: Option<&'a RawValue>,
}

#[derive(Serialize)]
struct Outgoing<'a> {
    #[serde(flatten)]
    body: &'a Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<&'a RawValue>,
}

/// The upstream request as JSON text: `request_body`, with the client's `response_format` (OpenAI-compatible
/// upstream) or its `json_schema.schema` (Ollama's `format`) copied from `original`, the request's bytes.
pub fn request_text(kind: Kind, request: &Value, original: &[u8], upstream_model: &str, extra: &Map<String, Value>) -> Result<String, String> {
    let Value::Object(mut body) = request_body(kind, request, upstream_model, extra) else {
        return Err("upstream request is not an object".to_owned());
    };
    let raw: RawRequest = serde_json::from_slice(original).map_err(|error| format!("request unreadable: {error}"))?;
    let (mut format, mut response_format) = (None, None);
    match kind {
        Kind::OpenAi => {
            if raw.response_format.is_some() && body.remove("response_format").is_some() {
                response_format = raw.response_format;
            }
        }
        Kind::Ollama => {
            if let Some(rf) = raw.response_format {
                let parsed: RawFormat = serde_json::from_str(rf.get()).map_err(|error| format!("response_format unreadable: {error}"))?;
                let schema = parsed.json_schema.and_then(|j| j.schema);
                if schema.is_some() && body.get("format").is_some_and(Value::is_object) {
                    body.remove("format");
                    format = schema;
                }
            }
        }
    }
    serde_json::to_string(&Outgoing { body: &body, format, response_format }).map_err(|error| error.to_string())
}

/// The upstream request for `kind`.
pub fn request_body(kind: Kind, request: &Value, upstream_model: &str, extra: &Map<String, Value>) -> Value {
    match kind {
        Kind::OpenAi => upstream_body(request, upstream_model, extra),
        Kind::Ollama => ollama_body(request, upstream_model, extra),
    }
}

/// Ollama's /api/chat request: the messages, the JSON schema as `format`, sampling settings in `options`.
pub fn ollama_body(request: &Value, upstream_model: &str, extra: &Map<String, Value>) -> Value {
    let mut body = Map::new();
    body.insert("model".to_owned(), json!(upstream_model));
    body.insert("messages".to_owned(), request.get("messages").cloned().unwrap_or(json!([])));
    body.insert("stream".to_owned(), json!(false));
    match request.pointer("/response_format/type").and_then(Value::as_str) {
        Some("json_schema") => {
            if let Some(schema) = request.pointer("/response_format/json_schema/schema") {
                body.insert("format".to_owned(), schema.clone());
            }
        }
        Some("json_object") => {
            body.insert("format".to_owned(), json!("json"));
        }
        _ => {}
    }
    // extra's options are defaults: a sampling setting the request sends itself wins
    let mut options = Map::new();
    for (key, value) in extra {
        if key == "options" {
            if let Some(more) = value.as_object() {
                options.extend(more.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        } else {
            body.insert(key.clone(), value.clone());
        }
    }
    for (from, to) in [("temperature", "temperature"), ("top_p", "top_p"), ("seed", "seed"), ("max_tokens", "num_predict"), ("stop", "stop")] {
        if let Some(value) = request.get(from) {
            options.insert(to.to_owned(), value.clone());
        }
    }
    if !options.is_empty() {
        body.insert("options".to_owned(), Value::Object(options));
    }
    Value::Object(body)
}

/// An upstream reply in OpenAI shape: Ollama's /api/chat reply converted, an OpenAI one unchanged.
pub fn normalize(kind: Kind, reply: Value) -> Value {
    if kind == Kind::OpenAi {
        return reply;
    }
    let content = reply.pointer("/message/content").cloned().unwrap_or(Value::Null);
    let finish = reply.get("done_reason").cloned().unwrap_or(json!("stop"));
    json!({
        "choices": [{ "index": 0, "finish_reason": finish, "message": { "role": "assistant", "content": content } }],
        "usage": { "prompt_tokens": reply.get("prompt_eval_count").and_then(Value::as_u64).unwrap_or(0),
                   "completion_tokens": reply.get("eval_count").and_then(Value::as_u64).unwrap_or(0) },
    })
}

/// The OpenAI-compatible upstream request: the forwarded fields, the upstream model, the extra fields.
pub fn upstream_body(request: &Value, upstream_model: &str, extra: &Map<String, Value>) -> Value {
    let mut body = Map::new();
    for field in FORWARDED_FIELDS {
        if let Some(value) = request.get(*field) {
            body.insert((*field).to_owned(), value.clone());
        }
    }
    body.insert("model".to_owned(), json!(upstream_model));
    body.insert("stream".to_owned(), json!(false));
    for (key, value) in extra {
        body.insert(key.clone(), value.clone());
    }
    Value::Object(body)
}

/// OpenRouter's wrapping of a provider's failure.
pub fn provider_error(status: StatusCode, raw: &str) -> (StatusCode, Value) {
    let raw: String = raw.chars().take(RAW_ERROR_CHARS).collect();
    (
        status,
        json!({ "error": { "code": status.as_u16(), "message": "Provider returned error",
                           "metadata": { "raw": raw, "provider_name": PROVIDER_NAME } } }),
    )
}

/// The reply as OpenRouter shapes it, from the upstream's OpenAI-style reply, and its token counts.
/// `Err` when the upstream reply holds no message.
pub fn reply(requested_model: &str, upstream_model: &str, upstream: &Value, cost_usd: f64) -> Result<Value, String> {
    let choice = upstream.pointer("/choices/0").ok_or("upstream reply has no choices")?;
    let content = choice.pointer("/message/content").and_then(Value::as_str).ok_or("upstream reply has no message")?;
    let finish = choice.get("finish_reason").cloned().unwrap_or(json!("stop"));
    let (prompt_tokens, completion_tokens) = tokens(upstream);
    let mut id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut id);
    Ok(json!({
        "id": format!("gen-{}", hex::encode(id)),
        "object": "chat.completion",
        "created": time::OffsetDateTime::now_utc().unix_timestamp(),
        "model": requested_model,
        "provider": format!("{PROVIDER_NAME}:{upstream_model}"),
        "choices": [{ "index": 0, "finish_reason": finish, "message": { "role": "assistant", "content": content } }],
        "usage": { "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
                   "total_tokens": prompt_tokens + completion_tokens, "cost": cost_usd },
    }))
}

/// (prompt, completion) tokens the upstream reports; 0 when it reports none.
pub fn tokens(upstream: &Value) -> (u64, u64) {
    let count = |name: &str| upstream.pointer(&format!("/usage/{name}")).and_then(Value::as_u64).unwrap_or(0);
    (count("prompt_tokens"), count("completion_tokens"))
}

/// One call to the upstream. `Ok((status, body text))` for any HTTP answer; `Err` when none came.
pub async fn call(upstream: &Upstream, body: String) -> Result<(StatusCode, String), String> {
    let path = match upstream.kind {
        Kind::OpenAi => "chat/completions",
        Kind::Ollama => "api/chat",
    };
    let url = format!("{}/{path}", upstream.base_url.trim_end_matches('/'));
    let mut request = upstream.client.post(url).header(reqwest::header::CONTENT_TYPE, "application/json").body(body);
    if let Some(key) = &upstream.api_key {
        request = request.bearer_auth(key);
    }
    let response = request.send().await.map_err(|error| format!("upstream unreachable: {error}"))?;
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let text = response.text().await.map_err(|error| format!("upstream reply unreadable: {error}"))?;
    Ok((status, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> BTreeMap<String, (f64, f64)> {
        prices(vec![("x/free".to_owned(), (0.0, 0.0))])
    }

    #[test]
    fn model_and_price_arguments_parse() {
        assert_eq!(parse_model("openai/gpt-4o-mini=qwen3.5:4b").unwrap(), ("openai/gpt-4o-mini".into(), "qwen3.5:4b".into()));
        assert!(parse_model("openai/gpt-4o-mini").is_err());
        assert!(parse_model("=qwen").is_err());
        assert_eq!(parse_price("a/b=0.5, 2").unwrap(), ("a/b".into(), (0.5, 2.0)));
        assert!(parse_price("a/b=0.5").is_err());
        assert!(parse_price("a/b=-1,2").is_err());
    }

    #[test]
    fn cost_follows_the_price_table() {
        let table = table();
        // gpt-4o-mini: 1,000 prompt tokens at 0.15/M + 500 completion tokens at 0.60/M
        let usd = cost(&table, "openai/gpt-4o-mini", 1_000, 500);
        assert!((usd - 0.00045).abs() < 1e-12);
        assert_eq!(cost(&table, "x/free", 1_000, 1_000), 0.0);
        assert_eq!(cost(&table, "not/listed", 1_000, 1_000), 0.0);
    }

    #[test]
    fn a_strict_schema_with_require_parameters_needs_a_structured_upstream() {
        let strict = json!({"response_format": {"type": "json_schema", "json_schema": {}}, "provider": {"require_parameters": true}});
        assert!(requires_structured(&strict));
        let loose = json!({"response_format": {"type": "json_schema", "json_schema": {}}});
        assert!(!requires_structured(&loose));
        assert!(!requires_structured(&json!({"provider": {"require_parameters": true}})));
    }

    #[test]
    fn only_the_openai_fields_reach_the_upstream() {
        let request = json!({
            "model": "openai/gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}],
            "response_format": {"type": "json_schema"}, "provider": {"require_parameters": true},
            "usage": {"include": true}, "temperature": 0,
        });
        let extra: Map<String, Value> = serde_json::from_str(r#"{"reasoning_effort": "none"}"#).unwrap();
        let body = upstream_body(&request, "qwen3.5:4b", &extra);
        assert_eq!(body["model"], "qwen3.5:4b");
        assert_eq!(body["messages"], request["messages"]);
        assert_eq!(body["response_format"], request["response_format"]);
        assert_eq!(body["temperature"], 0);
        assert_eq!(body["reasoning_effort"], "none");
        assert_eq!(body["stream"], false);
        assert!(body.get("provider").is_none() && body.get("usage").is_none());
    }

    #[test]
    fn ollama_gets_its_own_request_and_its_reply_is_converted() {
        let request = json!({
            "model": "openai/gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "reply", "strict": true, "schema": {"type": "object"}}},
            "provider": {"require_parameters": true}, "max_tokens": 50,
        });
        let extra: Map<String, Value> = serde_json::from_str(r#"{"think": false, "options": {"num_ctx": 16384, "num_predict": 9}}"#).unwrap();
        let body = request_body(Kind::Ollama, &request, "qwen3.5:4b", &extra);
        assert_eq!(body["model"], "qwen3.5:4b");
        assert_eq!(body["format"], json!({"type": "object"}));
        assert_eq!(body["think"], false);
        assert_eq!(body["options"], json!({"num_ctx": 16384, "num_predict": 50}));   // the request's max_tokens beats extra's default
        assert_eq!(body["stream"], false);
        assert!(body.get("provider").is_none() && body.get("response_format").is_none());

        let native = json!({"message": {"role": "assistant", "content": "{}"}, "done_reason": "stop",
                            "prompt_eval_count": 4000, "eval_count": 30});
        let openai = normalize(Kind::Ollama, native);
        assert_eq!(openai["choices"][0]["message"]["content"], "{}");
        assert_eq!(tokens(&openai), (4000, 30));
        let same = json!({"choices": []});
        assert_eq!(normalize(Kind::OpenAi, same.clone()), same);
    }

    #[test]
    fn the_reply_has_openrouter_shape_and_the_requested_id() {
        let upstream = json!({
            "model": "qwen3.5:4b",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "{}", "reasoning": "..."}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25},
        });
        let body = reply("openai/gpt-4o-mini", "qwen3.5:4b", &upstream, 0.25).unwrap();
        assert_eq!(body["model"], "openai/gpt-4o-mini");
        assert_eq!(body["choices"][0]["message"]["content"], "{}");
        assert!(body["choices"][0]["message"].get("reasoning").is_none());
        assert_eq!(body["usage"]["total_tokens"], 25);
        assert_eq!(body["usage"]["cost"], 0.25);
        assert!(body["id"].as_str().unwrap().starts_with("gen-"));
        assert!(reply("m", "u", &json!({"choices": []}), 0.0).is_err());
    }

    #[test]
    fn a_provider_failure_is_wrapped_as_openrouter_does() {
        let long = "x".repeat(RAW_ERROR_CHARS + 50);
        let (status, body) = provider_error(StatusCode::BAD_GATEWAY, &long);
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body["error"]["code"], 502);
        assert_eq!(body["error"]["message"], "Provider returned error");
        assert_eq!(body["error"]["metadata"]["raw"].as_str().unwrap().len(), RAW_ERROR_CHARS);
    }

    #[test]
    fn the_schema_goes_upstream_with_the_key_order_the_client_wrote() {
        let original = br#"{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}],
            "response_format":{"type":"json_schema","json_schema":{"name":"reply","strict":true,
            "schema":{"type":"object","properties":{"kind":{"type":"string"},"intent":{"type":"string"},"args":{"type":"string"}},
            "required":["kind","intent","args"]}}},"provider":{"require_parameters":true},"temperature":0}"#;
        let request: Value = serde_json::from_slice(original).unwrap();
        let order = |text: &str| ["\"kind\"", "\"intent\"", "\"args\""].map(|k| text.find(k).unwrap());
        for kind in [Kind::Ollama, Kind::OpenAi] {
            let text = request_text(kind, &request, original, "up", &Map::new()).unwrap();
            let [k, i, a] = order(&text);
            assert!(k < i && i < a, "{kind:?}: {text}");
            let sent: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(sent["model"], "up");
            match kind {
                Kind::Ollama => {
                    assert_eq!(sent["format"]["required"], json!(["kind", "intent", "args"]));
                    assert_eq!(sent["options"]["temperature"], 0);
                }
                Kind::OpenAi => assert_eq!(sent["response_format"]["json_schema"]["strict"], true),
            }
        }
        // a parsed Value alone would have sorted them (why request_text copies the bytes)
        let [k, i, a] = order(&request_body(Kind::Ollama, &request, "up", &Map::new()).to_string());
        assert!(!(k < i && i < a));
        // no response_format: nothing to copy
        let plain = br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        let text = request_text(Kind::Ollama, &serde_json::from_slice(plain).unwrap(), plain, "up", &Map::new()).unwrap();
        assert!(serde_json::from_str::<Value>(&text).unwrap().get("format").is_none());
    }
}
