//! Mock OpenRouter key-management server (spec section 10.3), and an OpenRouter simulator with `--upstream`.
//!
//! TEST-ONLY. Serves HTTPS with a self-signed certificate and accepts only the
//! TLS profile of spec section 7.2. Chat completions echo the prompt, or, with
//! `--upstream`, are answered by a real model (gateway.rs), behind an
//! OpenAI-compatible API or local Ollama's own API:
//!
//!     mock-openrouter --upstream http://127.0.0.1:11434 --upstream-kind ollama \
//!         --model openai/gpt-4o-mini=qwen3.5:4b --upstream-extra '{"think":false,"options":{"num_ctx":16384}}'

// --- TUNABLE PARAMETERS ---
const DEFAULT_LISTEN: &str = "127.0.0.1:8443";
const DEFAULT_CERT_OUT: &str = "mock-openrouter-cert.pem";

mod api;
mod gateway;
mod store;
mod tls;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use clap::Parser;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Parser)]
#[command(about = "TEST-ONLY mock of the OpenRouter key-management API")]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: SocketAddr,
    /// Management key the mock accepts. Use a throwaway test value.
    #[arg(long, env = "MOCK_MANAGEMENT_KEY", hide_env_values = true)]
    management_key: String,
    /// Where to write the self-signed certificate (PEM) that clients must trust.
    #[arg(long, default_value = DEFAULT_CERT_OUT)]
    cert_out: PathBuf,
    /// DNS names or IP addresses placed in the certificate.
    #[arg(long = "cert-name")]
    cert_names: Vec<String>,
    /// Send response bodies with chunked transfer encoding.
    #[arg(long)]
    chunked_responses: bool,
    /// Gateway mode: base URL of the API that answers chat completions: an OpenAI-compatible one (e.g.
    /// https://api.groq.com/openai/v1), or Ollama's root with --upstream-kind ollama (http://127.0.0.1:11434).
    /// Without it, chat completions echo the prompt.
    #[arg(long)]
    upstream: Option<String>,
    /// `openai` (POST <upstream>/chat/completions) or `ollama` (POST <upstream>/api/chat, which takes num_ctx).
    #[arg(long, default_value = "openai")]
    upstream_kind: String,
    /// Bearer key of the upstream, if it needs one.
    #[arg(long, env = "MOCK_UPSTREAM_KEY", hide_env_values = true)]
    upstream_key: Option<String>,
    /// `<openrouter id>=<upstream model>`, once per model the gateway serves.
    #[arg(long = "model")]
    models: Vec<String>,
    /// `<openrouter id>=<prompt USD per M tokens>,<completion USD per M tokens>`: adds to or replaces the defaults.
    #[arg(long = "price")]
    prices: Vec<String>,
    /// JSON object merged into every upstream request, e.g. '{"reasoning_effort":"none"}'.
    #[arg(long)]
    upstream_extra: Option<String>,
    /// The upstream cannot follow a strict json_schema: such requests with provider.require_parameters get 404.
    #[arg(long)]
    upstream_unstructured: bool,
}

fn upstream(args: &Args) -> Result<Option<gateway::Upstream>> {
    let Some(base_url) = args.upstream.clone() else {
        if !args.models.is_empty() || !args.prices.is_empty() || args.upstream_extra.is_some() {
            bail!("--model, --price and --upstream-extra need --upstream");
        }
        return Ok(None);
    };
    if args.models.is_empty() {
        bail!("--upstream needs at least one --model <openrouter id>=<upstream model>");
    }
    let models = args.models.iter().map(|m| gateway::parse_model(m)).collect::<Result<_, _>>().map_err(anyhow::Error::msg)?;
    let overrides = args.prices.iter().map(|p| gateway::parse_price(p)).collect::<Result<_, _>>().map_err(anyhow::Error::msg)?;
    let extra = match &args.upstream_extra {
        None => serde_json::Map::new(),
        Some(text) => match serde_json::from_str(text).context("--upstream-extra is not JSON")? {
            serde_json::Value::Object(map) => map,
            _ => bail!("--upstream-extra must be a JSON object"),
        },
    };
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(gateway::UPSTREAM_TIMEOUT_S))
        .build()
        .context("building the upstream HTTP client")?;
    let kind = match args.upstream_kind.as_str() {
        "openai" => gateway::Kind::OpenAi,
        "ollama" => gateway::Kind::Ollama,
        other => bail!("--upstream-kind must be openai or ollama, got {other:?}"),
    };
    Ok(Some(gateway::Upstream {
        kind,
        base_url,
        api_key: args.upstream_key.clone(),
        models,
        prices: gateway::prices(overrides),
        extra,
        structured: !args.upstream_unstructured,
        client,
    }))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let upstream = upstream(&args)?;
    let mode = match &upstream {
        Some(u) => format!("gateway to {} ({} model(s))", u.base_url, u.models.len()),
        None => "echo chat".to_owned(),
    };
    let names = if args.cert_names.is_empty() {
        tls::DEFAULT_CERT_NAMES.iter().map(|name| (*name).to_owned()).collect()
    } else {
        args.cert_names
    };

    let identity = tls::generate_identity(&names)?;
    std::fs::write(&args.cert_out, &identity.cert_pem)
        .with_context(|| format!("writing {}", args.cert_out.display()))?;
    let acceptor = TlsAcceptor::from(tls::server_config(identity)?);

    let state = Arc::new(api::AppState {
        management_key: args.management_key,
        chunked_responses: args.chunked_responses,
        store: Mutex::new(store::KeyStore::default()),
        upstream,
    });

    let listener = TcpListener::bind(args.listen).await.context("binding listener")?;
    println!("mock-openrouter (TEST-ONLY, {mode}) listening on https://{}", listener.local_addr()?);

    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            // A failed handshake is the expected outcome for a client outside the profile.
            let Ok(stream) = acceptor.accept(stream).await else { return };
            let service = service_fn(move |request| {
                let state = state.clone();
                async move { Ok::<_, std::convert::Infallible>(api::handle(state, request).await) }
            });
            let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
        });
    }
}
