//! LocalSend MCP server entry point.
//!
//! Three subsystems share one Tokio runtime:
//!   1. the MCP server (`rmcp`, stdio or Streamable HTTP),
//!   2. the LocalSend UDP multicast discovery engine,
//!   3. the inbound LocalSend v2 HTTP(S) receiver.
//!
//! When using stdio, logs go to stderr exclusively; stdout is reserved for
//! JSON-RPC framing.

mod config;
mod crypto;
mod mcp;
mod protocol;
mod security;
mod state;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::ServiceExt;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use crate::config::{Config, Protocol};
use crate::crypto::generate_identity;
use crate::mcp::LocalSendMcp;
use crate::protocol::{discovery, server};
use crate::state::AppState;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Transport {
    Stdio,
    Http,
}

#[derive(Debug, Parser)]
#[command(
    name = "localsend-mcp",
    version,
    about = "MCP server for LocalSend v2 LAN file and text transfer"
)]
struct Args {
    /// Alias announced to nearby devices.
    #[arg(long, env = "LOCALSEND_ALIAS")]
    alias: Option<String>,

    /// LocalSend port for discovery and the inbound receiver.
    #[arg(long, env = "LOCALSEND_PORT")]
    port: Option<u16>,

    /// Inbound transport protocol.
    #[arg(long, env = "LOCALSEND_PROTOCOL", value_parser = ["https", "http"])]
    protocol: Option<String>,

    /// Directory for incoming files.
    #[arg(long, env = "LOCALSEND_DOWNLOAD_DIR")]
    download_dir: Option<PathBuf>,

    /// Accept incoming transfers without approval.
    #[arg(long, env = "LOCALSEND_AUTO_ACCEPT")]
    auto_accept: bool,

    /// Force auto-accept off, overriding the config file.
    #[arg(long)]
    no_auto_accept: bool,

    /// PIN required for incoming transfers.
    #[arg(long, env = "LOCALSEND_PIN")]
    pin: Option<String>,

    /// Clear the configured PIN.
    #[arg(long)]
    no_pin: bool,

    /// MCP transport.
    #[arg(long, value_enum, default_value_t = Transport::Stdio)]
    transport: Transport,

    /// Bind address for `--transport http` (serves MCP at /mcp).
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: String,

    /// Disable the UDP multicast discovery engine.
    #[arg(long)]
    no_discovery: bool,

    /// Disable the inbound LocalSend receiver.
    #[arg(long)]
    no_receiver: bool,

    /// Config file path (defaults to the platform config directory).
    #[arg(long)]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    // Both axum-server and reqwest use rustls; install the ring provider once.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args = Args::parse();
    let config_path = args.config.clone().unwrap_or_else(Config::default_path);
    let mut config = Config::load(&config_path)?.unwrap_or_default();

    if let Some(alias) = args.alias {
        config.alias = alias;
    }
    if let Some(port) = args.port {
        config.port = port;
    }
    if let Some(protocol) = args.protocol {
        config.protocol = protocol.parse::<Protocol>()?;
    }
    if let Some(download_dir) = args.download_dir {
        config.download_dir = download_dir;
    }
    if args.auto_accept {
        config.auto_accept = true;
    }
    if args.no_auto_accept {
        config.auto_accept = false;
    }
    if let Some(pin) = args.pin {
        config.pin = if pin.trim().is_empty() {
            None
        } else {
            Some(pin.trim().to_string())
        };
    }
    if args.no_pin {
        config.pin = None;
    }
    config.validate().context("invalid configuration")?;

    let identity = generate_identity(config.protocol, &certificate_names())?;
    let state = AppState::new(config.clone(), identity, config_path.clone());
    let cancel = state.cancel.clone();

    tracing::info!(
        alias = %config.alias,
        port = config.port,
        protocol = %config.protocol,
        download_dir = %config.download_dir.display(),
        auto_accept = config.auto_accept,
        fingerprint = %state.identity.fingerprint,
        transport = ?args.transport,
        "starting localsend-mcp"
    );

    if !args.no_discovery {
        let discovery_state = state.clone();
        let discovery_cancel = cancel.clone();
        tokio::spawn(async move {
            discovery::run(discovery_state, discovery_cancel).await;
        });
    }

    if !args.no_receiver {
        let receiver_state = state.clone();
        let receiver_cancel = cancel.clone();
        let address = SocketAddr::from(([0, 0, 0, 0], config.port));
        tokio::spawn(async move {
            if let Err(error) = server::run(receiver_state, address, receiver_cancel).await {
                // Log the full anyhow chain so root causes (e.g. port in use)
                // are visible.
                tracing::error!(error = format!("{error:#}"), %address, "inbound receiver stopped");
            }
        });
    }

    match args.transport {
        Transport::Stdio => run_stdio(state.clone(), cancel).await,
        Transport::Http => run_http(state.clone(), cancel, &args.bind).await,
    }
}

async fn run_stdio(state: Arc<AppState>, cancel: CancellationToken) -> Result<()> {
    let service = LocalSendMcp::new(state.clone())
        .serve(rmcp::transport::stdio())
        .await
        .context("failed to start MCP stdio transport")?;

    tokio::select! {
        result = service.waiting() => {
            if let Err(error) = result {
                tracing::warn!(%error, "MCP service ended with an error");
            }
        }
        _ = shutdown_signal() => {
            tracing::info!("shutdown signal received");
        }
    }
    cancel.cancel();
    tracing::info!("localsend-mcp stopped");
    Ok(())
}

async fn run_http(state: Arc<AppState>, cancel: CancellationToken, bind: &str) -> Result<()> {
    let address: SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid --bind address `{bind}`"))?;

    let allowed_hosts = allowed_hosts(address);
    let mcp_config = StreamableHttpServerConfig::default()
        .with_cancellation_token(cancel.child_token())
        .with_allowed_hosts(allowed_hosts);
    let factory_state = state.clone();
    let service = StreamableHttpService::new(
        move || Ok(LocalSendMcp::new(factory_state.clone())),
        Arc::new(LocalSessionManager::default()),
        mcp_config,
    );
    let router = axum::Router::new().route_service("/mcp", service);

    let listener = tokio::net::TcpListener::bind(address)
        .await
        .with_context(|| format!("failed to bind MCP HTTP server on {address}"))?;
    tracing::info!(%address, "MCP Streamable HTTP listening at /mcp");

    let shutdown = cancel.clone();
    tokio::select! {
        result = axum::serve(listener, router).with_graceful_shutdown(async move {
            tokio::select! {
                _ = shutdown.cancelled() => {}
                _ = shutdown_signal() => {}
            }
        }) => {
            result.context("MCP HTTP server failed")?;
        }
        _ = shutdown_signal() => {
            tracing::info!("shutdown signal received");
        }
    }

    cancel.cancel();
    // Give the receiver/discovery tasks a moment to unwind.
    tokio::time::sleep(Duration::from_millis(100)).await;
    tracing::info!("localsend-mcp stopped");
    Ok(())
}

fn allowed_hosts(bind: SocketAddr) -> Vec<String> {
    let mut hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if bind.ip().is_unspecified() {
        hosts.push("0.0.0.0".to_string());
        hosts.push("::".to_string());
        for ip in discovery::local_ipv4_addresses() {
            hosts.push(ip.to_string());
        }
    } else {
        hosts.push(bind.ip().to_string());
    }
    hosts
}

/// Certificate SANs: loopback plus every local address peers might dial.
fn certificate_names() -> Vec<String> {
    let mut names = vec![
        "localhost".to_string(),
        "localsend-mcp.local".to_string(),
        "127.0.0.1".to_string(),
    ];
    if let Ok(hostname) = std::env::var("HOSTNAME") {
        if !hostname.trim().is_empty() {
            names.push(hostname);
        }
    }
    for ip in discovery::local_ipv4_addresses() {
        names.push(ip.to_string());
    }
    names.sort();
    names.dedup();
    names
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,rmcp=warn,hyper=warn,reqwest=warn"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .with_ansi(false)
        .init();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
