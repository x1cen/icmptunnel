use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::auth::generate_token;
use crate::config::{parse_duration, ClientConfig, RelayServerConfig, ServerConfig};
use crate::crypto::{generate_key, CipherMethod};
use crate::diag::Diagnostics;
use crate::error::{Result, TunnelError};
use crate::proxy::{PortForwarder, Socks5Server};
use crate::relay::RelayServer;
use crate::service;
use crate::tunnel::{TunnelClient, TunnelServer};

#[derive(Parser, Debug)]
#[command(
    name = "icmptunnel",
    version,
    about = "High-performance encrypted ICMP tunnel with multiplexed per-stream transport, SOCKS5 proxy, and TCP/UDP port forwarding"
)]
pub struct Cli {
    /// Path to TOML configuration file
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Enable verbose debug logging
    #[arg(long, global = true, default_value_t = false)]
    pub verbose: bool,

    /// Explicit log level override (debug, info, warn, error)
    #[arg(long, global = true)]
    pub log_level: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start the ICMP tunnel server
    Server {
        /// Validate configuration and print summary without starting
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// Start the ICMP tunnel client (SOCKS5 + TCP/UDP port forwarding)
    Client {
        /// Validate configuration and print summary without starting
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// Start the ICMP spoofing relay server
    Relay {
        /// Validate configuration and print summary without starting
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },

    /// Generate encryption keys or authentication tokens
    Keygen {
        /// Encryption method: aes-256-gcm, chacha20-poly1305, xor
        #[arg(long, default_value = "aes-256-gcm")]
        method: String,

        /// Generate an authentication token instead of an encryption key
        #[arg(long, default_value_t = false)]
        token: bool,
    },

    /// Network & tunnel diagnostics
    Debug {
        #[command(subcommand)]
        action: DebugCommands,
    },

    /// Install icmptunnel binary system-wide
    Install {
        /// Path to binary to install (defaults to current executable)
        #[arg(long)]
        binary: Option<String>,
    },

    /// Manage systemd services
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum DebugCommands {
    /// ICMP connectivity ping test
    Ping {
        target: String,
        #[arg(short = 'c', long, default_value_t = 4)]
        count: usize,
    },
    /// Measure raw ICMP throughput
    Throughput {
        target: String,
        #[arg(short = 'd', long, default_value_t = 5)]
        duration: u64,
    },
    /// Measure ICMP packet loss
    Loss {
        target: String,
        #[arg(short = 'c', long, default_value_t = 100)]
        count: usize,
    },
    /// Detect DPI / firewall filtering
    Detect { target: String },
    /// Test spoofed ICMP forwarding through a relay
    SpoofTest { relay: String, server: String },
    /// Check if tunnel server is alive (HMAC-authenticated)
    Status { target: String },
    /// Run multi-worker ICMP stress test
    Stress {
        target: String,
        #[arg(short = 'l', long, default_value = "low")]
        level: String,
        #[arg(short = 'd', long, default_value = "10s")]
        duration: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum ServiceCommands {
    /// Create a systemd unit for icmptunnel
    Create {
        name: String,
        #[arg(long)]
        mode: String,
        #[arg(long, default_value_t = false)]
        debug: bool,
    },
    Start {
        name: String,
    },
    Stop {
        name: String,
    },
    Restart {
        name: String,
    },
    Enable {
        name: String,
    },
    Status {
        name: String,
    },
    Logs {
        name: String,
        #[arg(short = 'f', long, default_value_t = false)]
        follow: bool,
    },
    Remove {
        name: String,
    },
    List,
}

fn init_logging(effective_level: &str) {
    let filter = format!("icmptunnel={effective_level},warn");
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();
}

fn resolve_log_level(cli: &Cli, config_level: &str) -> String {
    if cli.verbose {
        "debug".to_string()
    } else if let Some(ref lvl) = cli.log_level {
        lvl.clone()
    } else if !config_level.trim().is_empty() {
        config_level.to_string()
    } else {
        "info".to_string()
    }
}

pub async fn run_cli(cli: Cli) -> Result<()> {
    match &cli.command {
        Commands::Server { dry_run } => {
            let cfg_path = cli
                .config
                .as_ref()
                .ok_or_else(|| TunnelError::Config("--config is required for server".into()))?;
            let cfg = ServerConfig::load(cfg_path)?;
            init_logging(&resolve_log_level(&cli, &cfg.logging.level));

            if *dry_run {
                println!("Server configuration valid:");
                println!("  Listen:          {}", cfg.listen);
                println!("  Auth tokens:     {}", cfg.auth_tokens.len());
                println!(
                    "  Encryption:      {} (enabled={})",
                    cfg.encryption.method, cfg.encryption.enabled
                );
                println!("  Max packet size: {}", cfg.icmp.max_packet_size);
                println!("  Window size:     {}", cfg.transport.window_size);
                println!("  Compression:     {}", cfg.transport.compression);
                println!("  Max sessions:    {}", cfg.limits.max_sessions);
                println!("  Max streams:     {}", cfg.limits.max_streams_per_session);
                println!("  Max PPS:         {}", cfg.limits.max_pps);
                return Ok(());
            }

            let srv = TunnelServer::start(cfg).await?;
            wait_for_shutdown_signal().await;
            info!("shutting down ICMP tunnel server...");
            srv.stop().await;
            Ok(())
        }

        Commands::Client { dry_run } => {
            let cfg_path = cli
                .config
                .as_ref()
                .ok_or_else(|| TunnelError::Config("--config is required for client".into()))?;
            let cfg = ClientConfig::load(cfg_path)?;
            init_logging(&resolve_log_level(&cli, &cfg.logging.level));

            if *dry_run {
                println!("Client configuration valid:");
                println!("  Server:          {}", cfg.server_addr);
                println!(
                    "  Encryption:      {} (enabled={})",
                    cfg.encryption.method, cfg.encryption.enabled
                );
                println!("  Compression:     {}", cfg.transport.compression);
                println!("  Window size:     {}", cfg.transport.window_size);
                println!("  SOCKS5 listeners:{}", cfg.socks5.len());
                println!("  Forward rules:   {}", cfg.forwards.len());
                println!("  Spoofing:        {}", cfg.spoof.enabled);
                println!("  Recovery:        {}", cfg.recovery.enabled);
                return Ok(());
            }

            let client = TunnelClient::start(cfg.clone()).await?;
            let opener = client.opener();
            let (proxy_stop_tx, proxy_stop_rx) = watch::channel(false);
            let mut proxy_handles = Vec::new();

            for s5 in &cfg.socks5 {
                let server = Socks5Server::new(s5, opener.clone());
                let rx = proxy_stop_rx.clone();
                proxy_handles.push(tokio::spawn(async move {
                    if let Err(e) = server.run(rx).await {
                        warn!("SOCKS5 listener exited with error: {e}");
                    }
                }));
            }

            for fwd in &cfg.forwards {
                let forwarder = PortForwarder::new(fwd, opener.clone())?;
                let rx = proxy_stop_rx.clone();
                proxy_handles.push(tokio::spawn(async move {
                    if let Err(e) = forwarder.run(rx).await {
                        warn!("port forwarder exited with error: {e}");
                    }
                }));
            }

            wait_for_shutdown_signal().await;
            info!("shutting down ICMP tunnel client...");
            let _ = proxy_stop_tx.send(true);
            for h in proxy_handles {
                let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
            }
            client.stop().await;
            Ok(())
        }

        Commands::Relay { dry_run } => {
            let cfg_path = cli
                .config
                .as_ref()
                .ok_or_else(|| TunnelError::Config("--config is required for relay".into()))?;
            let cfg = RelayServerConfig::load(cfg_path)?;
            init_logging(&resolve_log_level(&cli, &cfg.logging.level));

            if *dry_run {
                println!("Relay configuration valid:");
                println!("  Listen:          {}", cfg.listen);
                println!("  Target server:   {}", cfg.target_server);
                println!("  Allowed sources: {}", cfg.allowed_sources.len());
                println!("  Rate limit PPS:  {}", cfg.rate_limit);
                return Ok(());
            }

            let relay = RelayServer::new(cfg)?;
            let (stop_tx, stop_rx) = watch::channel(false);
            let relay_task = tokio::spawn(async move { relay.run(stop_rx).await });
            wait_for_shutdown_signal().await;
            let _ = stop_tx.send(true);
            let _ = relay_task.await;
            Ok(())
        }

        Commands::Keygen { method, token } => {
            if *token {
                let tok = generate_token();
                println!("Generated authentication token (256-bit):\n{tok}\n");
                println!("# Server config:\nauth_tokens = [\"{tok}\"]\n");
                println!("# Client config:\nauth_token = \"{tok}\"");
            } else {
                let parsed = CipherMethod::parse(method)?;
                let key = generate_key(parsed)?;
                println!("Generated {} key:\n{key}\n", parsed.as_str());
                println!(
                    "[encryption]\nenabled = true\nmethod = \"{}\"\nkey = \"{key}\"",
                    parsed.as_str()
                );
            }
            Ok(())
        }

        Commands::Debug { action } => {
            init_logging(&resolve_log_level(&cli, "info"));
            let diag = Diagnostics::new()?;
            match action {
                DebugCommands::Ping { target, count } => diag.ping(target, *count).await,
                DebugCommands::Loss { target, count } => diag.ping(target, *count).await,
                DebugCommands::Throughput { target, duration } => {
                    diag.throughput(target, *duration).await
                }
                DebugCommands::Detect { target } => diag.dpi_detect(target).await,
                DebugCommands::SpoofTest { relay, server } => diag.spoof_test(relay, server).await,
                DebugCommands::Status { target } => {
                    let cfg_path = cli.config.as_ref().ok_or_else(|| {
                        TunnelError::Config("--config is required for debug status".into())
                    })?;
                    let cfg = ClientConfig::load(cfg_path)?;
                    diag.status_check(target, &cfg).await
                }
                DebugCommands::Stress {
                    target,
                    level,
                    duration,
                } => {
                    let dur = parse_duration(duration, Duration::from_secs(10));
                    diag.stress_test(target, level, dur).await
                }
            }
        }

        Commands::Install { binary } => service::install_binary(binary.as_deref()),

        Commands::Service { action } => match action {
            ServiceCommands::Create { name, mode, debug } => {
                let cfg_path = cli.config.as_ref().ok_or_else(|| {
                    TunnelError::Config("--config is required for service create".into())
                })?;
                service::create_service(name, mode, &cfg_path.display().to_string(), *debug)
            }
            ServiceCommands::Start { name } => service::control_service("start", name),
            ServiceCommands::Stop { name } => service::control_service("stop", name),
            ServiceCommands::Restart { name } => service::control_service("restart", name),
            ServiceCommands::Enable { name } => service::control_service("enable", name),
            ServiceCommands::Status { name } => service::control_service("status", name),
            ServiceCommands::Logs { name, follow } => service::service_logs(name, *follow),
            ServiceCommands::Remove { name } => service::remove_service(name),
            ServiceCommands::List => service::list_services(),
        },
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
