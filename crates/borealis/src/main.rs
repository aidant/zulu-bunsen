use std::{
    env::{current_dir, home_dir},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::anyhow;
use clap::{Parser, Subcommand};
use figment::{
    Figment,
    providers::{Env, Format, Json, Serialized, Toml, Yaml},
};
use figment_file_provider_adapter::FileAdapter;
use portal::QuantumTunnelingHeaderExt;
use quinn::{ApplicationClose, crypto::rustls::QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::fs;
use tracing::{Instrument, debug, debug_span, error, info};
use tracing_subscriber::fmt::format::FmtSpan;

#[derive(Debug, Serialize, Parser)]
#[clap(name = "borealis")]
struct Cli {
    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    host: Option<String>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    addr: Option<IpAddr>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    port: Option<u16>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    tls_cert: Option<String>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    tls_key: Option<String>,

    #[command(subcommand)]
    #[serde(skip)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    Init,
}

#[derive(Debug, Serialize, Deserialize)]
struct Config {
    host: Option<String>,
    addr: Option<IpAddr>,
    port: Option<u16>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    tracing::subscriber::set_global_default(
        tracing_subscriber::FmtSubscriber::builder()
            .with_span_events(FmtSpan::FULL)
            .with_env_filter(tracing_subscriber::EnvFilter::from_env("BOREALIS_LOG"))
            .finish(),
    )?;

    let cli = Cli::parse();

    match cli.command {
        Some(Command::Init) => {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;

            fs::write(current_dir()?.join("tls_cert.pem"), cert.cert.pem()).await?;
            fs::write(
                current_dir()?.join("tls_key.pem"),
                cert.signing_key.serialize_pem(),
            )
            .await?;

            #[derive(Serialize)]
            struct InitConfig {
                host: &'static str,
                addr: Ipv4Addr,
                port: u16,
                tls_cert_file: &'static str,
                tls_key_file: &'static str,
            }

            fs::write(
                current_dir()?.join("borealis.toml"),
                toml::to_string_pretty(&InitConfig {
                    host: "localhost",
                    addr: Ipv4Addr::LOCALHOST,
                    port: 3975,
                    tls_cert_file: "./tls_cert.pem",
                    tls_key_file: "./tls_key.pem",
                })?,
            )
            .await?;

            Ok(())
        }
        None => {
            let config = get_config(cli)?;

            let server_addr = SocketAddr::from((
                config.addr.unwrap_or(IpAddr::from([127, 0, 0, 1])),
                config.port.unwrap_or(3975),
            ));

            let tls_cert = config
                .tls_cert
                .ok_or(anyhow!("no value provided for tls_cert"))?;
            let tls_key = config
                .tls_key
                .ok_or(anyhow!("no value provided for tls_key"))?;

            start_server(server_addr, tls_cert, tls_key).await
        }
    }
}

fn get_config(cli: Cli) -> Result<Config, anyhow::Error> {
    let mut figment = Figment::new();

    if let Some(home_dir) = home_dir() {
        figment = figment
            .merge(FileAdapter::wrap(Yaml::file(
                home_dir.join(".config").join("borealis.yaml"),
            )))
            .merge(FileAdapter::wrap(Toml::file(
                home_dir.join(".config").join("borealis.toml"),
            )))
            .merge(FileAdapter::wrap(Json::file(
                home_dir.join(".config").join("borealis.json"),
            )))
    }

    let config: Config = figment
        .merge(FileAdapter::wrap(Yaml::file("borealis.yaml")))
        .merge(FileAdapter::wrap(Toml::file("borealis.toml")))
        .merge(FileAdapter::wrap(Json::file("borealis.json")))
        .merge(FileAdapter::wrap(Env::prefixed("BOREALIS_")))
        .merge(FileAdapter::wrap(Serialized::defaults(cli)))
        .extract()?;

    Ok(config)
}

async fn start_server(
    addr: SocketAddr,
    tls_cert: String,
    tls_key: String,
) -> Result<(), anyhow::Error> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();

    let server_crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(tls_cert.as_bytes()).collect::<Result<Vec<_>, _>>()?,
            PrivateKeyDer::from_pem_slice(tls_key.as_bytes())?,
        )?;

    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_crypto)?));

    let transport_config = Arc::get_mut(&mut server_config.transport).unwrap();
    transport_config.max_concurrent_uni_streams(0_u8.into());

    let endpoint = quinn::Endpoint::server(server_config, addr)?;
    info!("listening on {}", endpoint.local_addr()?);

    while let Some(conn) = endpoint.accept().await {
        let fut = handle_connection(conn);
        tokio::spawn(async move {
            if let Err(e) = fut.await {
                error!("connection failed: {}", e.to_string());
            }
        });
    }

    Ok(())
}

async fn handle_connection(conn: quinn::Incoming) -> Result<(), anyhow::Error> {
    let connection = conn.await?;

    let protocol = connection
        .handshake_data()
        .as_ref()
        .and_then(|hd| hd.downcast_ref::<quinn::crypto::rustls::HandshakeData>())
        .and_then(|hd| hd.protocol.as_ref())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .unwrap_or_else(|| "<unknown>".into());

    let span =
        debug_span!("connection", remote = %connection.remote_address(), protocol = %protocol);

    async {
        loop {
            let stream = connection.accept_bi().await;
            let (send, recv) = match stream {
                Err(quinn::ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code,
                    reason,
                })) => {
                    info!(
                        "connection closed: {error_code} {reason}",
                        reason = String::from_utf8_lossy(&reason)
                    );
                    return Ok(());
                }
                Err(e) => {
                    return Err(e);
                }
                Ok(s) => s,
            };

            let fut = handle_request(send, recv);
            tokio::spawn(
                async move {
                    if let Err(e) = fut.await {
                        error!("request failed: {}", e.to_string());
                    }
                }
                .instrument(debug_span!("request")),
            );
        }
    }
    .instrument(span)
    .await?;

    Ok(())
}

async fn handle_request(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<(), anyhow::Error> {
    let header = recv.read_header().await?;

    debug!("{:#?}", header);

    send.write_all(b"hello world\n").await?;

    Ok(())
}
