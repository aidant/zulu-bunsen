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
use rustls::server::WebPkiClientVerifier;
use serde::{Deserialize, Serialize};
use tokio::fs;
use tracing::{Instrument, debug, debug_span, error, info};
use tracing_subscriber::fmt::format::FmtSpan;

#[derive(Debug, Serialize, Parser)]
#[clap(name = "borealis")]
struct Cli {
    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    server_host: Option<String>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    server_addr: Option<IpAddr>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    server_port: Option<u16>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    tls_server_cert: Option<String>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    tls_server_key: Option<String>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    tls_client_cert: Option<String>,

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
    server_host: Option<String>,
    server_addr: Option<IpAddr>,
    server_port: Option<u16>,
    tls_server_cert: Option<String>,
    tls_server_key: Option<String>,
    tls_client_cert: Option<String>,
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

            fs::write(current_dir()?.join("tls_server_cert.pem"), cert.cert.pem()).await?;
            fs::write(
                current_dir()?.join("tls_server_key.pem"),
                cert.signing_key.serialize_pem(),
            )
            .await?;

            #[derive(Serialize)]
            struct InitConfig {
                server_host: &'static str,
                server_addr: Ipv4Addr,
                server_port: u16,
                tls_server_cert_file: &'static str,
                tls_server_key_file: &'static str,
                tls_client_cert_file: &'static str,
            }

            fs::write(
                current_dir()?.join("borealis.toml"),
                toml::to_string_pretty(&InitConfig {
                    server_host: "localhost",
                    server_addr: Ipv4Addr::LOCALHOST,
                    server_port: 3975,
                    tls_server_cert_file: "./tls_server_cert.pem",
                    tls_server_key_file: "./tls_server_key.pem",
                    tls_client_cert_file: "./tls_client_cert.pem",
                })?,
            )
            .await?;

            Ok(())
        }
        None => {
            let config = get_config(cli)?;

            let server_addr = SocketAddr::from((
                config.server_addr.unwrap_or(IpAddr::from([127, 0, 0, 1])),
                config.server_port.unwrap_or(3975),
            ));

            let tls_server_cert = config
                .tls_server_cert
                .ok_or(anyhow!("no value provided for tls_server_cert"))?;
            let tls_server_key = config
                .tls_server_key
                .ok_or(anyhow!("no value provided for tls_server_key"))?;
            let tls_client_cert = config
                .tls_client_cert
                .ok_or(anyhow!("no value provided for tls_client_cert"))?;

            start_server(
                server_addr,
                tls_server_cert,
                tls_server_key,
                tls_client_cert,
            )
            .await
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
    server_addr: SocketAddr,
    tls_server_cert: String,
    tls_server_key: String,
    tls_client_cert: String,
) -> Result<(), anyhow::Error> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();

    let client_certs = CertificateDer::pem_slice_iter(tls_client_cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;

    if client_certs.is_empty() {
        return Err(anyhow!(
            "no client certificates provided for tls_client_cert"
        ));
    }

    let mut client_cert_roots = rustls::RootCertStore::empty();

    for cert in &client_certs {
        client_cert_roots.add(cert.clone())?;
    }

    info!(
        "client authentication enabled: trusting {} client certificate(s)",
        client_certs.len()
    );

    let client_cert_verifier =
        WebPkiClientVerifier::builder(Arc::new(client_cert_roots)).build()?;

    let server_crypto = rustls::ServerConfig::builder()
        .with_client_cert_verifier(client_cert_verifier)
        .with_single_cert(
            CertificateDer::pem_slice_iter(tls_server_cert.as_bytes())
                .collect::<Result<Vec<_>, _>>()?,
            PrivateKeyDer::from_pem_slice(tls_server_key.as_bytes())?,
        )?;

    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_crypto)?));

    let transport_config = Arc::get_mut(&mut server_config.transport).unwrap();
    transport_config.max_concurrent_uni_streams(0_u8.into());

    let endpoint = quinn::Endpoint::server(server_config, server_addr)?;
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
