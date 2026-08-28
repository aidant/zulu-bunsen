use std::{
    env::{current_dir, home_dir},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    usize,
};

use anyhow::anyhow;
use clap::{Parser, Subcommand};
use figment::{
    Figment,
    providers::{Env, Format, Serialized, Toml},
};
use figment_file_provider_adapter::FileAdapter;
use portal::QuantumTunnelingHeader;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::{
    fs,
    io::{self, AsyncWriteExt},
};
use tracing::info;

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
    client_addr: Option<IpAddr>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    client_port: Option<u16>,

    #[arg(long, value_parser)]
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    tls_cert: Option<String>,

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
    client_addr: Option<IpAddr>,
    client_port: Option<u16>,
    tls_cert: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    tracing::subscriber::set_global_default(
        tracing_subscriber::FmtSubscriber::builder()
            .with_env_filter(tracing_subscriber::EnvFilter::from_env("RATT_LOG"))
            .finish(),
    )?;

    let cli = Cli::parse();

    match cli.command {
        Some(Command::Init) => {
            #[derive(Serialize)]
            struct InitConfig {
                server_host: &'static str,
                server_addr: Ipv4Addr,
                server_port: u16,
                tls_cert_file: &'static str,
            }

            fs::write(
                current_dir()?.join("ratt.toml"),
                toml::to_string_pretty(&InitConfig {
                    server_host: "localhost",
                    server_addr: Ipv4Addr::LOCALHOST,
                    server_port: 3975,
                    tls_cert_file: "./tls_cert.pem",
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

            let server_host = config.server_host.unwrap_or("localhost".to_string());

            let client_addr = SocketAddr::from((
                config.client_addr.unwrap_or(IpAddr::from([127, 0, 0, 1])),
                config.client_port.unwrap_or(0),
            ));

            let tls_cert = config
                .tls_cert
                .ok_or(anyhow!("no value provided for tls_cert"))?;

            start_client(server_addr, server_host, client_addr, tls_cert)
                .await
                .unwrap();

            Ok(())
        }
    }
}

fn get_config(cli: Cli) -> Result<Config, anyhow::Error> {
    let mut figment = Figment::new();

    if let Some(home_dir) = home_dir() {
        figment = figment
            .merge(FileAdapter::wrap(Toml::file(
                home_dir.join(".config").join("ratt.yaml"),
            )))
            .merge(FileAdapter::wrap(Toml::file(
                home_dir.join(".config").join("ratt.toml"),
            )))
            .merge(FileAdapter::wrap(Toml::file(
                home_dir.join(".config").join("ratt.json"),
            )))
    }

    let config: Config = figment
        .merge(FileAdapter::wrap(Toml::file("ratt.yaml")))
        .merge(FileAdapter::wrap(Toml::file("ratt.toml")))
        .merge(FileAdapter::wrap(Toml::file("ratt.json")))
        .merge(FileAdapter::wrap(Env::prefixed("RATT_")))
        .merge(FileAdapter::wrap(Serialized::defaults(cli)))
        .extract()?;

    Ok(config)
}

async fn start_client(
    server_addr: SocketAddr,
    server_host: String,
    client_addr: SocketAddr,
    tls_cert: String,
) -> Result<(), anyhow::Error> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();

    let mut root_store = rustls::RootCertStore::empty();
    for cert in
        CertificateDer::pem_slice_iter(tls_cert.as_bytes()).collect::<Result<Vec<_>, _>>()?
    {
        root_store.add(cert)?;
    }

    let client_crypto = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto)?));

    let mut endpoint = quinn::Endpoint::client(client_addr)?;
    endpoint.set_default_client_config(client_config);

    info!("connecting to {server_host} at {server_addr}");
    let conn = endpoint.connect(server_addr, &server_host)?.await?;

    let (mut send, mut recv) = conn.open_bi().await?;

    let header = QuantumTunnelingHeader {
        version: 1,
        subject: portal::QuantumTunnelSubject::Http {
            host: "httportal.internal".to_string(),
            port: 443,
        },
    };

    send.write_all(&header.to_vec()).await?;
    send.finish()?;

    let resp = recv.read_to_end(usize::MAX).await?;
    io::stdout().write_all(&resp).await?;
    io::stdout().flush().await?;

    conn.close(0u32.into(), b"emancipated");
    endpoint.wait_idle().await;

    Ok(())
}
