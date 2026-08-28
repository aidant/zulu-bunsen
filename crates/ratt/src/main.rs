use std::{net::SocketAddr, sync::Arc};

use portal::QuantumTunnelingHeader;
use quinn::crypto::rustls::QuicClientConfig;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    let server_addr: SocketAddr = "127.0.0.1:3975".parse()?;
    let server_name = "127.0.0.1";
    let client_addr: SocketAddr = "127.0.0.1:0".parse()?;

    let mut client_crypto = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto)?));

    let endpoint = quinn::Endpoint::client(client_addr)?;
    endpoint.set_default_client_config(client_config);

    let conn = endpoint.connect(server_addr, server_name)?.await?;

    let (mut send, mut recv) = conn.open_bi().await?;

    let header = QuantumTunnelingHeader {
        version: 1,
        subject: portal::QuantumTunnelSubject::Http {
            host: "httportal.internal".to_string(),
            port: 443,
        },
    };

    send.write_all(&header.to_vec()).await?;

    Ok(())
}
