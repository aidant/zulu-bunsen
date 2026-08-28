use std::{net::SocketAddr, sync::Arc};

use portal::QuantumTunnelingHeaderExt;
use quinn::crypto::rustls::QuicServerConfig;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    let server_addr: SocketAddr = "127.0.0.1:3975".parse()?;

    let mut server_crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)?;

    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_crypto)?));

    let transport_config = Arc::get_mut(&mut server_config.transport)?;
    transport_config.max_concurrent_uni_streams(0_u8.into());

    let endpoint = quinn::Endpoint::server(server_config, server_addr)?;

    while let Some(conn) = endpoint.accept().await {
        let fut = handle_connection(conn);
        tokio::spawn(async move {
            fut.await.unwrap();
        });
    }

    Ok(())
}

async fn handle_connection(conn: quinn::Incoming) -> Result<(), anyhow::Error> {
    let connection = conn.await?;

    async {
        loop {
            let stream = connection.accept_bi().await;
            let stream = match stream {
                Err(quinn::ConnectionError::ApplicationClosed { .. }) => {
                    return Ok(());
                }
                Err(e) => {
                    return Err(e);
                }
                Ok(s) => s,
            };

            let fut = handle_request(stream);
            tokio::spawn(async move {
                fut.await.unwrap();
            });
        }
    }
    .await;

    Ok(())
}

async fn handle_request(
    (mut send, mut recv): (quinn::SendStream, quinn::RecvStream),
) -> Result<(), anyhow::Error> {
    let header = recv.read_header().await?;

    Ok(())
}
