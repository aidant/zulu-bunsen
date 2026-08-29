use std::string::FromUtf8Error;

use tokio::io::{self, AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct QuantumTunnelingHeader {
    pub version: u8,
    pub subject: QuantumTunnelSubject,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuantumTunnelSubject {
    Http { host: String, port: u16 },
}

#[derive(Debug, thiserror::Error)]
pub enum QuantumTunnelingSerialiseError {
    #[error("host length {len} exceeds the maximum of 255 bytes")]
    HostTooLong { len: usize },
}

impl QuantumTunnelingHeader {
    pub fn to_vec(&self) -> Result<Vec<u8>, QuantumTunnelingSerialiseError> {
        let mut header = b"portal".to_vec();

        header.push(self.version);

        match &self.subject {
            QuantumTunnelSubject::Http { host, port } => {
                let host_len: u8 = host
                    .len()
                    .try_into()
                    .map_err(|_| QuantumTunnelingSerialiseError::HostTooLong { len: host.len() })?;

                header.push(0);
                header.push(host_len);
                header.extend_from_slice(host.as_bytes());
                header.extend_from_slice(&port.to_be_bytes());
            }
        };

        Ok(header)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum QuantumTunnelingDeserialiseError {
    #[error("invalid protocol")]
    InvalidProtocol,

    #[error("unsupported version")]
    UnsupportedVersion(u8),

    #[error("unsupported subject")]
    UnsupportedSubject(u8),

    #[error(transparent)]
    Io(#[from] io::Error),

    #[error(transparent)]
    String(#[from] FromUtf8Error),
}

pub trait QuantumTunnelingHeaderExt {
    type Error;

    fn read_header(&mut self) -> impl Future<Output = Result<QuantumTunnelingHeader, Self::Error>>;
}

impl<T> QuantumTunnelingHeaderExt for T
where
    T: AsyncRead + Unpin,
{
    type Error = QuantumTunnelingDeserialiseError;

    async fn read_header(&mut self) -> Result<QuantumTunnelingHeader, Self::Error> {
        let mut protocol = vec![0u8; 6];

        self.read_exact(&mut protocol).await?;

        if protocol != b"portal" {
            return Err(QuantumTunnelingDeserialiseError::InvalidProtocol);
        }

        let version = self.read_u8().await?;

        if version != 1 {
            return Err(QuantumTunnelingDeserialiseError::UnsupportedVersion(
                version,
            ));
        }

        let subject_variant = self.read_u8().await?;

        let subject = match subject_variant {
            0 => {
                let host_len = usize::from(self.read_u8().await?);

                let mut host_bytes = vec![0u8; host_len];
                self.read_exact(&mut host_bytes).await?;

                let host = String::from_utf8(host_bytes)?;
                let port = self.read_u16().await?;

                QuantumTunnelSubject::Http { host, port }
            }
            _ => {
                return Err(QuantumTunnelingDeserialiseError::UnsupportedSubject(
                    subject_variant,
                ));
            }
        };

        Ok(QuantumTunnelingHeader { version, subject })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn into_vec() {
        let header = QuantumTunnelingHeader {
            version: 1,
            subject: QuantumTunnelSubject::Http {
                host: "httportal.internal".to_string(),
                port: 443,
            },
        };

        assert_eq!(
            header.to_vec().unwrap(),
            [
                0x70, 0x6F, 0x72, 0x74, 0x61, 0x6C, 0x01, 0x00, 0x12, 0x68, 0x74, 0x74, 0x70, 0x6F,
                0x72, 0x74, 0x61, 0x6C, 0x2E, 0x69, 0x6E, 0x74, 0x65, 0x72, 0x6E, 0x61, 0x6C, 0x01,
                0xBB
            ]
            .to_vec()
        );
    }

    #[tokio::test]
    async fn from_async_reader() {
        let mut reader = Cursor::new([
            0x70, 0x6F, 0x72, 0x74, 0x61, 0x6C, 0x01, 0x00, 0x12, 0x68, 0x74, 0x74, 0x70, 0x6F,
            0x72, 0x74, 0x61, 0x6C, 0x2E, 0x69, 0x6E, 0x74, 0x65, 0x72, 0x6E, 0x61, 0x6C, 0x01,
            0xBB,
        ]);

        assert_eq!(
            reader.read_header().await.unwrap(),
            QuantumTunnelingHeader {
                version: 1,
                subject: QuantumTunnelSubject::Http {
                    host: "httportal.internal".to_string(),
                    port: 443,
                },
            }
        );
    }
}
