//! DNS over TLS — RFC 7858.
//!
//! Certificate validation and hostname verification are **always** enabled;
//! this module exposes no option to disable them.

use super::ClientError;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

pub async fn exchange(
    addr: SocketAddr,
    server_name: &str,
    wire: &[u8],
    timeout: Duration,
    tls: &Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>, ClientError> {
    let connector = TlsConnector::from(tls.clone());
    let server_name = rustls::pki_types::ServerName::try_from(server_name.to_string())
        .map_err(|e| ClientError::Tls(format!("invalid server name: {e}")))?;

    let stream = tokio::time::timeout(
        timeout,
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map_err(|_| ClientError::Timeout(timeout))?
    .map_err(ClientError::Io)?;

    let mut tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| ClientError::Timeout(timeout))?
        .map_err(|e| ClientError::Tls(e.to_string()))?;

    // Same length-framed exchange as TCP (RFC 7858 §3.3).
    if wire.len() > u16::MAX as usize {
        return Err(ClientError::InvalidEndpoint("query too large".into()));
    }
    let mut frame = Vec::with_capacity(2 + wire.len());
    frame.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    frame.extend_from_slice(wire);
    tokio::time::timeout(timeout, tls_stream.write_all(&frame))
        .await
        .map_err(|_| ClientError::Timeout(timeout))?
        .map_err(ClientError::Io)?;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(timeout, tls_stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| ClientError::Timeout(timeout))?
        .map_err(ClientError::Io)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len < 12 || len > 65535 {
        return Err(ClientError::Proto(jb_dns_protocol::ProtoError::Parse(
            format!("bad frame length {len}"),
        )));
    }
    let mut body = vec![0u8; len];
    tokio::time::timeout(timeout, tls_stream.read_exact(&mut body))
        .await
        .map_err(|_| ClientError::Timeout(timeout))?
        .map_err(ClientError::Io)?;
    Ok(body)
}
