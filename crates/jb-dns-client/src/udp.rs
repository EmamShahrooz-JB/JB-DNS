//! UDP transport (RFC 1035).

use super::{ClientError, Endpoint};
use std::time::Duration;
use tokio::net::UdpSocket;

/// Send `wire` over UDP to the endpoint and return the raw response.
pub async fn exchange(
    endpoint: &Endpoint,
    wire: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, ClientError> {
    let addr: std::net::SocketAddr = super::parse_socket_addr(&endpoint.address)?;
    let bind: std::net::SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(addr).await?;
    sock.send(wire).await?;

    // advertised EDNS payload (capped by our own sanity limit)
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| ClientError::Timeout(timeout))?
        .map_err(ClientError::Io)?;
    buf.truncate(n);
    Ok(buf)
}
