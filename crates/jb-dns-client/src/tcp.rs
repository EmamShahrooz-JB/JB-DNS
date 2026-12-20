//! TCP transport with 2-byte length framing (RFC 1035 §4.2.2).

use super::{ClientError, Endpoint};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Length-prefixed DNS exchange over TCP.
pub async fn exchange(
    endpoint: &Endpoint,
    wire: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, ClientError> {
    let addr = super::parse_socket_addr(&endpoint.address)?;
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| ClientError::Timeout(timeout))?
        .map_err(ClientError::Io)?;
    write_frame(&mut stream, wire, timeout).await?;
    read_frame(&mut stream, timeout).await
}

pub(crate) async fn write_frame(
    stream: &mut TcpStream,
    wire: &[u8],
    timeout: Duration,
) -> Result<(), ClientError> {
    if wire.len() > u16::MAX as usize {
        return Err(ClientError::InvalidEndpoint("query too large".into()));
    }
    let len = (wire.len() as u16).to_be_bytes();
    let mut buf = Vec::with_capacity(2 + wire.len());
    buf.extend_from_slice(&len);
    buf.extend_from_slice(wire);
    tokio::time::timeout(timeout, stream.write_all(&buf))
        .await
        .map_err(|_| ClientError::Timeout(timeout))?
        .map_err(ClientError::Io)?;
    Ok(())
}

pub(crate) async fn read_frame(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<Vec<u8>, ClientError> {
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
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
    tokio::time::timeout(timeout, stream.read_exact(&mut body))
        .await
        .map_err(|_| ClientError::Timeout(timeout))?
        .map_err(ClientError::Io)?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_roundtrip_against_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut len_buf = [0u8; 2];
                if sock.read_exact(&mut len_buf).await.is_ok() {
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut q = vec![0u8; len];
                    if sock.read_exact(&mut q).await.is_ok() {
                        // build a minimal NOERROR response echoing the id
                        let mut resp = vec![0u8; 12];
                        resp[0..2].copy_from_slice(&q[0..2]); // id
                        resp[2] = 0x80; // QR
                        resp[3] = 0x80; // RA
                        resp[6] = 0; // qdcount high
                        resp[7] = 1; // qdcount = 1
                        resp.extend_from_slice(&q[12..]); // echo question
                        let l = (resp.len() as u16).to_be_bytes();
                        let _ = sock.write_all(&l).await;
                        let _ = sock.write_all(&resp).await;
                    }
                }
            }
        });
        let ep = Endpoint::tcp(addr.to_string());
        let out = exchange(&ep, &[0x12; 12], Duration::from_millis(1000))
            .await
            .unwrap();
        assert_eq!(&out[0..2], &[0x12, 0x12]);
        assert_ne!(out[2] & 0x80, 0);
    }

    #[tokio::test]
    async fn frame_length_guards() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                // send an invalid tiny frame
                let _ = sock.write_all(&[0u8, 4]).await;
                let _ = sock.write_all(&[1, 2, 3, 4]).await;
            }
        });
        let ep = Endpoint::tcp(addr.to_string());
        let err = exchange(&ep, &[0u8; 12], Duration::from_millis(1000))
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Proto(_)), "{err:?}");
    }
}
