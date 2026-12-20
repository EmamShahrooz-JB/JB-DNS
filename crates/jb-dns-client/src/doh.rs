//! DNS over HTTPS — RFC 8484 (POST, `application/dns-message`).
//!
//! TLS certificate validation is always on (reqwest + rustls). The URL must
//! be https — enforced by [`Endpoint::validate`](super::Endpoint::validate).

use super::{ClientError, Endpoint, Protocol};
use std::time::Duration;

pub async fn exchange(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    wire: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, ClientError> {
    let url = endpoint
        .doh_url
        .as_deref()
        .ok_or_else(|| ClientError::InvalidEndpoint("missing doh_url".into()))?;

    let resp = http
        .post(url)
        .timeout(timeout)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(wire.to_vec())
        .send()
        .await
        .map_err(|e| ClientError::Http(e.to_string()))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(ClientError::Http(format!(
            "DoH server returned HTTP {status}"
        )));
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| ClientError::Http(e.to_string()))?
        .to_vec();
    if body.len() < 12 {
        return Err(ClientError::Http(format!(
            "DoH response too short ({} bytes)",
            body.len()
        )));
    }
    let _ = Protocol::Doh; // keep import meaningful
    Ok(body)
}
