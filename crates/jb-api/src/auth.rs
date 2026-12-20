//! Bearer auth + fixed-window rate limiting middleware.

use crate::error::ApiError;
use crate::state::{bearer_ok, ApiState};
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use std::net::SocketAddr;
use std::sync::Arc;

pub async fn auth_middleware(
    State(state): State<Arc<ApiState>>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    // rate limit by client IP when available (localhost API)
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "local".into());
    check_rate(&state, &ip)?;

    let token_ok = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .map(|h| bearer_ok(h, &state.token))
        .unwrap_or(false);
    if !token_ok {
        return Err(ApiError::Unauthorized);
    }
    Ok(next.run(req).await)
}

fn check_rate(state: &ApiState, ip: &str) -> Result<(), ApiError> {
    let limit = state.cfg.api.rate_limit_per_min;
    if limit == 0 {
        return Ok(()); // disabled
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let window = now / 60;
    let mut map = state.rate.lock().unwrap();
    let entry = map.entry(ip.to_string()).or_insert((0, window));
    if entry.1 != window {
        entry.0 = 0;
        entry.1 = window;
    }
    entry.0 += 1;
    if entry.0 > limit {
        return Err(ApiError::RateLimited);
    }
    Ok(())
}
