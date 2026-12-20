//! JB-DNS **development** license server.
//!
//! ⚠ THIS IS A MOCK, NOT A PRODUCTION SERVICE.
//! * Signs licenses with a locally generated keypair stored in
//!   `dev_license_key` (mode 0600) next to the working directory.
//! * No authentication, no rate limiting, no persistence, no auditing —
//!   deliberately: production licensing must be a real backend service with
//!   HSM/secret management, which this project does not ship.
//! * The matching public key must be exported as `JB_LICENSE_PUBLIC_KEY`
//!   for the desktop app to accept tokens signed here.

use axum::routing::{get, post};
use base64::Engine;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;

struct DevKey {
    seed: [u8; 32],
    public: [u8; 32],
}

fn load_or_create_key() -> Result<DevKey, String> {
    let path = PathBuf::from("dev_license_key");
    if let Ok(text) = std::fs::read_to_string(&path) {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|e| format!("dev_license_key decode: {e}"))?;
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "dev_license_key must be 32 bytes".to_string())?;
        let public = jb_licensing::signing::public_key_of(&seed);
        return Ok(DevKey { seed, public });
    }
    let (seed, public) = jb_licensing::signing::generate_keypair();
    let mut f = jb_open_secure(&path)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(seed);
    writeln!(f, "{b64}").map_err(|e| e.to_string())?;
    Ok(DevKey { seed, public })
}

/// Best-effort 0600 file create (unix); plain create on other platforms.
fn jb_open_secure(path: &PathBuf) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
struct SignReq {
    /// Full claims object (version/license_id/tier/holder/...).
    claims: jb_licensing::LicenseClaims,
}

async fn health() -> Json<Value> {
    Json(json!({
        "service": "jb-license-server-dev",
        "dev": true,
        "production": false,
        "warning": "DEVELOPMENT MOCK — no auth, no audit, no SLA. Do not deploy."
    }))
}

async fn public_key() -> Json<Value> {
    match load_or_create_key() {
        Ok(k) => Json(json!({
            "public_key": base64::engine::general_purpose::STANDARD.encode(k.public),
            "alg": "ed25519",
            "use": "JB_LICENSE_PUBLIC_KEY",
        })),
        Err(e) => Json(json!({ "error": e })),
    }
}

async fn sign(Json(req): Json<SignReq>) -> Json<Value> {
    match load_or_create_key() {
        Ok(k) => match jb_licensing::signing::sign_license(&req.claims, &k.seed) {
            Ok(token) => Json(json!({
                "token": token,
                "license_id": req.claims.license_id,
                "tier": req.claims.tier.as_str(),
                "dev": true,
            })),
            Err(e) => Json(json!({ "error": e.to_string() })),
        },
        Err(e) => Json(json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct DemoReq {
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    holder: Option<String>,
}

/// Issue a demo license valid for 30 days.
async fn demo(Json(req): Json<DemoReq>) -> Json<Value> {
    let tier = match req.tier.as_deref().unwrap_or("pro") {
        "free" => jb_licensing::Tier::Free,
        "ultimate" => jb_licensing::Tier::Ultimate,
        "lifetime" => jb_licensing::Tier::Lifetime,
        "trial" => jb_licensing::Tier::Trial,
        _ => jb_licensing::Tier::Pro,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let claims = jb_licensing::LicenseClaims {
        version: 1,
        license_id: format!("dev-{}", now),
        tier,
        holder: req.holder.unwrap_or_else(|| "dev@example.com".into()),
        issued_at: now,
        expires_at: if matches!(tier, jb_licensing::Tier::Lifetime) {
            None
        } else {
            Some(now + 30 * 86_400)
        },
        device_binding: None,
        grace_days: 7,
        features: vec![],
    };
    sign(Json(SignReq { claims })).await
}

#[tokio::main]
async fn main() {
    eprintln!("==========================================================");
    eprintln!(" JB-DNS LICENSE SERVER — DEVELOPMENT MOCK ONLY");
    eprintln!(" This process signs licenses with a LOCAL dev key.");
    eprintln!(" It is NOT a production service: no auth, no audit.");
    eprintln!("==========================================================");

    let key = match load_or_create_key() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("key error: {e}");
            std::process::exit(1);
        }
    };
    println!(
        "JB_LICENSE_PUBLIC_KEY={}",
        base64::engine::general_purpose::STANDARD.encode(key.public)
    );

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/public-key", get(public_key))
        .route("/v1/licenses/sign", post(sign))
        .route("/v1/licenses/demo", post(demo));

    let addr = std::env::var("JB_LICENSE_SERVER_ADDR").unwrap_or_else(|_| "127.0.0.1:17891".into());
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("cannot bind {addr}: {e}");
            std::process::exit(1);
        });
    println!("dev license server on http://{addr}");
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
