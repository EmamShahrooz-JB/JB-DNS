//! JB-DNS local API server.
//!
//! * Binds to loopback only (config `api.host`, default 127.0.0.1:17890).
//! * Bearer token: configured, or generated on first run and stored with
//!   mode 0600 — printed once to the terminal so the UI/CLI can pick it up.
//! * Serves the REST API and (when present) the built frontend.

use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    // ---- environment (.env is gitignored; .env.example has no values) ----
    let dotenv = std::path::Path::new(".env");
    if dotenv.exists() {
        let n = jb_config::secret::load_dotenv(dotenv);
        if n > 0 {
            println!("loaded {n} variable(s) from .env");
        }
    }

    // ---- logging ----
    let level = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into());
    jb_logging::init(&level, false);

    // ---- config + data dir ----
    let data_dir = resolve_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    let cfg_path = jb_config::AppConfig::default_path(&data_dir);
    let cfg = jb_config::AppConfig::load_or_default(&cfg_path).unwrap_or_default();
    tracing::info!("config: {}", cfg_path.display());
    tracing::info!("data dir: {}", data_dir.display());

    // ---- state ----
    let token_file = data_dir.join("api_token");
    let first_run = !token_file.exists();
    let state = match jb_api::ApiState::new(cfg, data_dir.clone()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to initialise API state: {e}");
            std::process::exit(1);
        }
    };
    state.load_persisted_license();
    state.init_blocklists().await;

    // ---- automation ticker (30s) ----
    {
        let st: Arc<jb_api::ApiState> = Arc::clone(&state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                jb_api::automation_tick(&st).await;
            }
        });
    }

    // ---- token output (first run) ----
    if first_run {
        println!();
        println!("==========================================================");
        println!(" JB-DNS local API token (store it, it is also saved to):");
        println!("   {}", token_file.display());
        println!("   {}", state.token);
        println!("==========================================================");
        println!();
    }

    // ---- serve ----
    let host = state.cfg.api.host.clone();
    let port = state.cfg.api.port;
    let api_router = jb_api::router(Arc::clone(&state));
    // Serve the built frontend when present; API routes always win.
    // Candidates cover being launched from the repo root or from frontend/.
    let dist = ["frontend/dist", "dist", "../frontend/dist"]
        .iter()
        .map(std::path::Path::new)
        .find(|d| d.join("index.html").exists());
    let app = if let Some(dist) = dist {
        use tower_http::services::{ServeDir, ServeFile};
        tracing::info!("serving UI from {}", dist.display());
        let serve =
            ServeDir::new(dist).fallback(ServeFile::new(dist.join("index.html")));
        api_router.fallback_service(serve)
    } else {
        tracing::warn!("frontend build not found — API only (run: cd frontend && npm run build)");
        api_router
    };
    let addr: std::net::SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("api host/port must be valid socket addr");
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!("JB-DNS API listening on http://{addr}/api/v1/health");
    println!("JB-DNS API listening on http://{addr}/api/v1/health");

    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down");
    };
    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}

/// JB_DATA_DIR env → ./data (repo/dev layout) → platform data dir.
fn resolve_data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("JB_DATA_DIR") {
        return PathBuf::from(d);
    }
    if std::path::Path::new("data").is_dir() {
        return PathBuf::from("data");
    }
    jb_config::data_dir()
}
