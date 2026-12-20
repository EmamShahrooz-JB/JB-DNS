//! Tauri 2 shell for JB-DNS.
//!
//! Architecture: the desktop process runs the SAME local API server as
//! `jb-local-api` (loopback only, bearer-tokened) and points the webview at
//! it. The frontend detects Tauri (`window.__TAURI__`) and asks for the token
//! via the `get_token` command, so users never paste it in the desktop app.

use std::sync::RwLock;

struct ApiToken(String);

/// Start the API server on a background thread; returns once it is bound.
/// Prints the token on first run (same behaviour as jb-local-api).
fn start_api_server() -> String {
    // dotenv + logging (best-effort, same as jb-local-api)
    let dotenv = std::path::Path::new(".env");
    if dotenv.exists() {
        jb_config::secret::load_dotenv(dotenv);
    }
    let level = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into());
    jb_logging::init(&level, false);

    let data_dir = if let Ok(d) = std::env::var("JB_DATA_DIR") {
        std::path::PathBuf::from(d)
    } else if std::path::Path::new("data").is_dir() {
        std::path::PathBuf::from("data")
    } else {
        jb_config::data_dir()
    };
    let _ = std::fs::create_dir_all(&data_dir);

    let cfg_path = jb_config::AppConfig::default_path(&data_dir);
    let cfg = jb_config::AppConfig::load_or_default(&cfg_path).unwrap_or_default();

    let state = match jb_api::ApiState::new(cfg, data_dir.clone()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to initialise API state: {e}");
            std::process::exit(1);
        }
    };
    state.load_persisted_license();

    let token = state.token.clone();
    let first_run = !data_dir.join("api_token_existed").exists()
        && !std::env::var("JB_DESKTOP_QUIET").is_ok();
    let _ = first_run; // token is always available via `get_token`

    let addr: std::net::SocketAddr = format!(
        "{}:{}",
        state.cfg.api.host, state.cfg.api.port
    )
    .parse()
    .expect("api host/port must be a valid socket addr");

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async move {
            state.init_blocklists().await;
            {
                let st = state.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                    loop {
                        tick.tick().await;
                        jb_api::automation_tick(&st).await;
                    }
                });
            }
            let listener = match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("cannot bind {addr}: {e}");
                    std::process::exit(1);
                }
            };
            let _ = ready_tx.send(());
            tracing::info!("JB-DNS API listening on http://{addr}");
            let app = jb_api::router(state);
            if let Err(e) = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            {
                eprintln!("server error: {e}");
            }
        });
    });

    ready_rx
        .recv()
        .expect("API server failed to start (bind error?)");
    token
}

#[tauri::command]
fn get_token(token: tauri::State<ApiToken>) -> String {
    token.0.clone()
}

pub fn run() {
    let token = start_api_server();

    tauri::Builder::default()
        .manage(ApiToken(token))
        .invoke_handler(tauri::generate_handler![get_token])
        .run(tauri::generate_context!())
        .expect("error while running JB-DNS desktop");
}
