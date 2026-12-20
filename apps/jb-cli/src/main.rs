//! JB-DNS CLI — headless client for the local REST API.
//!
//! Authentication: `JB_API_TOKEN` env var, or the `api_token` file in the
//! data directory (same token the UI uses).
//!
//! Examples:
//!   jb-cli status
//!   jb-cli resolve example.com --type AAAA
//!   jb-cli tool dns_lookup --params '{"name":"example.com"}'
//!   jb-cli shield test ads.example
//!   jb-cli license status
//!   jb-cli token

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "jb-cli",
    about = "JB-DNS command-line client (talks to the local API over loopback)",
    version
)]
struct Cli {
    /// API base URL
    #[arg(long, global = true, default_value = "http://127.0.0.1:17890")]
    api: String,
    /// Override the bearer token (else JB_API_TOKEN / data/api_token)
    #[arg(long, global = true)]
    token: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Full status of all subsystems
    Status,
    /// Resolve a name (through the smart engine by default)
    Resolve {
        name: String,
        /// Record type: A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, DNSKEY
        #[arg(long, default_value = "A")]
        r#type: String,
        /// Use the raw client instead of the smart engine
        #[arg(long)]
        raw: bool,
    },
    /// List available tools
    Tools,
    /// Run a tool by id
    Tool {
        id: String,
        /// Parameters as JSON object, e.g. '{"name":"example.com"}'
        #[arg(long, default_value = "{}")]
        params: String,
    },
    /// Shield operations
    Shield {
        #[command(subcommand)]
        cmd: ShieldCmd,
    },
    /// License operations
    License {
        #[command(subcommand)]
        cmd: LicenseCmd,
    },
    /// Print the local API token
    Token,
    /// Flush the DNS cache
    Flush,
    /// Recent query log + security events
    Logs {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[derive(Subcommand)]
enum ShieldCmd {
    /// Current statistics
    Stats,
    /// Test whether a domain would be blocked (no side effects)
    Test { name: String },
}

#[derive(Subcommand)]
enum LicenseCmd {
    /// Current license state + entitlements
    Status,
    /// Activate a license token
    Activate { token: String },
}

fn data_dir() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("JB_DATA_DIR") {
        if !d.is_empty() {
            return std::path::PathBuf::from(d);
        }
    }
    if std::path::Path::new("data").is_dir() {
        return std::path::PathBuf::from("data");
    }
    dirs::data_dir()
        .map(|d| d.join("jb-dns"))
        .unwrap_or_else(|| std::path::PathBuf::from("./runtime"))
}

fn find_token(cli: &Cli) -> Result<String, String> {
    if let Some(t) = &cli.token {
        return Ok(t.clone());
    }
    if let Ok(t) = std::env::var("JB_API_TOKEN") {
        if !t.trim().is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    let candidates = [
        data_dir().join("api_token"),
        std::path::PathBuf::from("data/api_token"),
        std::path::PathBuf::from(".e2e-data/api_token"),
    ];
    for c in candidates {
        if let Ok(t) = std::fs::read_to_string(&c) {
            let t = t.trim().to_string();
            if !t.is_empty() {
                return Ok(t);
            }
        }
    }
    Err(
        "no API token found — set JB_API_TOKEN or run the server once to \
         create data/api_token"
            .into(),
    )
}

async fn call(
    base: &str,
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let url = format!("{base}/api/v1{path}");
    let client = reqwest::Client::new();
    let mut req = client
        .request(method, &url)
        .header("Authorization", format!("Bearer {token}"));
    if let Some(b) = body {
        req = req.json(&b);
    }
    let res = req
        .send()
        .await
        .map_err(|e| format!("request failed ({url}): {e}"))?;
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    let v: serde_json::Value =
        serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
    if !status.is_success() {
        let msg = v
            .get("error")
            .and_then(|e| e.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("HTTP {status}: {v}"));
        return Err(msg);
    }
    Ok(v)
}

fn print_pretty(v: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
    );
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let token = match find_token(&cli) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let base = cli.api.trim_end_matches('/').to_string();

    let result = match cli.cmd {
        Cmd::Status => call(&base, &token, reqwest::Method::GET, "/status", None).await,
        Cmd::Resolve { name, r#type, raw } => {
            let path = if raw { "/query" } else { "/resolve" };
            let body = if raw {
                serde_json::json!({ "name": name, "type": r#type })
            } else {
                serde_json::json!({ "name": name, "type": r#type, "rtype": r#type })
            };
            call(&base, &token, reqwest::Method::POST, path, Some(body)).await
        }
        Cmd::Tools => call(&base, &token, reqwest::Method::GET, "/tools", None).await,
        Cmd::Tool { id, params } => {
            let params: serde_json::Value =
                serde_json::from_str(&params).unwrap_or(serde_json::json!({}));
            call(
                &base,
                &token,
                reqwest::Method::POST,
                &format!("/tools/{id}/run"),
                Some(serde_json::json!({ "params": params })),
            )
            .await
        }
        Cmd::Shield { cmd } => match cmd {
            ShieldCmd::Stats => call(&base, &token, reqwest::Method::GET, "/shield/stats", None).await,
            ShieldCmd::Test { name } => {
                call(
                    &base,
                    &token,
                    reqwest::Method::POST,
                    "/shield/test",
                    Some(serde_json::json!({ "name": name })),
                )
                .await
            }
        },
        Cmd::License { cmd } => match cmd {
            LicenseCmd::Status => call(&base, &token, reqwest::Method::GET, "/license", None).await,
            LicenseCmd::Activate { token: lic } => {
                call(
                    &base,
                    &token,
                    reqwest::Method::POST,
                    "/license/activate",
                    Some(serde_json::json!({ "token": lic })),
                )
                .await
            }
        },
        Cmd::Token => {
            println!("{token}");
            Ok(serde_json::Value::Null)
        }
        Cmd::Flush => {
            call(
                &base,
                &token,
                reqwest::Method::POST,
                "/cache/flush",
                Some(serde_json::json!({})),
            )
            .await
        }
        Cmd::Logs { limit } => {
            call(&base, &token, reqwest::Method::GET, &format!("/logs?limit={limit}"), None)
                .await
        }
    };

    match result {
        Ok(v) => {
            if !v.is_null() {
                print_pretty(&v);
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
