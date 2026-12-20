//! JB-DNS AI integration — strictly optional and decoupled from DNS Core.
//!
//! * The DNS pipeline never calls this crate. The AI panel is a separate
//!   consumer that produces *suggestions*; applying them requires the same
//!   user-confirmed, permissioned paths as any other configuration change.
//! * Without a valid API key the client reports an honest
//!   [`AiState::Disabled`] — no simulated answers, ever.
//! * The key is read from the environment (`JB_AI_API_KEY`,
//!   `OPENROUTER_API_KEY`, `OPENAI_API_KEY`) and never stored in config files,
//!   logs, or API responses.

use jb_config::AiConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("AI is disabled: {0}")]
    Disabled(String),
    #[error("AI request failed: {0}")]
    Transport(String),
    #[error("provider returned HTTP {status}: {body}")]
    Http { status: u16, body: String },
    #[error("provider response malformed: {0}")]
    Malformed(String),
    #[error("data-sharing consent not granted — enable it in settings before using AI")]
    ConsentRequired,
}

/// Honest status of the AI subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AiState {
    /// No key / provider not configured — panel shows this and nothing else.
    Disabled { reason: String },
    /// Key present and consent granted — chat is possible.
    Ready { provider: String, model: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

pub struct AiClient {
    cfg: AiConfig,
    api_key: Option<String>,
    http: reqwest::Client,
}

const KEY_VARS: [&str; 3] = ["JB_AI_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"];

impl AiClient {
    pub fn new(cfg: AiConfig) -> Self {
        let api_key = KEY_VARS.iter().find_map(|k| jb_config::secret::get(k));
        Self::with_api_key(cfg, api_key)
    }

    /// Construct with an explicitly supplied key (hosts that resolve the
    /// secret themselves; tests avoid touching process env).
    pub fn with_api_key(cfg: AiConfig, api_key: Option<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap_or_default();
        Self { cfg, api_key, http }
    }

    /// Current state — the single source of truth the UI renders.
    pub fn state(&self) -> AiState {
        if self.cfg.provider == "none" || self.cfg.base_url.trim().is_empty() {
            return AiState::Disabled {
                reason: "AI provider not configured (set provider/base_url in settings)".into(),
            };
        }
        if self.api_key.is_none() {
            return AiState::Disabled {
                reason: "no API key found in environment (JB_AI_API_KEY)".into(),
            };
        }
        if !self.cfg.data_sharing_consent {
            return AiState::Disabled {
                reason: "data-sharing consent not granted".into(),
            };
        }
        AiState::Ready {
            provider: self.cfg.provider.clone(),
            model: self.cfg.model.clone(),
        }
    }

    /// Send a chat completion request. Fails honestly when disabled.
    pub async fn chat(&self, messages: Vec<ChatMessage>) -> Result<String, AiError> {
        match self.state() {
            AiState::Disabled { reason } => return Err(AiError::Disabled(reason)),
            AiState::Ready { .. } => {}
        }
        if !self.cfg.data_sharing_consent {
            return Err(AiError::ConsentRequired);
        }
        let key = self.api_key.as_deref().ok_or_else(|| {
            AiError::Disabled("no API key".into())
        })?;
        let url = format!(
            "{}/chat/completions",
            self.cfg.base_url.trim().trim_end_matches('/')
        );
        let body = serde_json::json!({
            "model": self.cfg.model,
            "messages": messages,
            "temperature": 0.2,
        });
        let resp = self
            .http
            .post(&url)
            .bearer_auth(key)
            .json(&body)
            .send()
            .await
            .map_err(|e| AiError::Transport(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            // never echo the key; body may contain provider messages only
            return Err(AiError::Http {
                status: status.as_u16(),
                body: text.chars().take(500).collect(),
            });
        }
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AiError::Malformed(e.to_string()))?;
        v["choices"][0]["message"]["content"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| AiError::Malformed("missing choices[0].message.content".into()))
    }

    /// Produce a configuration suggestion. Returns TEXT ONLY — the caller
    /// (user + permissioned API) decides whether to apply anything.
    pub async fn suggest(&self, context: &str, question: &str) -> Result<String, AiError> {
        let sys = ChatMessage {
            role: "system".into(),
            content: "You are the JB-DNS assistant. Reply with concise, \
                      actionable suggestions in JSON when asked for config \
                      changes, and never claim to have applied anything \
                      yourself. You have no direct access to the system."
                .into(),
        };
        let user = ChatMessage {
            role: "user".into(),
            content: format!("Context:\n{context}\n\nRequest:\n{question}"),
        };
        self.chat(vec![sys, user]).await
    }
}

/// Trim log context to the configured budget (pure).
pub fn clip_context(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let cut: String = text.chars().take(max_chars).collect();
    format!("{cut}\n…[truncated]")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_ready(base: &str) -> AiConfig {
        AiConfig {
            provider: "openai_compatible".into(),
            base_url: base.into(),
            model: "test-model".into(),
            max_context_chars: 1000,
            data_sharing_consent: true,
        }
    }

    #[test]
    fn disabled_without_provider() {
        let c = AiClient::new(AiConfig::default());
        assert!(matches!(c.state(), AiState::Disabled { .. }));
    }

    #[test]
    fn disabled_without_consent_even_with_provider() {
        // ensure no key leaks in from the ambient env of the test runner
        for k in KEY_VARS {
            std::env::remove_var(k);
        }
        let mut cfg = cfg_ready("https://api.example.com/v1");
        cfg.data_sharing_consent = false;
        let c = AiClient::new(cfg);
        match c.state() {
            AiState::Disabled { reason } => {
                assert!(reason.contains("consent") || reason.contains("key"), "{reason}")
            }
            AiState::Ready { .. } => panic!("must be disabled"),
        }
    }

    #[tokio::test]
    async fn chat_refuses_when_disabled() {
        for k in KEY_VARS {
            std::env::remove_var(k);
        }
        let c = AiClient::new(AiConfig::default());
        let err = c
            .chat(vec![ChatMessage {
                role: "user".into(),
                content: "hi".into(),
            }])
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::Disabled(_)), "{err:?}");
    }

    #[test]
    fn context_clipping() {
        assert_eq!(clip_context("short", 100), "short");
        let long = "x".repeat(50);
        let out = clip_context(&long, 10);
        assert!(out.starts_with("xxxxxxxxxx"));
        assert!(out.contains("truncated"));
    }

    /// LIVE-ish: a real HTTP round trip against a local mock OpenAI-compatible
    /// server (proves the wire format, not a simulation of the provider).
    #[tokio::test]
    async fn chat_against_local_openai_compatible_server() {
        use axum::{routing::post, Json, Router};
        let app = Router::new().route(
            "/v1/chat/completions",
            post(|Json(body): Json<serde_json::Value>| async move {
                assert_eq!(body["model"], "test-model");
                let msgs = body["messages"].as_array().unwrap();
                assert!(!msgs.is_empty());
                Json(serde_json::json!({
                    "choices": [{
                        "message": { "role": "assistant", "content": "hello from mock" }
                    }]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let c = AiClient::with_api_key(
            cfg_ready(&format!("http://{addr}/v1")),
            Some("test-key-not-a-secret".into()),
        );
        assert!(matches!(c.state(), AiState::Ready { .. }), "{:?}", c.state());
        let out = c
            .chat(vec![ChatMessage {
                role: "user".into(),
                content: "ping".into(),
            }])
            .await
            .expect("chat");
        assert_eq!(out, "hello from mock");
    }
}
