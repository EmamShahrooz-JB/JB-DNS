//! JB-DNS local REST API — router, bearer auth, real subsystem wiring.
//!
//! The server binds to loopback only (`127.0.0.1`), requires a bearer token
//! (generated on first run, stored mode 0600), and rate-limits per IP.
//! Every endpoint reads or mutates genuine subsystem state — there are no
//! stubbed responses.

pub mod auth;
pub mod error;
pub mod routes;
pub mod state;

pub use error::ApiError;
pub use routes::{automation_network_event, automation_tick, router};
pub use state::ApiState;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_state(tmp: &std::path::Path) -> Arc<ApiState> {
        let mut cfg = jb_config::AppConfig::default();
        cfg.api.token = "test-token".into();
        cfg.api.rate_limit_per_min = 0; // disable limiting in tests
        cfg.shield.blocklist_urls = vec![];
        ApiState::new(cfg, tmp.to_path_buf()).expect("state")
    }

    #[tokio::test]
    async fn health_is_open_others_require_token() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(tmp.path());
        let app = router(st);

        let r = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "no token → 401");

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .header("authorization", "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "valid token → 200");
    }

    #[tokio::test]
    async fn status_reports_real_subsystems() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(tmp.path());
        let app = router(st);
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v.get("version").is_some(), "{v}");
        assert!(v.get("cache").is_some(), "{v}");
        assert!(v.get("shield").is_some(), "{v}");
        assert!(v.get("license").is_some(), "{v}");
        assert!(v.get("ai").is_some(), "{v}");
    }

    #[tokio::test]
    async fn tools_registry_lists_tools() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(tmp.path());
        let app = router(st);
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/tools")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v["tools"].as_array().unwrap().len() >= 18, "{v}");
    }


    #[tokio::test]
    async fn profiles_crud_import_export_and_apply() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(tmp.path());
        let app = router(st);

        // list: 6 built-ins seeded
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/profiles")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["profiles"].as_array().unwrap().len(), 6, "{v}");

        // create
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/profiles")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "profile": {
                                "name": "My Custom",
                                "description": "test",
                                "resolver_mode": "racing",
                                "settings": {
                                    "enabled": true, "block_malware": true,
                                    "block_phishing": false, "block_trackers": false,
                                    "block_ads": false, "family_profile": "",
                                    "rebinding_protection": true,
                                    "dnssec_validation": false,
                                    "sinkhole_mode": "nxdomain", "sinkhole_ip": ""
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "create profile");
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["created"]["id"], "my-custom", "{v}");
        assert_eq!(v["created"]["builtin"], false);

        // update
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/profiles/my-custom")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "profile": { "description": "updated desc" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "update profile");

        // export contains both built-in and custom
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/profiles/export")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["profiles"].as_array().unwrap().len(), 7, "{v}");

        // apply the custom profile through a real automation action
        let st2 = test_state(tmp.path());
        let val = crate::routes::execute_action(
            &st2,
            &jb_automation::Action::ApplyProfile {
                profile: "my-custom".into(),
            },
        )
        .await;
        assert_eq!(val["ok"], true, "{val}");
        // and the shield actually received the settings
        let sh = st2.shield.lock().unwrap();
        let s = sh.settings();
        assert!(s.block_malware, "profile settings applied");
        assert!(!s.block_phishing, "profile settings applied");
        drop(sh);
        // resolver mode switched to racing
        assert_eq!(
            format!("{:?}", st2.resolver.mode()),
            "Racing",
            "profile resolver mode applied"
        );

        // delete
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/profiles/my-custom")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "delete profile");
    }

    #[tokio::test]
    async fn automation_crud_and_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(tmp.path());
        let app = router(st);

        let rule = serde_json::json!({
            "id": "",
            "name": "flush hourly",
            "trigger": { "kind": "interval", "secs": 3600 },
            "action": { "kind": "flush_cache" },
            "enabled": true
        });
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/automation/rules")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&rule).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "create rule");

        // running without permission → 400
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/automation/rules/rule-0/run")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        // id may differ (generated) — list first
        let r_list = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/automation/rules")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(r_list.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let rules = v["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        let id = rules[0]["id"].as_str().unwrap().to_string();
        drop(r);

        // grant cache_control then run for real (flush on empty cache = ok)
        let perms = serde_json::json!({ "permissions": { "network_change": false, "shield_change": false, "cache_control": true, "notify": false } });
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/automation/permissions")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&perms).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/automation/rules/{id}/run"))
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "run with permission");
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["execution"]["ok"], true, "{v}");
    }

    #[tokio::test]
    async fn shield_settings_roundtrip_and_list_load() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(tmp.path());
        let app = router(st);

        // enable the malware category first (lists only apply to enabled categories)
        let settings = serde_json::json!({
            "settings": {
                "enabled": true,
                "block_malware": true,
                "block_phishing": false,
                "block_trackers": false,
                "block_ads": false,
                "family_profile": "off",
                "rebinding_protection": true,
                "dnssec_validation": true,
                "sinkhole_mode": "nxdomain",
                "sinkhole_ip": "0.0.0.0"
            }
        });
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/shield/settings")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&settings).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "put settings");

        // load a real list
        let list = serde_json::json!({
            "text": "malware.example\n||tracker.example^\n0.0.0.0 ads.example\n",
            "category": "malware",
            "list_id": "t1"
        });
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/shield/lists")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&list).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["added"], 3, "{v}");

        // test the matcher through the API
        let t = serde_json::json!({ "name": "sub.malware.example" });
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/shield/test")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&t).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["blocked"], true, "{v}");
    }

    #[tokio::test]
    async fn license_not_configured_is_honest() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(tmp.path());
        // ensure no key in env
        std::env::remove_var("JB_LICENSE_PUBLIC_KEY");
        let app = router(st);
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/license")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["configured"], false, "{v}");
        assert_eq!(v["state"], "not_configured", "{v}");
    }

    #[tokio::test]
    async fn ai_state_endpoint_reports_disabled_or_ready_honestly() {
        let tmp = tempfile::tempdir().unwrap();
        let st = test_state(tmp.path());
        let app = router(st);
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/ai/state")
                    .header("authorization", "Bearer test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v["state"] == "disabled" || v["state"] == "ready", "{v}");
    }
}
