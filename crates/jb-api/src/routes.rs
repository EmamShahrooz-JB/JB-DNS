//! REST routes. Every handler operates on real subsystem state.

use crate::error::ApiError;
use crate::state::{ApiState, Profile};
use axum::extract::{Path, State};
use axum::middleware;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn router(state: Arc<ApiState>) -> Router {
    let protected = Router::new()
        .route("/status", get(status))
        .route("/query", post(query))
        .route("/resolve", post(engine_resolve))
        .route("/resolvers", get(resolvers))
        .route("/resolvers/mode", post(set_mode))
        .route("/resolvers/pin", post(set_pin))
        .route("/resolvers/probe", post(probe))
        .route("/cache/stats", get(cache_stats))
        .route("/cache/flush", post(cache_flush))
        .route("/shield/stats", get(shield_stats))
        .route("/shield/settings", get(shield_settings).put(shield_put_settings))
        .route("/shield/events", get(shield_events))
        .route("/shield/allow", post(shield_allow))
        .route("/shield/allow/:domain", delete(shield_unallow))
        .route("/shield/deny", post(shield_deny))
        .route("/shield/deny/:domain", delete(shield_undeny))
        .route("/shield/lists", post(shield_load_list))
        .route("/shield/test", post(shield_test))
        .route("/tools", get(tools))
        .route("/tools/:id/run", post(tool_run))
        .route("/profiles", get(profiles_list).post(profiles_create))
        .route("/profiles/import", post(profiles_import))
        .route("/profiles/export", get(profiles_export))
        .route("/profiles/:id", put(profiles_update).delete(profiles_delete))
        .route("/network/current", get(network_current))
        .route("/network/apply", post(network_apply))
        .route("/network/rollback", post(network_rollback))
        .route("/license", get(license_get))
        .route("/license/activate", post(license_activate))
        .route("/ai/state", get(ai_state))
        .route("/ai/chat", post(ai_chat))
        .route("/automation/rules", get(auto_rules).post(auto_create))
        .route("/automation/rules/:id", delete(auto_delete))
        .route("/automation/rules/:id/enable", post(auto_enable))
        .route("/automation/rules/:id/run", post(auto_run))
        .route("/automation/permissions", get(auto_perms).put(auto_set_perms))
        .route("/logs", get(logs))
        .route("/observatory", get(observatory))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::auth::auth_middleware,
        ));

    Router::new()
        .nest("/api/v1", protected)
        .route("/api/v1/health", get(health))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({ "ok": true, "service": "jb-dns-local-api" }))
}

async fn status(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let cache = st.cache_stats();
    let shield = st.shield_stats();
    let engine = st.resolver.stats();
    Json(json!({
        "version": st.version,
        "uptime_secs": st.started.elapsed().as_secs(),
        "queries_total": st.query_count.load(std::sync::atomic::Ordering::Relaxed),
        "resolver": {
            "mode": format!("{:?}", st.resolver.mode()),
            "stats": engine,
            "resolvers": st.resolver.resolver_ids().len(),
        },
        "cache": cache,
        "shield": shield,
        "network_manager": jb_network::detect().as_str(),
        "license": st.license_state_json(),
        "ai": st.ai_state(),
        "data_dir": st.data_dir.display().to_string(),
    }))
}

// ---------------------------------------------------------------------------
// queries
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct QueryReq {
    name: String,
    #[serde(default)]
    r#type: Option<String>,
    #[serde(default)]
    server: Option<String>,
}

async fn query(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<QueryReq>,
) -> Result<Json<Value>, ApiError> {
    let params = json!({ "name": req.name, "type": req.r#type, "server": req.server });
    let started = std::time::Instant::now();
    let out = jb_toolkit::execute("dns_lookup", &params)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let success = out["rcode"] == "NOERROR";
    let resolver = out["server"].as_str().unwrap_or("unknown").to_string();
    st.record_query(jb_logging::QueryLogEntry {
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        name: req.name.clone(),
        rtype: out["records"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|r| r["type"].as_str())
            .unwrap_or("A")
            .to_string(),
        resolver,
        latency_ms: started.elapsed().as_millis() as u64,
        success,
        blocked: None,
    });
    Ok(Json(out))
}

#[derive(Deserialize)]
struct EngineResolveReq {
    name: String,
    #[serde(default)]
    r#type: Option<String>,
}

async fn engine_resolve(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<EngineResolveReq>,
) -> Result<Json<Value>, ApiError> {
    let rtype = req
        .r#type
        .as_deref()
        .and_then(jb_dns_protocol::RecordType::parse)
        .unwrap_or(jb_dns_protocol::RecordType::A);
    let out = st
        .resolver
        .resolve(&req.name, rtype)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(Json(json!({
        "resolver_id": out.resolver_id,
        "resolver_name": out.resolver_name,
        "endpoint": out.endpoint,
        "protocol": out.protocol.to_string(),
        "latency_ms": out.latency_ms,
        "attempts": out.attempts,
        "raced": out.raced,
        "rcode": out.response.rcode.to_string(),
        "answers": out.response.answers,
    })))
}

// ---------------------------------------------------------------------------
// resolvers
// ---------------------------------------------------------------------------

async fn resolvers(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let infos = st.resolver.infos();
    let health = st.resolver.health_snapshots();
    let stats = st.resolver.stats();
    Json(json!({
        "mode": format!("{:?}", st.resolver.mode()),
        "pinned": st.resolver.pinned(),
        "stats": stats,
        "resolvers": infos,
        "health": health,
    }))
}

#[derive(Deserialize)]
struct ModeReq {
    mode: String,
}

async fn set_mode(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<ModeReq>,
) -> Result<Json<Value>, ApiError> {
    let mode = match req.mode.to_lowercase().as_str() {
        "manual" => jb_resolver::SelectionMode::Manual,
        "adaptive" => jb_resolver::SelectionMode::Adaptive,
        "racing" => jb_resolver::SelectionMode::Racing,
        other => return Err(ApiError::BadRequest(format!("unknown mode '{other}'"))),
    };
    let mode_dbg = format!("{mode:?}");
    st.resolver.set_mode(mode);
    st.push_event("resolver", format!("selection mode -> {mode_dbg}"));
    Ok(Json(json!({ "mode": mode_dbg })))
}

#[derive(Deserialize)]
struct PinReq {
    id: Option<String>,
}

async fn set_pin(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<PinReq>,
) -> Result<Json<Value>, ApiError> {
    if let Some(id) = &req.id {
        let known = st.resolver.resolver_ids().iter().any(|x| x == id);
        if !known {
            return Err(ApiError::NotFound(format!("resolver {id}")));
        }
    }
    st.resolver.pin(req.id.clone());
    st.push_event("resolver", format!("pinned {:?}", req.id));
    Ok(Json(json!({ "pinned": req.id })))
}

async fn probe(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let snaps = st.resolver.probe_all().await;
    Json(json!({ "health": snaps }))
}

// ---------------------------------------------------------------------------
// cache
// ---------------------------------------------------------------------------

async fn cache_stats(State(st): State<Arc<ApiState>>) -> Json<Value> {
    Json(json!(st.cache_stats()))
}

#[derive(Deserialize)]
struct FlushReq {
    #[serde(default)]
    name: Option<String>,
}

async fn cache_flush(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<FlushReq>,
) -> Json<Value> {
    let removed = st.cache.write().unwrap().flush(req.name.as_deref());
    st.push_event("cache", format!("flushed {removed} entries"));
    Json(json!({ "removed": removed }))
}

// ---------------------------------------------------------------------------
// shield
// ---------------------------------------------------------------------------

async fn shield_stats(State(st): State<Arc<ApiState>>) -> Json<Value> {
    Json(json!(st.shield_stats()))
}

async fn shield_settings(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let sh = st.shield.lock().unwrap();
    Json(serde_json::to_value(sh.settings()).unwrap_or(Value::Null))
}

#[derive(Deserialize)]
struct SettingsReq {
    settings: Value,
}

async fn shield_put_settings(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<SettingsReq>,
) -> Result<Json<Value>, ApiError> {
    let new: jb_shield::ShieldSettings = serde_json::from_value(req.settings)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let mut sh = st.shield.lock().unwrap();
    sh.set_settings(new);
    let s = sh.settings().clone();
    drop(sh);
    st.push_event("shield", "settings updated".to_string());
    Ok(Json(serde_json::to_value(s).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct LimitReq {
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_limit() -> usize {
    100
}

async fn shield_events(
    State(st): State<Arc<ApiState>>,
    axum::extract::Query(q): axum::extract::Query<LimitReq>,
) -> Json<Value> {
    let sh = st.shield.lock().unwrap();
    let evs = sh.events().recent(q.limit.min(500));
    Json(json!(evs))
}

#[derive(Deserialize)]
struct DomainReq {
    domain: String,
}

async fn shield_allow(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<DomainReq>,
) -> Result<Json<Value>, ApiError> {
    let d = req.domain.trim().to_lowercase();
    if d.is_empty() || d.contains(' ') {
        return Err(ApiError::BadRequest("bad domain".into()));
    }
    let mut sh = st.shield.lock().unwrap();
    sh.add_allow(&d);
    drop(sh);
    st.push_event("shield", format!("allowlist + {d}"));
    Ok(Json(json!({ "allowlist": st.shield.lock().unwrap().allowlist() })))
}

async fn shield_unallow(
    State(st): State<Arc<ApiState>>,
    Path(domain): Path<String>,
) -> Json<Value> {
    let mut sh = st.shield.lock().unwrap();
    sh.remove_allow(&domain);
    drop(sh);
    Json(json!({ "allowlist": st.shield.lock().unwrap().allowlist() }))
}

async fn shield_deny(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<DomainReq>,
) -> Result<Json<Value>, ApiError> {
    let d = req.domain.trim().to_lowercase();
    if d.is_empty() || d.contains(' ') {
        return Err(ApiError::BadRequest("bad domain".into()));
    }
    let mut sh = st.shield.lock().unwrap();
    sh.add_deny(&d);
    drop(sh);
    st.push_event("shield", format!("denylist + {d}"));
    Ok(Json(json!({ "denylist": st.shield.lock().unwrap().denylist() })))
}

async fn shield_undeny(
    State(st): State<Arc<ApiState>>,
    Path(domain): Path<String>,
) -> Json<Value> {
    let mut sh = st.shield.lock().unwrap();
    sh.remove_deny(&domain);
    drop(sh);
    Json(json!({ "denylist": st.shield.lock().unwrap().denylist() }))
}

#[derive(Deserialize)]
struct ListReq {
    text: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    list_id: Option<String>,
}

fn parse_category(s: &str) -> Result<jb_shield::BlockCategory, ApiError> {
    use jb_shield::BlockCategory::*;
    Ok(match s.to_lowercase().as_str() {
        "malware" => Malware,
        "phishing" => Phishing,
        "trackers" => Trackers,
        "ads" => Ads,
        "family" => Family,
        "rebinding" => Rebinding,
        "custom" | "" => Custom,
        other => return Err(ApiError::BadRequest(format!("unknown category '{other}'"))),
    })
}

async fn shield_load_list(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<ListReq>,
) -> Result<Json<Value>, ApiError> {
    if req.text.trim().is_empty() {
        return Err(ApiError::BadRequest("empty list text".into()));
    }
    let cat = parse_category(req.category.as_deref().unwrap_or("custom"))?;
    let id = req
        .list_id
        .clone()
        .unwrap_or_else(|| format!("manual-{}", chrono::Utc::now().timestamp()));
    let mut sh = st.shield.lock().unwrap();
    let report = sh.load_text(&req.text, cat, "api", &id);
    drop(sh);
    st.push_event("shield", format!("list {id} loaded: {} domains", report.added));
    Ok(Json(serde_json::to_value(report).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct ShieldTestReq {
    name: String,
}

async fn shield_test(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<ShieldTestReq>,
) -> Json<Value> {
    let mut sh = st.shield.lock().unwrap();
    let decision = sh.pre_check(&req.name);
    Json(json!({
        "name": req.name,
        "blocked": decision.is_some(),
        "action": decision.as_ref().map(|d| format!("{:?}", d.action)),
        "reason": decision.as_ref().map(|d| d.reason.clone()),
        "category": decision.as_ref().map(|d| format!("{:?}", d.category)),
        "list_id": decision.as_ref().map(|d| d.list_id.clone()),
    }))
}

// ---------------------------------------------------------------------------
// tools
// ---------------------------------------------------------------------------

async fn tools() -> Json<Value> {
    Json(json!({ "tools": jb_toolkit::registry() }))
}

#[derive(Deserialize)]
struct ToolRunReq {
    #[serde(default)]
    params: Value,
}

async fn tool_run(
    State(st): State<Arc<ApiState>>,
    Path(id): Path<String>,
    Json(req): Json<ToolRunReq>,
) -> Result<Json<Value>, ApiError> {
    let params = if req.params.is_object() {
        req.params
    } else {
        json!({})
    };
    let out = jb_toolkit::execute(&id, &params)
        .await
        .map_err(|e| match e {
            jb_toolkit::ToolError::UnknownTool(_) => ApiError::NotFound(e.to_string()),
            other => ApiError::BadRequest(other.to_string()),
        })?;
    st.push_event("tool", format!("ran {id}"));
    Ok(Json(out))
}

// ---------------------------------------------------------------------------
// network
// ---------------------------------------------------------------------------

async fn network_current(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let current = jb_network::current().ok();
    let snapshot = st.network_snapshot.read().unwrap().clone();
    Json(json!({
        "manager": jb_network::detect().as_str(),
        "current": current,
        "snapshot": snapshot,
    }))
}

#[derive(Deserialize)]
struct NetApplyReq {
    servers: Vec<String>,
    #[serde(default)]
    search: Vec<String>,
}

async fn network_apply(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<NetApplyReq>,
) -> Result<Json<Value>, ApiError> {
    if !st.cfg.network.snapshot_before_apply {
        return Err(ApiError::BadRequest(
            "snapshot_before_apply is disabled in config — refusing to apply without snapshot"
                .into(),
        ));
    }
    let snapshot =
        jb_network::apply(&req.servers, &req.search, "api").map_err(|e| match &e {
            jb_network::NetworkError::Permission(p) => ApiError::BadRequest(p.clone()),
            other => ApiError::Internal(other.to_string()),
        })?;
    // persist snapshot
    let path = st.data_dir.join("system_dns_snapshot.json");
    let _ = std::fs::write(&path, serde_json::to_string_pretty(&snapshot).unwrap_or_default());
    *st.network_snapshot.write().unwrap() = Some(snapshot.clone());
    st.push_event("network", format!("applied DNS {:?}", req.servers));
    Ok(Json(json!({ "applied": true, "snapshot": snapshot })))
}

async fn network_rollback(State(st): State<Arc<ApiState>>) -> Result<Json<Value>, ApiError> {
    let snapshot = st
        .network_snapshot
        .read()
        .unwrap()
        .clone()
        .ok_or_else(|| ApiError::NotFound("no snapshot to roll back to".into()))?;
    jb_network::rollback(&snapshot).map_err(|e| ApiError::Internal(e.to_string()))?;
    st.push_event("network", "rolled back system DNS".to_string());
    Ok(Json(json!({ "rolled_back": true, "restored": snapshot })))
}

// ---------------------------------------------------------------------------
// license
// ---------------------------------------------------------------------------

async fn license_get(State(st): State<Arc<ApiState>>) -> Json<Value> {
    Json(st.license_state_json())
}

#[derive(Deserialize)]
struct ActivateReq {
    token: String,
}

async fn license_activate(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<ActivateReq>,
) -> Result<Json<Value>, ApiError> {
    let v = st.activate_license(&req.token)?;
    Ok(Json(json!({
        "activated": true,
        "tier": v.claims.tier.as_str(),
        "license_id": v.claims.license_id,
        "status": match v.status {
            jb_licensing::LicenseStatus::Valid => "valid",
            jb_licensing::LicenseStatus::Grace { .. } => "grace",
            jb_licensing::LicenseStatus::Absent => "absent",
        },
    })))
}

// ---------------------------------------------------------------------------
// ai
// ---------------------------------------------------------------------------

async fn ai_state(State(st): State<Arc<ApiState>>) -> Json<Value> {
    Json(serde_json::to_value(st.ai_state()).unwrap_or(Value::Null))
}

#[derive(Deserialize)]
struct AiChatReq {
    #[serde(default)]
    question: String,
    #[serde(default)]
    context: String,
}

async fn ai_chat(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<AiChatReq>,
) -> Result<Json<Value>, ApiError> {
    if req.question.trim().is_empty() {
        return Err(ApiError::BadRequest("question required".into()));
    }
    // attach a bounded slice of real log context when asked
    let ctx = if req.context.trim().is_empty() {
        let logs = st.query_log.recent(20);
        jb_ai::clip_context(
            &logs
                .iter()
                .map(|l| format!("{} {} {}ms ok={}", l.ts, l.name, l.latency_ms, l.success))
                .collect::<Vec<_>>()
                .join("\n"),
            st.cfg.ai.max_context_chars,
        )
    } else {
        jb_ai::clip_context(&req.context, st.cfg.ai.max_context_chars)
    };
    let out = st
        .ai
        .suggest(&ctx, &req.question)
        .await
        .map_err(|e| match e {
            jb_ai::AiError::Disabled(r) => ApiError::BadRequest(format!("AI disabled: {r}")),
            other => ApiError::Internal(other.to_string()),
        })?;
    Ok(Json(json!({ "answer": out, "applied": false,
        "note": "AI output is advisory only; nothing was changed automatically" })))
}

// ---------------------------------------------------------------------------
// automation
// ---------------------------------------------------------------------------

async fn auto_rules(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let eng = st.automation.read().unwrap();
    Json(json!({
        "rules": eng.rules(),
        "permissions": eng.permissions(),
    }))
}

async fn auto_create(
    State(st): State<Arc<ApiState>>,
    Json(rule): Json<jb_automation::Rule>,
) -> Result<Json<Value>, ApiError> {
    let mut eng = st.automation.write().unwrap();
    let created = eng.create(rule).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    drop(eng);
    st.save_automation()?;
    st.push_event("automation", format!("created rule {}", created.id));
    Ok(Json(serde_json::to_value(created).unwrap_or(Value::Null)))
}

async fn auto_delete(
    State(st): State<Arc<ApiState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let mut eng = st.automation.write().unwrap();
    eng.delete(&id).map_err(|e| ApiError::NotFound(e.to_string()))?;
    drop(eng);
    st.save_automation()?;
    Ok(Json(json!({ "deleted": id })))
}

#[derive(Deserialize)]
struct EnableReq {
    enabled: bool,
}

async fn auto_enable(
    State(st): State<Arc<ApiState>>,
    Path(id): Path<String>,
    Json(req): Json<EnableReq>,
) -> Result<Json<Value>, ApiError> {
    let mut eng = st.automation.write().unwrap();
    eng.set_enabled(&id, req.enabled)
        .map_err(|e| ApiError::NotFound(e.to_string()))?;
    drop(eng);
    st.save_automation()?;
    Ok(Json(json!({ "id": id, "enabled": req.enabled })))
}

async fn auto_run(
    State(st): State<Arc<ApiState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let now = jb_automation::unix_now();
    // scoped so the lock guard is dropped (including on error) before any await
    let fired = {
        let mut eng = st.automation.write().unwrap();
        eng.fire_manual(&id, now).map_err(|e| match e {
            jb_automation::AutomationError::PermissionDenied(p) => {
                ApiError::BadRequest(format!("permission denied: {p}"))
            }
            other => ApiError::NotFound(other.to_string()),
        })?
    };
    // execute the action for real
    let result = execute_action(&st, &fired.action).await;
    st.push_event("automation", format!("fired rule {}", fired.rule_id));
    Ok(Json(json!({ "fired": fired, "execution": result })))
}

async fn auto_perms(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let eng = st.automation.read().unwrap();
    Json(json!(eng.permissions()))
}

#[derive(Deserialize)]
struct PermsReq {
    permissions: jb_automation::Permissions,
}

async fn auto_set_perms(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<PermsReq>,
) -> Json<Value> {
    let mut eng = st.automation.write().unwrap();
    eng.set_permissions(req.permissions);
    let p = eng.permissions();
    drop(eng);
    st.save_automation().ok();
    st.push_event("automation", "permissions updated".to_string());
    Json(json!(p))
}

/// Execute a fired action against the real subsystems.
pub async fn execute_action(st: &Arc<ApiState>, action: &jb_automation::Action) -> Value {
    use jb_automation::Action;
    match action {
        Action::FlushCache => {
            let removed = st.cache.write().unwrap().flush(None);
            json!({ "ok": true, "removed": removed })
        }
        Action::SetResolverMode { mode } => {
            let m = match mode.to_lowercase().as_str() {
                "manual" => Some(jb_resolver::SelectionMode::Manual),
                "adaptive" => Some(jb_resolver::SelectionMode::Adaptive),
                "racing" => Some(jb_resolver::SelectionMode::Racing),
                _ => None,
            };
            match m {
                Some(m) => {
                    st.resolver.set_mode(m);
                    json!({ "ok": true, "mode": mode })
                }
                None => json!({ "ok": false, "error": format!("unknown mode {mode}") }),
            }
        }
        Action::ApplyProfile { profile } => {
            // look the profile up in the store (by id or name) first, then
            // fall back to the four built-in shield presets
            let found = {
                let list = st.profiles.read().unwrap();
                list.iter()
                    .find(|p| {
                        p.id.eq_ignore_ascii_case(&profile)
                            || p.name.eq_ignore_ascii_case(&profile)
                    })
                    .cloned()
            };
            let applied = match found {
                Some(p) => {
                    {
                        let mut sh = st.shield.lock().unwrap();
                        sh.set_settings(p.settings.clone());
                    }
                    if let Some(mode) = p.resolver_mode {
                        st.resolver.set_mode(mode);
                    }
                    Some(p.name)
                }
                None => {
                    let preset = match profile.to_lowercase().as_str() {
                        "gaming" => Some(jb_shield::profiles::ShieldProfile::gaming()),
                        "privacy" => Some(jb_shield::profiles::ShieldProfile::privacy()),
                        "security" => Some(jb_shield::profiles::ShieldProfile::security()),
                        "family" => Some(jb_shield::profiles::ShieldProfile::family("strict")),
                        _ => None,
                    };
                    preset.map(|s| {
                        let mut sh = st.shield.lock().unwrap();
                        sh.set_settings(s);
                        profile.clone()
                    })
                }
            };
            match applied {
                Some(name) => json!({ "ok": true, "profile": name }),
                None => json!({ "ok": false, "error": format!("unknown profile {profile}") }),
            }
        }
        Action::Notify { message } => {
            st.push_event("automation", message.clone());
            json!({ "ok": true })
        }
        Action::RunTool { tool_id, params } => {
            let v = Value::Object(params.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
            match jb_toolkit::execute(tool_id, &v).await {
                Ok(out) => json!({ "ok": true, "result": out }),
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
            }
        }
    }
}

/// Called by the host on a timer: fire due automation rules.

// ---------------- Profiles ----------------

#[derive(Deserialize)]
struct ProfileInput {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    resolver_mode: Option<jb_config::SelectionMode>,
    #[serde(default)]
    settings: Option<jb_shield::ShieldSettings>,
}

#[derive(Deserialize)]
struct ProfileReq {
    profile: ProfileInput,
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        format!("profile-{}", now_millis())
    } else {
        out
    }
}

fn now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn persist_profiles(st: &ApiState) -> Result<(), ApiError> {
    let list = st.profiles.read().unwrap();
    let text = serde_json::to_string_pretty(&*list)
        .map_err(|e| ApiError::Internal(format!("serialize profiles: {e}")))?;
    let path = st.data_dir.join("profiles.json");
    let tmp = st.data_dir.join("profiles.json.tmp");
    std::fs::write(&tmp, text)
        .map_err(|e| ApiError::Internal(format!("write profiles: {e}")))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| ApiError::Internal(format!("rename profiles: {e}")))?;
    Ok(())
}

async fn profiles_list(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let list = st.profiles.read().unwrap();
    Json(json!({ "profiles": *list }))
}

async fn profiles_create(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<ProfileReq>,
) -> Result<Json<Value>, ApiError> {
    let name = req
        .profile
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .ok_or_else(|| ApiError::BadRequest("profile.name required".into()))?;
    let mut list = st.profiles.write().unwrap();
    let base = req
        .profile
        .id
        .clone()
        .filter(|i| !i.trim().is_empty())
        .map(|i| slugify(&i))
        .unwrap_or_else(|| slugify(&name));
    let mut id = base.clone();
    let mut n = 2;
    while list.iter().any(|p| p.id == id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    let profile = Profile {
        id,
        name,
        description: req.profile.description.clone().unwrap_or_default(),
        resolver_mode: req.profile.resolver_mode.clone(),
        settings: req
            .profile
            .settings
            .clone()
            .unwrap_or_else(|| st.shield.lock().unwrap().settings().clone()),
        builtin: false,
    };
    let out = profile.clone();
    list.push(profile);
    drop(list);
    persist_profiles(&st)?;
    Ok(Json(json!({ "created": out })))
}

async fn profiles_update(
    State(st): State<Arc<ApiState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(req): Json<ProfileReq>,
) -> Result<Json<Value>, ApiError> {
    let mut list = st.profiles.write().unwrap();
    let pos = list
        .iter()
        .position(|p| p.id == id)
        .ok_or_else(|| ApiError::NotFound(format!("profile {id}")))?;
    let old = &mut list[pos];
    if let Some(name) = req.profile.name.clone().filter(|n| !n.trim().is_empty()) {
        old.name = name;
    }
    if let Some(d) = req.profile.description.clone() {
        old.description = d;
    }
    if let Some(m) = req.profile.resolver_mode.clone() {
        old.resolver_mode = Some(m);
    }
    if let Some(s) = req.profile.settings.clone() {
        old.settings = s;
    }
    let out = old.clone();
    drop(list);
    persist_profiles(&st)?;
    Ok(Json(json!({ "updated": out })))
}

async fn profiles_delete(
    State(st): State<Arc<ApiState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Json<Value>, ApiError> {
    let mut list = st.profiles.write().unwrap();
    let before = list.len();
    list.retain(|p| p.id != id);
    if list.len() == before {
        return Err(ApiError::NotFound(format!("profile {id}")));
    }
    drop(list);
    persist_profiles(&st)?;
    Ok(Json(json!({ "deleted": id })))
}

async fn profiles_export(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let list = st.profiles.read().unwrap();
    Json(
        json!({ "profiles": *list, "exported_at": chrono::Utc::now().to_rfc3339() }),
    )
}

async fn profiles_import(
    State(st): State<Arc<ApiState>>,
    Json(req): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let incoming: Vec<Profile> = match req {
        serde_json::Value::Array(a) => serde_json::from_value(serde_json::Value::Array(a))
            .map_err(|e| ApiError::BadRequest(format!("profiles array invalid: {e}")))?,
        other => {
            let arr = other
                .get("profiles")
                .cloned()
                .ok_or_else(|| ApiError::BadRequest("expected {profiles:[...]}".into()))?;
            serde_json::from_value(arr)
                .map_err(|e| ApiError::BadRequest(format!("profiles invalid: {e}")))?
        }
    };
    let mut list = st.profiles.write().unwrap();
    let mut imported = 0u32;
    let mut skipped = 0u32;
    for mut p in incoming {
        if p.name.trim().is_empty() {
            skipped += 1;
            continue;
        }
        if p.id.trim().is_empty() {
            p.id = slugify(&p.name);
        }
        match list.iter_mut().find(|e| e.id == p.id) {
            Some(existing) if existing.builtin => skipped += 1,
            Some(existing) => {
                *existing = p;
                imported += 1;
            }
            None => {
                list.push(p);
                imported += 1;
            }
        }
    }
    drop(list);
    persist_profiles(&st)?;
    Ok(Json(json!({ "imported": imported, "skipped": skipped })))
}

pub async fn automation_tick(st: &Arc<ApiState>) {
    let now = jb_automation::unix_now();
    let (fired, denied) = {
        let mut eng = st.automation.write().unwrap();
        eng.tick(now)
    };
    for (id, perm) in denied {
        tracing::debug!("automation rule {id} waiting for permission {perm}");
    }
    for f in fired {
        let exec = execute_action(st, &f.action).await;
        st.push_event(
            "automation",
            format!("fired '{}' -> {}", f.name, exec),
        );
    }
}

/// Called by the host when the active network changes.
pub async fn automation_network_event(st: &Arc<ApiState>) {
    let now = jb_automation::unix_now();
    let (fired, _denied) = {
        let mut eng = st.automation.write().unwrap();
        eng.on_network_change(now)
    };
    for f in fired {
        let exec = execute_action(st, &f.action).await;
        st.push_event(
            "automation",
            format!("network event fired '{}' -> {}", f.name, exec),
        );
    }
}

// ---------------------------------------------------------------------------
// logs & observatory
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LogsReq {
    #[serde(default = "default_log_limit")]
    limit: usize,
}
fn default_log_limit() -> usize {
    100
}

async fn logs(
    State(st): State<Arc<ApiState>>,
    axum::extract::Query(q): axum::extract::Query<LogsReq>,
) -> Json<Value> {
    let queries = st.query_log.recent(q.limit.min(1000));
    let events = st.recent_events(q.limit.min(500));
    Json(json!({ "queries": queries, "events": events }))
}

async fn observatory(State(st): State<Arc<ApiState>>) -> Json<Value> {
    let engine = st.resolver.stats();
    let cache = st.cache_stats();
    let shield = st.shield_stats();
    let health = st.resolver.health_snapshots();
    let queries = st.query_log.recent(500);
    let ok = queries.iter().filter(|q| q.success).count();
    let total = queries.len();
    Json(json!({
        "resolver": {
            "total_queries": engine.total_queries,
            "success_rate": if engine.total_queries == 0 {
                Value::Null
            } else {
                json!(engine.successful_queries as f64 / engine.total_queries as f64)
            },
            "avg_latency_ms": engine.avg_latency_ms(),
            "racing_wins": engine.racing_wins,
            "failovers": engine.failovers,
            "mode": format!("{:?}", st.resolver.mode()),
        },
        "cache": {
            "entries": cache.entries,
            "hit_ratio": cache.hit_ratio(),
            "hits": cache.hits,
            "misses": cache.misses,
        },
        "shield": {
            "enabled": shield.enabled,
            "blocked_total": shield.blocked_total,
            "rebinding_blocked": shield.rebinding_blocked,
            "lists": shield.lists,
            "domains": shield.domains,
        },
        "health": health,
        "recent": {
            "window": total,
            "success": ok,
            "failure": total - ok,
        },
        "uptime_secs": st.started.elapsed().as_secs(),
    }))
}
