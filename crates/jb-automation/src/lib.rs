//! JB-DNS automation engine.
//!
//! Rules combine a **trigger** (schedule / network change / manual) with an
//! **action**. Every action declares the permission it needs; the engine
//! refuses to fire a rule whose permission has not been granted by the user.
//! The engine is pure decision-making: execution is performed by the host
//! (local API) through [`AutomationEngine::tick`] returning fired rules.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AutomationError {
    #[error("rule not found: {0}")]
    NotFound(String),
    #[error("invalid rule: {0}")]
    Invalid(String),
    #[error("permission denied for action: {0}")]
    PermissionDenied(String),
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the user has allowed automation to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Permissions {
    /// Change system DNS / resolver selection.
    pub network_change: bool,
    /// Change shield/blocklist settings.
    pub shield_change: bool,
    /// Flush the DNS cache.
    pub cache_control: bool,
    /// Send user-facing notifications (log entries in this build).
    pub notify: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Trigger {
    /// Fire every `secs` seconds while enabled.
    Interval { secs: u64 },
    /// Fire once per day at `hour`:`minute` (local time, 24h).
    Daily { hour: u8, minute: u8 },
    /// Fire when the active network interface changes.
    NetworkChange,
    /// Only fired by an explicit API call.
    Manual,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Flush the local DNS cache.
    FlushCache,
    /// Switch resolver selection mode: "adaptive" | "racing" | "manual".
    SetResolverMode { mode: String },
    /// Apply a named profile (host resolves it to concrete settings).
    ApplyProfile { profile: String },
    /// Record a notification in the event feed.
    Notify { message: String },
    /// Run a toolkit tool by id with params (host executes it).
    RunTool { tool_id: String, params: BTreeMap<String, serde_json::Value> },
}

impl Action {
    /// The permission this action requires.
    pub fn required_permission(&self) -> (Permissions, &'static str) {
        // returns a mask of required flags (any set bit must be granted) +
        // a human label for error messages
        let mut need = Permissions::default();
        let label = match self {
            Action::FlushCache => {
                need.cache_control = true;
                "cache_control"
            }
            Action::SetResolverMode { .. } | Action::ApplyProfile { .. } => {
                need.network_change = true;
                "network_change"
            }
            Action::Notify { .. } => {
                need.notify = true;
                "notify"
            }
            Action::RunTool { .. } => {
                // running tools may probe networks; treat as network change
                need.network_change = true;
                "network_change"
            }
        };
        (need, label)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub trigger: Trigger,
    pub action: Action,
    pub enabled: bool,
    /// Unix seconds of last successful fire (interval bookkeeping).
    #[serde(default)]
    pub last_fired: Option<u64>,
    /// For Daily: last "day stamp" (days since epoch) it fired.
    #[serde(default)]
    pub last_day: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {}

/// A rule the host must execute now.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FiredRule {
    pub rule_id: String,
    pub name: String,
    pub action: Action,
    pub fired_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AutomationState {
    pub rules: Vec<Rule>,
    pub permissions: Permissions,
}

pub struct AutomationEngine {
    state: AutomationState,
}

impl AutomationEngine {
    pub fn new(state: AutomationState) -> Self {
        Self { state }
    }

    pub fn permissions(&self) -> Permissions {
        self.state.permissions
    }

    pub fn set_permissions(&mut self, p: Permissions) {
        self.state.permissions = p;
    }

    pub fn rules(&self) -> &[Rule] {
        &self.state.rules
    }

    pub fn grant(&mut self, permission: &str, granted: bool) -> Result<(), AutomationError> {
        match permission {
            "network_change" => self.state.permissions.network_change = granted,
            "shield_change" => self.state.permissions.shield_change = granted,
            "cache_control" => self.state.permissions.cache_control = granted,
            "notify" => self.state.permissions.notify = granted,
            other => {
                return Err(AutomationError::Invalid(format!("unknown permission {other}")))
            }
        }
        Ok(())
    }

    pub fn create(&mut self, mut rule: Rule) -> Result<Rule, AutomationError> {
        if rule.name.trim().is_empty() {
            return Err(AutomationError::Invalid("empty name".into()));
        }
        match rule.trigger {
            Trigger::Interval { secs } if secs < 10 => {
                return Err(AutomationError::Invalid(
                    "interval must be >= 10 seconds".into(),
                ))
            }
            Trigger::Daily { hour, minute } if hour > 23 || minute > 59 => {
                return Err(AutomationError::Invalid("bad time".into()))
            }
            _ => {}
        }
        if rule.id.trim().is_empty() {
            rule.id = format!("rule-{}", now_secs() ^ (self.state.rules.len() as u64));
        }
        if self.state.rules.iter().any(|r| r.id == rule.id) {
            return Err(AutomationError::Invalid(format!("duplicate id {}", rule.id)));
        }
        self.state.rules.push(rule.clone());
        Ok(rule)
    }

    pub fn delete(&mut self, id: &str) -> Result<(), AutomationError> {
        let before = self.state.rules.len();
        self.state.rules.retain(|r| r.id != id);
        if self.state.rules.len() == before {
            return Err(AutomationError::NotFound(id.into()));
        }
        Ok(())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), AutomationError> {
        let r = self
            .state
            .rules
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| AutomationError::NotFound(id.into()))?;
        r.enabled = enabled;
        Ok(())
    }

    /// Check which rules are due at `now` and mark them fired. Rules whose
    /// required permission is not granted are returned in `denied` instead.
    pub fn tick(
        &mut self,
        now: u64,
    ) -> (Vec<FiredRule>, Vec<(String, String)>) {
        let mut fired = Vec::new();
        let mut denied = Vec::new();
        for rule in self.state.rules.iter_mut() {
            if !rule.enabled {
                continue;
            }
            let due = match &rule.trigger {
                Trigger::Interval { secs } => match rule.last_fired {
                    None => true,
                    Some(t) => now.saturating_sub(t) >= *secs,
                },
                Trigger::Daily { hour, minute } => {
                    let day = now / 86_400;
                    let secs_of_day = now % 86_400;
                    let target = u64::from(*hour) * 3600 + u64::from(*minute) * 60;
                    rule.last_day != Some(day) && secs_of_day >= target
                }
                Trigger::NetworkChange | Trigger::Manual => false,
            };
            if !due {
                continue;
            }
            let (need, label) = rule.action.required_permission();
            // ALL permissions the action requires must be granted.
            let granted = {
                let p = self.state.permissions;
                !(need.cache_control && !p.cache_control)
                    && !(need.network_change && !p.network_change)
                    && !(need.shield_change && !p.shield_change)
                    && !(need.notify && !p.notify)
            };
            if !granted {
                denied.push((rule.id.clone(), label.to_string()));
                // do not mark fired: it may run once the user grants permission
                continue;
            }
            rule.last_fired = Some(now);
            if matches!(rule.trigger, Trigger::Daily { .. }) {
                rule.last_day = Some(now / 86_400);
            }
            fired.push(FiredRule {
                rule_id: rule.id.clone(),
                name: rule.name.clone(),
                action: rule.action.clone(),
                fired_at: now,
            });
        }
        (fired, denied)
    }

    /// Event-driven trigger (network change): returns matching enabled rules
    /// subject to the same permission gate.
    pub fn on_network_change(&mut self, now: u64) -> (Vec<FiredRule>, Vec<(String, String)>) {
        let mut fired = Vec::new();
        let mut denied = Vec::new();
        for rule in self.state.rules.iter_mut() {
            if !rule.enabled || !matches!(rule.trigger, Trigger::NetworkChange) {
                continue;
            }
            let (need, label) = rule.action.required_permission();
            let granted = !(need.network_change && !self.state.permissions.network_change)
                && !(need.cache_control && !self.state.permissions.cache_control)
                && !(need.shield_change && !self.state.permissions.shield_change)
                && !(need.notify && !self.state.permissions.notify);
            if !granted {
                denied.push((rule.id.clone(), label.to_string()));
                continue;
            }
            rule.last_fired = Some(now);
            fired.push(FiredRule {
                rule_id: rule.id.clone(),
                name: rule.name.clone(),
                action: rule.action.clone(),
                fired_at: now,
            });
        }
        (fired, denied)
    }

    /// Manually fire one rule (API "run now").
    pub fn fire_manual(&mut self, id: &str, now: u64) -> Result<FiredRule, AutomationError> {
        let perms = self.state.permissions;
        let rule = self
            .state
            .rules
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| AutomationError::NotFound(id.into()))?;
        let (need, label) = rule.action.required_permission();
        let granted = !(need.network_change && !perms.network_change)
            && !(need.cache_control && !perms.cache_control)
            && !(need.shield_change && !perms.shield_change)
            && !(need.notify && !perms.notify);
        if !granted {
            return Err(AutomationError::PermissionDenied(label.to_string()));
        }
        rule.last_fired = Some(now);
        Ok(FiredRule {
            rule_id: rule.id.clone(),
            name: rule.name.clone(),
            action: rule.action.clone(),
            fired_at: now,
        })
    }

    pub fn export(&self) -> AutomationState {
        self.state.clone()
    }

    pub fn import(&mut self, state: AutomationState) -> Result<(), AutomationError> {
        for r in &state.rules {
            if r.name.trim().is_empty() {
                return Err(AutomationError::Invalid("rule with empty name".into()));
            }
        }
        self.state = state;
        Ok(())
    }
}

/// Convenience for tests/hosts: current unix seconds.
pub fn unix_now() -> u64 {
    now_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, trigger: Trigger, action: Action) -> Rule {
        Rule {
            id: id.into(),
            name: format!("rule {id}"),
            trigger,
            action,
            enabled: true,
            last_fired: None,
            last_day: None,
        }
    }

    #[test]
    fn interval_fires_when_due() {
        let mut e = AutomationEngine::new(AutomationState {
            permissions: Permissions {
                cache_control: true,
                ..Default::default()
            },
            ..Default::default()
        });
        e.create(rule(
            "a",
            Trigger::Interval { secs: 60 },
            Action::FlushCache,
        ))
        .unwrap();

        let (fired, denied) = e.tick(1_000);
        assert_eq!(fired.len(), 1, "first tick fires immediately");
        assert!(denied.is_empty());

        let (fired2, _) = e.tick(1_030);
        assert!(fired2.is_empty(), "30s later not due");

        let (fired3, _) = e.tick(1_061);
        assert_eq!(fired3.len(), 1, "61s later due again");
    }

    #[test]
    fn permission_gate_blocks_until_granted() {
        let mut e = AutomationEngine::new(AutomationState::default());
        e.create(rule(
            "net",
            Trigger::Interval { secs: 10 },
            Action::SetResolverMode { mode: "racing".into() },
        ))
        .unwrap();

        let (fired, denied) = e.tick(5_000);
        assert!(fired.is_empty());
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].1, "network_change");

        e.grant("network_change", true).unwrap();
        let (fired2, denied2) = e.tick(5_001);
        assert_eq!(fired2.len(), 1, "after grant it fires");
        assert!(denied2.is_empty());
    }

    #[test]
    fn daily_fires_once_per_day() {
        let mut e = AutomationEngine::new(AutomationState {
            permissions: Permissions { notify: true, ..Default::default() },
            ..Default::default()
        });
        e.create(rule(
            "d",
            Trigger::Daily { hour: 8, minute: 0 },
            Action::Notify { message: "morning".into() },
        ))
        .unwrap();

        // 08:30 day 100
        let t = 100 * 86_400 + 8 * 3600 + 1800;
        let (f, _) = e.tick(t);
        assert_eq!(f.len(), 1);
        // later same day
        let (f2, _) = e.tick(t + 3600);
        assert!(f2.is_empty(), "once per day only");
        // next day after target time
        let (f3, _) = e.tick(t + 86_400);
        assert_eq!(f3.len(), 1);
        // before target time next day
        let mut e2 = AutomationEngine::new(AutomationState {
            permissions: Permissions { notify: true, ..Default::default() },
            ..Default::default()
        });
        e2.create(rule(
            "d",
            Trigger::Daily { hour: 8, minute: 0 },
            Action::Notify { message: "x".into() },
        ))
        .unwrap();
        let before = 101 * 86_400 + 7 * 3600; // 07:00
        let (fb, _) = e2.tick(before);
        assert!(fb.is_empty(), "not yet at 07:00");
    }

    #[test]
    fn network_change_event_fires_matching_rules() {
        let mut e = AutomationEngine::new(AutomationState {
            permissions: Permissions { network_change: true, ..Default::default() },
            ..Default::default()
        });
        e.create(rule(
            "nc",
            Trigger::NetworkChange,
            Action::ApplyProfile { profile: "Work".into() },
        ))
        .unwrap();
        e.create(rule(
            "iv",
            Trigger::Interval { secs: 60 },
            Action::FlushCache,
        ))
        .unwrap();

        let (f, _) = e.on_network_change(9_999);
        assert_eq!(f.len(), 1, "only NetworkChange rules fire on the event");
        assert_eq!(f[0].rule_id, "nc");
    }

    #[test]
    fn manual_fire_respects_permissions() {
        let mut e = AutomationEngine::new(AutomationState::default());
        e.create(rule(
            "m",
            Trigger::Manual,
            Action::SetResolverMode { mode: "adaptive".into() },
        ))
        .unwrap();
        assert!(matches!(
            e.fire_manual("m", 1),
            Err(AutomationError::PermissionDenied(_))
        ));
        e.grant("network_change", true).unwrap();
        assert!(e.fire_manual("m", 1).is_ok());
        assert!(matches!(
            e.fire_manual("missing", 1),
            Err(AutomationError::NotFound(_))
        ));
    }

    #[test]
    fn interval_validation() {
        let mut e = AutomationEngine::new(AutomationState::default());
        let err = e.create(rule(
            "bad",
            Trigger::Interval { secs: 2 },
            Action::FlushCache,
        ));
        assert!(matches!(err, Err(AutomationError::Invalid(_))));
    }

    #[test]
    fn export_import_roundtrip() {
        let mut e = AutomationEngine::new(AutomationState::default());
        e.create(rule(
            "x",
            Trigger::Manual,
            Action::Notify { message: "hi".into() },
        ))
        .unwrap();
        e.grant("notify", true).unwrap();
        let blob = serde_json::to_string(&e.export()).unwrap();
        let back: AutomationState = serde_json::from_str(&blob).unwrap();
        let mut e2 = AutomationEngine::new(AutomationState::default());
        e2.import(back).unwrap();
        assert_eq!(e2.rules().len(), 1);
        assert!(e2.permissions().notify);
    }

    #[test]
    fn disabled_rules_never_fire() {
        let mut e = AutomationEngine::new(AutomationState {
            permissions: Permissions { cache_control: true, ..Default::default() },
            ..Default::default()
        });
        let mut r = rule(
            "off",
            Trigger::Interval { secs: 10 },
            Action::FlushCache,
        );
        r.enabled = false;
        e.create(r).unwrap();
        let (f, _) = e.tick(10_000);
        assert!(f.is_empty());
    }
}
