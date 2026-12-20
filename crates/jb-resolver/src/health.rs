//! Resolver health tracking: EWMA latency, success rate, availability.

use serde::Serialize;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct HealthSnapshot {
    pub id: String,
    pub latency_ewma_ms: f64,
    pub success_rate: f64,
    pub consecutive_failures: u32,
    pub available: bool,
    pub samples: u64,
    pub last_success_ago_ms: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HealthState {
    pub latency_ewma_ms: f64,
    pub success_ewma: f64,
    pub consecutive_failures: u32,
    pub samples: u64,
    pub last_success: Option<Instant>,
    pub last_error: Option<String>,
    /// Below this success rate the resolver is considered unavailable.
    pub availability_threshold: f64,
}

impl Default for HealthState {
    fn default() -> Self {
        Self {
            latency_ewma_ms: 0.0,
            // neutral until first sample
            success_ewma: 1.0,
            consecutive_failures: 0,
            samples: 0,
            last_success: None,
            last_error: None,
            availability_threshold: 0.3,
        }
    }
}

impl HealthState {
    const ALPHA: f64 = 0.25;

    pub fn record_success(&mut self, latency_ms: f64) {
        if self.samples == 0 {
            self.latency_ewma_ms = latency_ms;
            self.success_ewma = 1.0;
        } else {
            self.latency_ewma_ms = Self::ALPHA * latency_ms + (1.0 - Self::ALPHA) * self.latency_ewma_ms;
            self.success_ewma = Self::ALPHA * 1.0 + (1.0 - Self::ALPHA) * self.success_ewma;
        }
        self.samples += 1;
        self.consecutive_failures = 0;
        self.last_success = Some(Instant::now());
        self.last_error = None;
    }

    pub fn record_failure(&mut self, error: &str) {
        if self.samples == 0 {
            self.success_ewma = 0.0;
        } else {
            self.success_ewma = Self::ALPHA * 0.0 + (1.0 - Self::ALPHA) * self.success_ewma;
        }
        self.samples += 1;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_error = Some(error.to_string());
    }

    pub fn available(&self) -> bool {
        self.samples == 0
            || (self.success_ewma >= self.availability_threshold
                && self.consecutive_failures < 3)
    }

    /// Lower is better: latency scaled by inverse success rate.
    pub fn score(&self) -> f64 {
        if !self.available() {
            return f64::MAX;
        }
        let lat = if self.latency_ewma_ms <= 0.0 {
            1.0
        } else {
            self.latency_ewma_ms
        };
        lat / self.success_ewma.max(0.05)
    }

    pub fn snapshot(&self, id: &str) -> HealthSnapshot {
        HealthSnapshot {
            id: id.to_string(),
            latency_ewma_ms: self.latency_ewma_ms,
            success_rate: self.success_ewma,
            consecutive_failures: self.consecutive_failures,
            available: self.available(),
            samples: self.samples,
            last_success_ago_ms: self
                .last_success
                .map(|t| t.elapsed().as_millis() as u64),
            last_error: self.last_error.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ewma_updates() {
        let mut h = HealthState::default();
        h.record_success(100.0);
        assert_eq!(h.latency_ewma_ms, 100.0);
        h.record_success(200.0);
        // 0.25*200 + 0.75*100 = 125
        assert!((h.latency_ewma_ms - 125.0).abs() < 1e-9);
        assert!(h.available());
        assert!(h.score() > 0.0);
    }

    #[test]
    fn failures_reduce_availability() {
        let mut h = HealthState::default();
        for _ in 0..5 {
            h.record_success(50.0);
        }
        for i in 0..3 {
            h.record_failure("timeout");
            if i < 2 {
                assert!(h.available(), "still available at {} failures", i + 1);
            }
        }
        assert!(!h.available());
        assert_eq!(h.score(), f64::MAX);
        assert!(h.snapshot("x").last_error.is_some());
    }

    #[test]
    fn healthier_wins_score() {
        let mut fast = HealthState::default();
        fast.record_success(20.0);
        let mut slow = HealthState::default();
        slow.record_success(200.0);
        assert!(fast.score() < slow.score());
    }
}
