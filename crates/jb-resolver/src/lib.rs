//! Smart resolver engine.
//!
//! * **Health monitoring** via real DNS probes (not synthetic pings),
//! * **EWMA latency & success-rate** per resolver,
//! * **Racing**: top-N candidates queried concurrently, first *valid*
//!   answer wins,
//! * **Automatic failover** through the ranked list,
//! * **Adaptive / Manual / Racing** selection modes,
//! * **Directory data model** — providers loaded from verified JSON.

pub mod directory;
pub mod engine;
pub mod health;

pub use directory::{load_directory, ResolverInfo};
pub use engine::{EngineStats, ResolveOutcome, ResolverEngine, SelectionMode};
pub use health::{HealthSnapshot, HealthState};
