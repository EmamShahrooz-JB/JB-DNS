//! Security profiles — named presets over the shield settings.

use crate::{BlockCategory, ShieldSettings};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ShieldProfile {
    pub name: String,
    pub description: String,
    pub categories: Vec<BlockCategory>,
    pub rebinding_protection: bool,
    pub dnssec_validation: bool,
}

impl ShieldProfile {
    pub fn from_settings(s: &ShieldSettings) -> Self {
        let name = if s.family_profile.is_empty() || s.family_profile == "off" {
            if s.block_malware && s.block_phishing && s.block_trackers && s.block_ads {
                "strict".to_string()
            } else if s.enabled_categories().is_empty() {
                "disabled".to_string()
            } else {
                "standard".to_string()
            }
        } else {
            format!("family:{}", s.family_profile)
        };
        let description = match name.as_str() {
            "strict" => "Malware, phishing, tracker and ad blocking".into(),
            "disabled" => "No blocking categories enabled".into(),
            "standard" => "Selected blocking categories".into(),
            f => format!("Family filtering profile '{f}'"),
        };
        Self {
            name,
            description,
            categories: s.enabled_categories(),
            rebinding_protection: s.rebinding_protection,
            dnssec_validation: s.dnssec_validation,
        }
    }

    /// Preset: gaming — minimal blocking, keep latency low.
    pub fn gaming() -> ShieldSettings {
        ShieldSettings {
            enabled: true,
            block_malware: true,
            block_phishing: true,
            block_trackers: false,
            block_ads: false,
            family_profile: String::new(),
            rebinding_protection: true,
            dnssec_validation: false,
            sinkhole_mode: "nxdomain".into(),
            sinkhole_ip: String::new(),
        }
    }

    /// Preset: privacy — everything blocked, rebinding + DNSSEC on.
    pub fn privacy() -> ShieldSettings {
        ShieldSettings {
            enabled: true,
            block_malware: true,
            block_phishing: true,
            block_trackers: true,
            block_ads: true,
            family_profile: String::new(),
            rebinding_protection: true,
            dnssec_validation: true,
            sinkhole_mode: "nxdomain".into(),
            sinkhole_ip: String::new(),
        }
    }

    /// Preset: security — threat blocking + rebinding + DNSSEC.
    pub fn security() -> ShieldSettings {
        ShieldSettings {
            enabled: true,
            block_malware: true,
            block_phishing: true,
            block_trackers: false,
            block_ads: false,
            family_profile: String::new(),
            rebinding_protection: true,
            dnssec_validation: true,
            sinkhole_mode: "nxdomain".into(),
            sinkhole_ip: String::new(),
        }
    }

    /// Preset: family — ads/trackers + family category.
    pub fn family(profile: &str) -> ShieldSettings {
        ShieldSettings {
            enabled: true,
            block_malware: true,
            block_phishing: true,
            block_trackers: true,
            block_ads: true,
            family_profile: profile.to_string(),
            rebinding_protection: true,
            dnssec_validation: false,
            sinkhole_mode: "nxdomain".into(),
            sinkhole_ip: String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_produce_expected_profiles() {
        let p = ShieldProfile::from_settings(&ShieldProfile::privacy());
        assert_eq!(p.name, "strict");
        assert!(p.categories.contains(&BlockCategory::Ads));
        assert!(p.dnssec_validation);

        let p = ShieldProfile::from_settings(&ShieldProfile::family("kids"));
        assert_eq!(p.name, "family:kids");
        assert!(p.categories.contains(&BlockCategory::Family));

        let off = ShieldSettings::default();
        let p = ShieldProfile::from_settings(&off);
        assert_eq!(p.name, "disabled");
    }

    #[test]
    fn gaming_profile_is_light() {
        let s = ShieldProfile::gaming();
        assert!(!s.block_ads);
        assert!(!s.block_trackers);
        assert!(s.block_malware);
        let p = ShieldProfile::from_settings(&s);
        assert_eq!(p.name, "standard");
    }
}
