use std::{collections::BTreeMap, num::NonZeroU64};

use serde::Deserialize;

use crate::model::comm_name;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    limits: BTreeMap<String, Limit>,
    priority: Vec<Priority>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    egress_bytes_per_sec: NonZeroU64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Priority {
    comm: String,
    other_egress_bytes_per_sec: NonZeroU64,
}

pub struct Policy<'a> {
    config: &'a Config,
    active: Vec<&'a Priority>,
}

impl Config {
    pub fn has_priorities(&self) -> bool {
        !self.priority.is_empty()
    }

    pub fn policy(&self, running: &[String]) -> Policy<'_> {
        let active = self
            .priority
            .iter()
            .filter(|rule| {
                let name = comm_name(rule.comm.as_bytes());
                running.iter().any(|comm| comm.eq_ignore_ascii_case(&name))
            })
            .collect();
        Policy {
            config: self,
            active,
        }
    }
}

impl Policy<'_> {
    pub fn egress(&self, comm: &str) -> Option<u64> {
        let explicit = self
            .config
            .limits
            .iter()
            .filter(|(name, _)| comm_name(name.as_bytes()).eq_ignore_ascii_case(comm))
            .map(|(_, limit)| limit.egress_bytes_per_sec.get());
        let is_priority = self
            .active
            .iter()
            .any(|rule| comm_name(rule.comm.as_bytes()).eq_ignore_ascii_case(comm));
        let background = self
            .active
            .iter()
            .filter(|_| !is_priority)
            .map(|rule| rule.other_egress_bytes_per_sec.get());
        explicit.chain(background).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_limit_and_priority_rule_combine() {
        let config: Config =
            toml::from_str(include_str!("../../../docs/config.example.toml")).unwrap();
        let policy = config.policy(&[]);
        assert_eq!(policy.egress("Steam"), Some(1_000_000));
        assert_eq!(policy.egress("curl"), None);
        let policy = config.policy(&["discord".into()]);
        assert_eq!(policy.egress("Discord"), None);
        assert_eq!(policy.egress("steam"), Some(250_000));
        assert_eq!(policy.egress("curl"), Some(250_000));
    }

    #[test]
    fn simultaneous_priorities_exempt_each_other_from_background_limits() {
        let config: Config = toml::from_str(
            r#"
            [limits.Discord]
            egress_bytes_per_sec = 70
            [[priority]]
            comm = "Discord"
            other_egress_bytes_per_sec = 50
            [[priority]]
            comm = "Mumble"
            other_egress_bytes_per_sec = 100
        "#,
        )
        .unwrap();
        let policy = config.policy(&["Discord".into(), "Mumble".into()]);
        assert_eq!(policy.egress("Discord"), Some(70));
        assert_eq!(policy.egress("Mumble"), None);
        assert_eq!(policy.egress("curl"), Some(50));
    }

    #[test]
    fn long_config_names_match_the_truncated_comm() {
        let config: Config = toml::from_str(
            r#"
            [limits.chromium-browser]
            egress_bytes_per_sec = 70
            [[priority]]
            comm = "CHROMIUM-BROWSER"
            other_egress_bytes_per_sec = 50
        "#,
        )
        .unwrap();
        let policy = config.policy(&["chromium-browse".into()]);
        assert_eq!(policy.egress("chromium-browse"), Some(70));
        assert_eq!(policy.egress("curl"), Some(50));
    }

    #[test]
    fn config_names_match_comm_when_the_cut_splits_a_utf8_character() {
        let config: Config = toml::from_str(
            r#"
            [limits."12345678901234ş-app"]
            egress_bytes_per_sec = 70
            [[priority]]
            comm = "12345678901234ş-app"
            other_egress_bytes_per_sec = 50
        "#,
        )
        .unwrap();
        let policy = config.policy(&["12345678901234�".into()]);
        assert_eq!(policy.egress("12345678901234�"), Some(70));
        assert_eq!(policy.egress("curl"), Some(50));
    }

    #[test]
    fn rejects_zero_and_misspelled_fields() {
        assert!(toml::from_str::<Config>("[limits.curl]\negress_bytes_per_sec = 0").is_err());
        assert!(toml::from_str::<Config>("priorities = []").is_err());
    }
}
