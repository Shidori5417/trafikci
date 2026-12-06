use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, VecDeque},
    time::Duration,
};

use serde::Serialize;
use trafikci_common::{ProcessKey, Traffic};

const IDLE_AGE: Duration = Duration::from_secs(30);
const MAX_MISSED_SAMPLES: u64 = 3;
const COMM_MAX_BYTES: usize = 15;
pub const HISTORY_LEN: usize = 60;

pub type Counters = HashMap<ProcessKey, Traffic>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rates {
    pub rx: u64,
    pub tx: u64,
}

#[derive(Debug, Serialize)]
pub struct Process {
    #[serde(flatten)]
    pub key: ProcessKey,
    pub comm: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub planned_egress_bytes_per_sec: Option<u64>,
}

struct Sample {
    counters: Traffic,
    sampled_at: Duration,
    sample_number: u64,
    last_change: Duration,
    history: VecDeque<Rates>,
}

#[derive(Default)]
pub struct Tracker {
    sample_number: u64,
    sampled_at: Option<Duration>,
    previous: HashMap<ProcessKey, Sample>,
    expired: HashSet<ProcessKey>,
}

impl Tracker {
    pub fn update(&mut self, now: Duration, counters: Counters) -> Vec<Process> {
        self.sample_number += 1;
        let previous_sample_at = self.sampled_at.replace(now);

        let mut rows = Vec::new();
        for (key, counters) in counters {
            let entry = self.previous.entry(key).or_insert_with(|| {
                let (counters, sampled_at) = match (previous_sample_at, self.expired.remove(&key)) {
                    (Some(sampled_at), false) => (Traffic::default(), sampled_at),
                    _ => (counters, now),
                };
                Sample {
                    counters,
                    sampled_at,
                    sample_number: self.sample_number,
                    last_change: now,
                    history: VecDeque::new(),
                }
            });
            let elapsed = now.saturating_sub(entry.sampled_at);
            let rates = Rates {
                rx: rate(counters.rx_bytes, entry.counters.rx_bytes, elapsed),
                tx: rate(counters.tx_bytes, entry.counters.tx_bytes, elapsed),
            };

            if counters.last_seen_ns != entry.counters.last_seen_ns
                || counters.rx_bytes != entry.counters.rx_bytes
                || counters.tx_bytes != entry.counters.tx_bytes
            {
                entry.last_change = now;
            }
            entry.counters = counters;
            entry.sampled_at = now;
            entry.sample_number = self.sample_number;
            if entry.history.len() == HISTORY_LEN {
                entry.history.pop_front();
            }
            entry.history.push_back(rates);

            if now.saturating_sub(entry.last_change) <= IDLE_AGE {
                rows.push(Process {
                    key,
                    comm: comm_name(&counters.comm).into_owned(),
                    rx_bytes: counters.rx_bytes,
                    tx_bytes: counters.tx_bytes,
                    rx_bytes_per_sec: rates.rx,
                    tx_bytes_per_sec: rates.tx,
                    planned_egress_bytes_per_sec: None,
                });
            }
        }
        // An LRU map scan can skip keys. Keep their baselines across short gaps.
        self.previous.retain(|key, entry| {
            let keep = self.sample_number - entry.sample_number <= MAX_MISSED_SAMPLES;
            if !keep {
                // Remember the key so its old total never counts as first-interval traffic.
                self.expired.insert(*key);
            }
            keep
        });
        rows
    }

    pub fn history(&self, key: ProcessKey) -> Option<&VecDeque<Rates>> {
        self.previous.get(&key).map(|entry| &entry.history)
    }
}

pub(crate) fn comm_name(bytes: &[u8]) -> Cow<'_, str> {
    let bytes = &bytes[..bytes.len().min(COMM_MAX_BYTES)];
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    let name = String::from_utf8_lossy(&bytes[..end]);
    if name.chars().any(char::is_control) {
        Cow::Owned(
            name.chars()
                .map(|c| if c.is_control() { '�' } else { c })
                .collect(),
        )
    } else {
        name
    }
}

fn rate(current: u64, previous: u64, elapsed: Duration) -> u64 {
    if elapsed.is_zero() {
        return 0;
    }
    let bytes = u128::from(current.saturating_sub(previous));
    let per_second = bytes * 1_000_000_000 / elapsed.as_nanos();
    u64::try_from(per_second).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sort {
    #[default]
    Download,
    Upload,
    Total,
}

impl Sort {
    pub fn next(self) -> Self {
        match self {
            Self::Download => Self::Upload,
            Self::Upload => Self::Total,
            Self::Total => Self::Download,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Download => "İndirme",
            Self::Upload => "Yükleme",
            Self::Total => "Toplam",
        }
    }

    fn value(self, row: &Process) -> u128 {
        match self {
            Self::Download => row.rx_bytes_per_sec.into(),
            Self::Upload => row.tx_bytes_per_sec.into(),
            Self::Total => u128::from(row.rx_bytes) + u128::from(row.tx_bytes),
        }
    }
}

pub fn visible(rows: &[Process], filter: &str, sort: Sort) -> Vec<usize> {
    let filter = filter.to_lowercase();
    let mut indices: Vec<_> = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            filter.is_empty()
                || row.comm.to_lowercase().contains(&filter)
                || row.key.pid.to_string().contains(&filter)
                || row.key.cgroup_id.to_string().contains(&filter)
        })
        .map(|(index, _)| index)
        .collect();
    indices.sort_unstable_by(|&left, &right| {
        let (left, right) = (&rows[left], &rows[right]);
        sort.value(right)
            .cmp(&sort.value(left))
            .then_with(|| left.key.pid.cmp(&right.key.pid))
            .then_with(|| left.key.cmp(&right.key))
    });
    indices
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(pid: u32, start: u64, bytes: u64) -> (ProcessKey, Traffic) {
        (
            ProcessKey {
                pid,
                start_boottime_ns: start,
                ..Default::default()
            },
            Traffic {
                rx_bytes: bytes,
                comm: *b"Discord\0\0\0\0\0\0\0\0\0",
                ..Default::default()
            },
        )
    }

    #[test]
    fn first_sample_is_baseline_and_rates_use_elapsed_time() {
        let mut tracker = Tracker::default();
        let rows = tracker.update(Duration::ZERO, HashMap::from([sample(10, 1, 100)]));
        assert_eq!(rows[0].rx_bytes_per_sec, 0);
        let rows = tracker.update(
            Duration::from_millis(500),
            HashMap::from([sample(10, 1, 200)]),
        );
        assert_eq!(rows[0].rx_bytes_per_sec, 200);
        assert_eq!(tracker.history(rows[0].key).unwrap().len(), 2);
    }

    #[test]
    fn first_key_after_an_empty_sample_uses_zero_for_both_counters() {
        let mut tracker = Tracker::default();
        tracker.update(Duration::from_secs(1), HashMap::new());
        let (key, mut counters) = sample(10, 1, 100);
        counters.tx_bytes = 30;
        let rows = tracker.update(
            Duration::from_millis(1500),
            HashMap::from([(key, counters)]),
        );
        assert_eq!(rows[0].rx_bytes_per_sec, 200);
        assert_eq!(rows[0].tx_bytes_per_sec, 60);
        assert_eq!(
            tracker.history(key).unwrap().back(),
            Some(&Rates { rx: 200, tx: 60 })
        );
    }

    #[test]
    fn resets_and_pid_reuse_do_not_subtract_an_unrelated_counter() {
        let mut tracker = Tracker::default();
        tracker.update(Duration::ZERO, HashMap::from([sample(10, 1, 100)]));
        let rows = tracker.update(Duration::from_secs(1), HashMap::from([sample(10, 1, 20)]));
        assert_eq!(rows[0].rx_bytes_per_sec, 0);
        let rows = tracker.update(Duration::from_secs(2), HashMap::from([sample(10, 2, 40)]));
        assert_eq!(rows[0].rx_bytes_per_sec, 40);
        assert_eq!(tracker.history(sample(10, 1, 0).0).unwrap().len(), 2);
        assert_eq!(tracker.history(rows[0].key).unwrap().len(), 1);
    }

    #[test]
    fn returning_key_uses_its_last_read_across_three_missed_samples() {
        let mut tracker = Tracker::default();
        tracker.update(Duration::ZERO, HashMap::from([sample(10, 1, 100)]));
        for second in 1..=3 {
            assert!(
                tracker
                    .update(Duration::from_secs(second), HashMap::new())
                    .is_empty()
            );
        }
        let rows = tracker.update(Duration::from_secs(4), HashMap::from([sample(10, 1, 180)]));
        assert_eq!(rows[0].rx_bytes_per_sec, 20);
        assert_eq!(tracker.history(rows[0].key).unwrap().len(), 2);
    }

    #[test]
    fn returning_key_after_four_misses_gets_a_new_baseline() {
        let mut tracker = Tracker::default();
        let initial = sample(10, 1, 100);
        tracker.update(Duration::ZERO, HashMap::from([initial]));
        for second in 1..=4 {
            tracker.update(Duration::from_secs(second), HashMap::new());
        }
        assert!(tracker.history(initial.0).is_none());
        let rows = tracker.update(Duration::from_secs(5), HashMap::from([sample(10, 1, 180)]));
        assert_eq!(rows[0].rx_bytes_per_sec, 0);
        assert_eq!(tracker.history(rows[0].key).unwrap().len(), 1);
    }

    #[test]
    fn idle_process_hides_and_reappears_on_activity() {
        let mut tracker = Tracker::default();
        tracker.update(Duration::ZERO, HashMap::from([sample(10, 1, 100)]));
        let rows = tracker.update(Duration::from_secs(31), HashMap::from([sample(10, 1, 100)]));
        assert!(rows.is_empty());
        let rows = tracker.update(Duration::from_secs(32), HashMap::from([sample(10, 1, 120)]));
        assert_eq!(rows[0].rx_bytes_per_sec, 20);
    }

    #[test]
    fn filter_and_sort_are_deterministic() {
        let mut tracker = Tracker::default();
        let rows = tracker.update(
            Duration::ZERO,
            HashMap::from([sample(20, 1, 100), sample(10, 2, 40)]),
        );
        let pids = |filter, sort| {
            visible(&rows, filter, sort)
                .into_iter()
                .map(|i| rows[i].key.pid)
                .collect::<Vec<_>>()
        };
        assert_eq!(pids("disCORD", Sort::Total), [20, 10]);
        assert_eq!(pids("", Sort::Download), [10, 20]);
        assert_eq!(pids("20", Sort::Upload), [20]);
    }
}
