use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use serde::Serialize;
use trafikci_common::{ProcessKey, Traffic};

const IDLE_AGE: Duration = Duration::from_secs(30);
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
    last_change: Duration,
    history: VecDeque<Rates>,
}

#[derive(Default)]
pub struct Tracker {
    sampled_at: Option<Duration>,
    previous: HashMap<ProcessKey, Sample>,
}

impl Tracker {
    pub fn update(&mut self, now: Duration, counters: Counters) -> Vec<Process> {
        let elapsed = self.sampled_at.map(|previous| now.saturating_sub(previous));
        self.sampled_at = Some(now);

        let mut next = HashMap::with_capacity(counters.len());
        let mut rows = Vec::new();
        for (key, counters) in counters {
            let mut entry = self.previous.remove(&key).unwrap_or(Sample {
                counters: Traffic::default(),
                last_change: now,
                history: VecDeque::new(),
            });
            let rates = elapsed.map_or(Rates::default(), |elapsed| Rates {
                rx: rate(counters.rx_bytes, entry.counters.rx_bytes, elapsed),
                tx: rate(counters.tx_bytes, entry.counters.tx_bytes, elapsed),
            });

            if counters.last_seen_ns != entry.counters.last_seen_ns
                || counters.rx_bytes != entry.counters.rx_bytes
                || counters.tx_bytes != entry.counters.tx_bytes
            {
                entry.last_change = now;
            }
            entry.counters = counters;
            if entry.history.len() == HISTORY_LEN {
                entry.history.pop_front();
            }
            entry.history.push_back(rates);

            if now.saturating_sub(entry.last_change) <= IDLE_AGE {
                let end = counters.comm.iter().position(|&b| b == 0).unwrap_or(16);
                let comm = String::from_utf8_lossy(&counters.comm[..end])
                    .chars()
                    .map(|c| if c.is_control() { '�' } else { c })
                    .collect();
                rows.push(Process {
                    key,
                    comm,
                    rx_bytes: counters.rx_bytes,
                    tx_bytes: counters.tx_bytes,
                    rx_bytes_per_sec: rates.rx,
                    tx_bytes_per_sec: rates.tx,
                    planned_egress_bytes_per_sec: None,
                });
            }
            next.insert(key, entry);
        }
        self.previous = next;
        rows
    }

    pub fn history(&self, key: ProcessKey) -> Option<&VecDeque<Rates>> {
        self.previous.get(&key).map(|entry| &entry.history)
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
    fn resets_and_pid_reuse_do_not_subtract_an_unrelated_counter() {
        let mut tracker = Tracker::default();
        tracker.update(Duration::ZERO, HashMap::from([sample(10, 1, 100)]));
        let rows = tracker.update(Duration::from_secs(1), HashMap::from([sample(10, 1, 20)]));
        assert_eq!(rows[0].rx_bytes_per_sec, 0);
        let rows = tracker.update(Duration::from_secs(2), HashMap::from([sample(10, 2, 40)]));
        assert_eq!(rows[0].rx_bytes_per_sec, 40);
        assert!(tracker.history(sample(10, 1, 0).0).is_none());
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
