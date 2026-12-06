mod kernel;

use std::{fs, path::Path, time::Duration};

use anyhow::{Context, Result};
use trafikci_common::{ProcessKey, Traffic};

use crate::model::{Counters, comm_name};

pub enum Source {
    Kernel(Box<kernel::Kernel>),
    Demo,
}

impl Source {
    pub fn open(demo: bool, cgroup: Option<&Path>) -> Result<Self> {
        if demo {
            return Ok(Self::Demo);
        }
        Ok(Self::Kernel(Box::new(kernel::Kernel::open(cgroup)?)))
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Kernel(_) => "ebpf",
            Self::Demo => "demo",
        }
    }

    pub fn counters(&mut self, elapsed: Duration) -> Result<Counters> {
        match self {
            Self::Kernel(kernel) => kernel.counters(),
            Self::Demo => Ok(demo(elapsed)),
        }
    }

    pub fn can_forget(&self, key: &ProcessKey) -> bool {
        match self {
            Self::Kernel(kernel) => kernel.can_forget(key),
            Self::Demo => false,
        }
    }

    pub fn running_names(&self) -> Result<Vec<String>> {
        if matches!(self, Self::Demo) {
            return Ok(vec!["Firefox".into(), "Discord".into(), "steam".into()]);
        }
        let mut names = Vec::new();
        for entry in fs::read_dir("/proc").context("/proc okunamadı")?.flatten() {
            if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
                continue;
            }
            // Processes can exit during the scan, and some proc entries may be hidden.
            if let Ok(mut comm) = fs::read(entry.path().join("comm")) {
                if comm.last() == Some(&b'\n') {
                    comm.pop();
                }
                names.push(comm_name(&comm).into_owned());
            }
        }
        Ok(names)
    }
}

fn demo(elapsed: Duration) -> Counters {
    const ROWS: [(u32, u64, &[u8], u64, u64); 3] = [
        (4120, 51, b"Firefox", 382_000, 36_000),
        (5811, 52, b"Discord", 12_000, 20_000),
        (7223, 53, b"steam", 121_000, 1_500),
    ];
    let ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
    let seconds = ms / 1000;
    let cycle = seconds / 10;
    let step = seconds % 10;
    // Rates ramp up for five seconds and down for five. Integrate whole
    // cycles and partial seconds so the cumulative counter never falls.
    let factor = (0..step).map(demo_weight).sum::<u64>();
    let weighted_ms = cycle
        .saturating_mul(35_000)
        .saturating_add(factor * 1000 + demo_weight(step) * (ms % 1000));
    ROWS.into_iter()
        .map(|(pid, cgroup_id, name, rx, tx)| {
            let mut comm = [0; 16];
            comm[..name.len()].copy_from_slice(name);
            (
                ProcessKey {
                    pid,
                    cgroup_id,
                    start_boottime_ns: 1,
                    reserved: 0,
                },
                Traffic {
                    comm,
                    rx_bytes: weighted_ms.saturating_mul(rx) / 3000,
                    tx_bytes: weighted_ms.saturating_mul(tx) / 3000,
                    last_seen_ns: ms.saturating_mul(1_000_000),
                },
            )
        })
        .collect()
}

fn demo_weight(step: u64) -> u64 {
    1 + step.min(10 - step)
}
