mod config;
mod model;
mod source;
mod tui;

use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::Serialize;
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};

use crate::{
    config::Config,
    model::{Process, Tracker},
    source::Source,
};

#[derive(Debug, Parser)]
#[command(version, about = "Linux süreçlerinin TCP ve UDP trafiğini izle")]
struct Args {
    /// Her örneği ayrı bir JSON satırı olarak yaz.
    #[arg(long)]
    json: bool,

    /// Bir ölçüm aralığı tamamlandığında tek JSON örneği yaz ve çık.
    #[arg(long, requires = "json", conflicts_with = "samples")]
    once: bool,

    /// Yazılacak JSON örneği sayısı.
    #[arg(long, requires = "json", value_parser = clap::value_parser!(u64).range(1..))]
    samples: Option<u64>,

    /// Örnekleme aralığı (milisaniye).
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..=60_000))]
    interval_ms: u64,

    /// Çekirdek yerine örnek sayaçları kullan.
    #[arg(long)]
    demo: bool,

    /// Belirtilen TOML yapılandırmasını oku.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Mevcut cgroup v2 dizinine geçişe izin veren egress iskeletini bağla.
    #[arg(long, conflicts_with = "demo")]
    attach_cgroup: Option<PathBuf>,
}

#[derive(Serialize)]
struct Snapshot {
    source: &'static str,
    elapsed_ms: u128,
    interval_ms: u128,
    processes: Vec<Process>,
}

struct Monitor {
    source: Source,
    config: Config,
    tracker: Tracker,
    start: Instant,
    previous: Duration,
}

impl Monitor {
    fn new(mut source: Source, config: Config) -> Result<Self> {
        let mut tracker = Tracker::default();
        let start = Instant::now();
        let baseline = source.counters(Duration::ZERO)?;
        tracker.update(Duration::ZERO, baseline);
        Ok(Self {
            source,
            config,
            tracker,
            start,
            previous: Duration::ZERO,
        })
    }

    fn sample(&mut self) -> Result<Snapshot> {
        let elapsed = self.start.elapsed();
        let counters = self.source.counters(elapsed)?;
        let interval = elapsed.saturating_sub(self.previous);
        self.previous = elapsed;
        let mut processes = self.tracker.update(elapsed, counters);
        self.tracker
            .prune_expired(|key| self.source.can_forget(key));
        if !processes.is_empty() {
            let running = if self.config.has_priorities() {
                self.source.running_names()?
            } else {
                Vec::new()
            };
            let policy = self.config.policy(&running);
            for process in &mut processes {
                process.planned_egress_bytes_per_sec = policy.egress(&process.comm);
            }
        }
        Ok(Snapshot {
            source: self.source.name(),
            elapsed_ms: elapsed.as_millis(),
            interval_ms: interval.as_millis(),
            processes,
        })
    }
}

fn config_path() -> Option<PathBuf> {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|dir| dir.join("trafikci/config.toml"))
}

fn read_config(explicit: Option<&Path>) -> Result<Config> {
    let default = config_path();
    let Some(path) = explicit.or(default.as_deref()) else {
        return Ok(Config::default());
    };
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if explicit.is_none() && err.kind() == io::ErrorKind::NotFound => {
            return Ok(Config::default());
        }
        Err(err) => return Err(err).with_context(|| format!("{} okunamadı", path.display())),
    };
    toml::from_str(&text).with_context(|| {
        format!(
            "{} geçerli bir trafikci yapılandırması değil",
            path.display()
        )
    })
}

fn write_json(out: &mut impl Write, mut snapshot: Snapshot) -> Result<()> {
    snapshot.processes.sort_unstable_by_key(|row| row.key);
    let mut body = serde_json::to_vec(&snapshot)?;
    body.push(b'\n');
    out.write_all(&body)?;
    out.flush()?;
    Ok(())
}

fn json_loop(
    monitor: &mut Monitor,
    interval: Duration,
    limit: Option<u64>,
    stopped: &AtomicBool,
) -> Result<()> {
    let mut out = io::stdout().lock();
    let mut count = 0;
    let mut next = Instant::now() + interval;
    while !stopped.load(Ordering::Relaxed) {
        let delay = next.saturating_duration_since(Instant::now());
        if !delay.is_zero() {
            thread::sleep(delay.min(Duration::from_millis(100)));
            continue;
        }
        let snapshot = monitor.sample()?;
        if let Err(error) = write_json(&mut out, snapshot) {
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|io| io.kind() == io::ErrorKind::BrokenPipe)
            {
                break;
            }
            return Err(error);
        }
        count += 1;
        if limit == Some(count) {
            break;
        }
        next = schedule_next(next, interval);
    }
    Ok(())
}

fn schedule_next(previous: Instant, interval: Duration) -> Instant {
    let now = Instant::now();
    let next = previous + interval;
    if next <= now { now + interval } else { next }
}

fn run(args: Args) -> Result<()> {
    if !args.json {
        ensure!(
            io::stdin().is_terminal() && io::stdout().is_terminal(),
            "TUI için terminal gerekir. Satır çıktısı için --json kullanın"
        );
    } else {
        env_logger::init();
    }
    let config = read_config(args.config.as_deref())?;
    let stopped = Arc::new(AtomicBool::new(false));
    flag::register(SIGINT, Arc::clone(&stopped))?;
    flag::register(SIGTERM, Arc::clone(&stopped))?;

    let interval = Duration::from_millis(args.interval_ms);
    let source = Source::open(args.demo, args.attach_cgroup.as_deref())?;
    let mut monitor = Monitor::new(source, config)?;
    if args.json {
        json_loop(
            &mut monitor,
            interval,
            if args.once { Some(1) } else { args.samples },
            &stopped,
        )
    } else {
        tui::run(&mut monitor, interval, &stopped)
    }
}

fn main() -> Result<()> {
    run(Args::parse())
}
