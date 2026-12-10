use std::{
    fs::{self, File},
    io,
    mem::MaybeUninit,
    os::fd::AsRawFd,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use aya::{
    Btf, Ebpf, EbpfLoader, include_bytes_aligned,
    maps::{MapData, MapError, PerCpuHashMap},
    programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, FEntry, FExit},
};
use aya_log::EbpfLogger;
use btfparse::{Error, ErrorKind, Offset, Readable, TypeInformation, TypeVariant};
use trafikci_common::{MAX_PROCESSES, ProcessKey, Traffic};

use crate::model::Counters;

const BTF_PATH: &str = "/sys/kernel/btf/vmlinux";
const PROGRAM: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/trafikci-ebpf"));

pub struct Kernel {
    _bpf: Ebpf,
    counters: PerCpuHashMap<MapData, ProcessKey, Traffic>,
    logger: EbpfLogger<&'static dyn log::Log>,
    proc_clock_ticks: Option<u64>,
}

impl Kernel {
    pub fn open(cgroup: Option<&Path>) -> Result<Self> {
        let cgroup = cgroup.map(open_cgroup).transpose()?;
        let bytes = fs::read(BTF_PATH).with_context(|| format!("{BTF_PATH} okunamadı"))?;
        let offsets = task_offsets(&bytes)?;
        let btf = Btf::from_sys_fs().context("Çekirdek BTF verisi Aya ile okunamadı")?;
        let mut loader = EbpfLoader::new();
        for (name, offset) in &offsets {
            loader.override_global(name, offset, true);
        }
        let mut bpf = loader
            .load(PROGRAM)
            .context("eBPF nesnesi yüklenemedi. Canlı izleme için root yetkisi gerekir")?;
        let logger = EbpfLogger::init(&mut bpf).context("Aya günlük haritası açılamadı")?;

        // Close the IPv6 entry/exit pair before enabling the nested IPv4 probe.
        // If any attachment fails, dropping bpf releases every link opened so far.
        for (program, function) in [
            ("tcp_tx", "tcp_sendmsg"),
            ("tcp_rx", "tcp_recvmsg"),
            ("udp4_rx", "udp_recvmsg"),
            ("udp6_rx", "udpv6_recvmsg"),
            ("udp6_tx", "udpv6_sendmsg"),
        ] {
            attach_exit(&mut bpf, &btf, program, function)?;
        }
        let entry: &mut FEntry = bpf
            .program_mut("udp6_enter")
            .context("udp6_enter eBPF nesnesinde yok")?
            .try_into()?;
        entry
            .load("udpv6_sendmsg", &btf)
            .context("udpv6_sendmsg fentry yüklenemedi")?;
        entry.attach().context("udpv6_sendmsg fentry bağlanamadı")?;
        attach_exit(&mut bpf, &btf, "udp4_tx", "udp_sendmsg")?;

        if let Some(cgroup) = cgroup {
            let program: &mut CgroupSkb = bpf
                .program_mut("shaping_egress")
                .context("shaping_egress eBPF nesnesinde yok")?
                .try_into()?;
            program
                .load()
                .context("cgroup egress programı yüklenemedi")?;
            // BPF_LINK_CREATE expects zero flags. The kernel makes cgroup links multi-attach internally.
            program
                .attach(
                    cgroup,
                    CgroupSkbAttachType::Egress,
                    CgroupAttachMode::Single,
                )
                .context("cgroup v2 egress programı bağlanamadı")?;
        }

        let counters = bpf
            .take_map("TRAFFIC")
            .context("TRAFFIC eBPF nesnesinde yok")?
            .try_into()?;
        Ok(Self {
            _bpf: bpf,
            counters,
            logger,
            proc_clock_ticks: host_proc_clock_ticks(),
        })
    }

    pub fn counters(&mut self) -> Result<Counters> {
        self.logger.flush();
        let mut out = Counters::new();
        let mut evictions = 0;
        // Iteration can revisit or skip keys when an LRU eviction races the snapshot.
        for key in self.counters.keys().take(MAX_PROCESSES as usize * 2) {
            let key = key.context("eBPF sayaç anahtarı okunamadı")?;
            if out.contains_key(&key) {
                continue;
            }
            let values = match self.counters.get(&key, 0) {
                Ok(values) => values,
                Err(MapError::KeyNotFound) => {
                    evictions += 1;
                    continue;
                }
                Err(error) => return Err(error).context("eBPF sayacı okunamadı"),
            };
            let mut sum = Traffic::default();
            for value in values.iter() {
                sum.rx_bytes = sum.rx_bytes.saturating_add(value.rx_bytes);
                sum.tx_bytes = sum.tx_bytes.saturating_add(value.tx_bytes);
                if value.last_seen_ns >= sum.last_seen_ns {
                    sum.comm = value.comm;
                    sum.last_seen_ns = value.last_seen_ns;
                }
            }
            out.insert(key, sum);
        }
        if evictions != 0 {
            log::debug!("Örnekleme sırasında kaybolan eBPF sayaç girdileri: {evictions}");
        }
        Ok(out)
    }

    pub fn can_forget(&self, key: &ProcessKey) -> bool {
        // Exiting does not delete the LRU entry. A skipped counter may still return.
        self.proc_clock_ticks
            .is_some_and(|ticks| process_has_exited(key, ticks))
            && matches!(self.counters.get(key, 0), Err(MapError::KeyNotFound))
    }
}

fn host_proc_clock_ticks() -> Option<u64> {
    // eBPF supplies host PIDs and unadjusted boot times. These inode numbers
    // identify Linux's initial PID and time namespaces.
    if fs::read_link("/proc/self/ns/pid").ok()? != Path::new("pid:[4026531836]")
        || fs::read_link("/proc/self/ns/time").ok()? != Path::new("time:[4026531834]")
    {
        return None;
    }
    // SAFETY: sysconf takes no pointers, and _SC_CLK_TCK is a valid query.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    (ticks > 0).then_some(ticks as u64)
}

fn process_has_exited(key: &ProcessKey, ticks_per_second: u64) -> bool {
    let Ok(pid) = libc::pid_t::try_from(key.pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    match fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => proc_start_ticks(&stat).is_some_and(|start_ticks| {
            // Compare in ticks because procfs truncates the nanosecond timestamp.
            let key_ticks =
                u128::from(key.start_boottime_ns) * u128::from(ticks_per_second) / 1_000_000_000;
            u128::from(start_ticks) != key_ticks
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // A hidepid mount can also return ENOENT for a live process.
            // SAFETY: pid is positive and signal 0 only checks existence and permissions.
            (unsafe { libc::kill(pid, 0) } == -1)
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        }
        Err(_) => false,
    }
}

fn proc_start_ticks(stat: &[u8]) -> Option<u64> {
    // comm can contain spaces, closing parentheses, or non-UTF-8 bytes.
    let comm_end = stat.iter().rposition(|&byte| byte == b')')?;
    std::str::from_utf8(&stat[comm_end + 1..])
        .ok()?
        .split_ascii_whitespace()
        .nth(22 - 3)?
        .parse()
        .ok()
}

fn attach_exit(bpf: &mut Ebpf, btf: &Btf, program: &str, function: &str) -> Result<()> {
    let program: &mut FExit = bpf
        .program_mut(program)
        .with_context(|| format!("{program} eBPF nesnesinde yok"))?
        .try_into()?;
    program
        .load(function, btf)
        .with_context(|| format!("{function} fexit yüklenemedi"))?;
    program
        .attach()
        .with_context(|| format!("{function} fexit bağlanamadı"))?;
    Ok(())
}

fn open_cgroup(path: &Path) -> Result<File> {
    let file = File::open(path).with_context(|| format!("{} açılamadı", path.display()))?;
    ensure!(
        file.metadata()?.is_dir(),
        "{} bir dizin olmalı",
        path.display()
    );
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs writes into the allocated struct without retaining the pointer.
    let result = unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("cgroup dosya sistemi okunamadı");
    }
    // SAFETY: a successful fstatfs initialized the struct.
    let info = unsafe { info.assume_init() };
    ensure!(
        info.f_type == libc::CGROUP2_SUPER_MAGIC,
        "{} cgroup v2 üzerinde olmalı",
        path.display()
    );
    Ok(file)
}

struct BtfBytes<'a>(&'a [u8]);

impl Readable for BtfBytes<'_> {
    fn read(&self, offset: u64, buffer: &mut [u8]) -> btfparse::Result<()> {
        let invalid = || {
            Error::new(
                ErrorKind::InvalidOffset,
                "BTF okuması dosya sınırını aşıyor",
            )
        };
        let start = usize::try_from(offset).map_err(|_| invalid())?;
        let end = start.checked_add(buffer.len()).ok_or_else(invalid)?;
        let bytes = self.0.get(start..end).ok_or_else(invalid)?;
        buffer.copy_from_slice(bytes);
        Ok(())
    }
}

fn task_offsets(bytes: &[u8]) -> Result<[(&'static str, u32); 3]> {
    let btf = TypeInformation::new(&BtfBytes(bytes))
        .map_err(|err| anyhow::anyhow!("Çekirdek BTF yapıları okunamadı: {}", err.message()))?;
    let task_id = btf
        .get()
        .iter()
        .find_map(|(&id, ty)| {
            if let TypeVariant::Struct(structure) = ty
                && structure.name().as_deref() == Some("task_struct")
            {
                return Some(id);
            }
            None
        })
        .context("BTF içinde task_struct bulunamadı")?;
    let field = |name: &str, expected_size: usize| -> Result<u32> {
        let (id, offset) = btf
            .offset_of(task_id, name)
            .map_err(|err| anyhow::anyhow!("BTF içinde task_struct.{name}: {}", err.message()))?;
        ensure!(
            btf.size_of(id)
                .map_err(|err| anyhow::anyhow!("task_struct.{name}: {}", err.message()))?
                == expected_size,
            "task_struct.{name} boyutu desteklenmiyor"
        );
        let Offset::ByteOffset(offset) = offset else {
            anyhow::bail!("task_struct.{name} için bayt ofseti gerekli");
        };
        Ok(offset)
    };
    Ok([
        (
            "GROUP_LEADER_OFFSET",
            field("group_leader", size_of::<usize>())?,
        ),
        (
            "START_BOOTTIME_OFFSET",
            field("start_boottime", size_of::<u64>())?,
        ),
        ("COMM_OFFSET", field("comm", 16)?),
    ])
}

#[cfg(test)]
mod tests {
    use super::proc_start_ticks;

    #[test]
    fn parses_proc_start_ticks_after_an_arbitrary_comm() {
        let stat = b"42 (a) b\n\xff) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 12345 24";
        assert_eq!(proc_start_ticks(stat), Some(12345));
        assert_eq!(proc_start_ticks(b"42 (truncated) R 1 2"), None);
    }
}
