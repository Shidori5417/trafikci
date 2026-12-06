use aya_ebpf::{
    Global,
    bindings::BPF_NOEXIST,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_ktime_get_ns, bpf_probe_read_kernel,
    },
    macros::{cgroup_skb, fentry, fexit, map},
    maps::{HashMap, LruPerCpuHashMap},
    programs::{FEntryContext, FExitContext, SkBuffContext},
};
use trafikci_common::{MAX_PROCESSES, ProcessKey, Traffic};

#[map]
static TRAFFIC: LruPerCpuHashMap<ProcessKey, Traffic> =
    LruPerCpuHashMap::with_max_entries(MAX_PROCESSES, 0);

#[map]
static UDP6_ACTIVE: HashMap<u64, u8> = HashMap::with_max_entries(MAX_PROCESSES, 0);

// The loader resolves these byte offsets from the running kernel's BTF.
// SAFETY: the three unmangled names are unique in the eBPF object and match
// the symbols the loader overrides.
#[unsafe(no_mangle)]
static GROUP_LEADER_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static START_BOOTTIME_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static COMM_OFFSET: Global<u32> = Global::new(0);

#[fexit]
pub fn tcp_tx(ctx: FExitContext) -> u32 {
    record(&ctx, false);
    0
}

#[fexit]
pub fn tcp_rx(ctx: FExitContext) -> u32 {
    record(&ctx, true);
    0
}

#[fexit]
pub fn udp4_tx(ctx: FExitContext) -> u32 {
    if UDP6_ACTIVE.get_ptr(&bpf_get_current_pid_tgid()).is_none() {
        record(&ctx, false);
    }
    0
}

#[fexit]
pub fn udp4_rx(ctx: FExitContext) -> u32 {
    record(&ctx, true);
    0
}

#[fentry]
pub fn udp6_enter(ctx: FEntryContext) -> u32 {
    // IPv4-mapped destinations may call udp_sendmsg inside udpv6_sendmsg.
    if UDP6_ACTIVE
        .insert(&bpf_get_current_pid_tgid(), &1, 0)
        .is_err()
    {
        aya_log_ebpf::debug!(&ctx, "UDPv6 çağrısı izleme tablosuna eklenemedi");
    }
    0
}

#[fexit]
pub fn udp6_tx(ctx: FExitContext) -> u32 {
    if UDP6_ACTIVE.remove(&bpf_get_current_pid_tgid()).is_ok() {
        record(&ctx, false);
    }
    0
}

#[fexit]
pub fn udp6_rx(ctx: FExitContext) -> u32 {
    record(&ctx, true);
    0
}

#[inline(always)]
fn record(ctx: &FExitContext, receive: bool) {
    const MSG_PEEK: i32 = 0x2;
    const MSG_ERRQUEUE: i32 = 0x2000;

    // Linux 7.0's tcp_recvmsg, udp_recvmsg and udpv6_recvmsg all use the
    // signature int (struct sock *, struct msghdr *, size_t, int flags, int *).
    if receive && ctx.arg::<i32>(3) & (MSG_PEEK | MSG_ERRQUEUE) != 0 {
        return;
    }
    let Ok(bytes) = ctx.ret::<i32>() else {
        return;
    };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if bytes <= 0 || pid == 0 {
        return;
    }

    // SAFETY: the helper supplies the current task. All dereferences are checked
    // kernel reads at offsets resolved from BTF by the loader.
    let (leader, start_boottime_ns) = unsafe {
        let task = bpf_get_current_task() as *const u8;
        let Ok(leader) = bpf_probe_read_kernel::<*const u8>(
            task.wrapping_add(GROUP_LEADER_OFFSET.load() as usize)
                .cast(),
        ) else {
            return;
        };
        let Ok(start) = bpf_probe_read_kernel::<u64>(
            leader
                .wrapping_add(START_BOOTTIME_OFFSET.load() as usize)
                .cast(),
        ) else {
            return;
        };
        (leader, start)
    };
    // SAFETY: this fexit tracing context supports the helper, which takes no arguments.
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let key = ProcessKey {
        cgroup_id,
        start_boottime_ns,
        pid,
        reserved: 0,
    };
    let counter = TRAFFIC.get_ptr_mut(&key).or_else(|| {
        // Concurrent first packets must not replace a key another CPU created.
        let _ = TRAFFIC.insert(&key, &Traffic::default(), BPF_NOEXIST.into());
        TRAFFIC.get_ptr_mut(&key)
    });
    if let Some(counter) = counter {
        // SAFETY: the successful lookup gives this CPU's map value for this
        // invocation. The comm read uses a checked helper and a BTF-resolved offset.
        unsafe {
            if receive {
                (*counter).rx_bytes = (*counter).rx_bytes.saturating_add(bytes as u64);
            } else {
                (*counter).tx_bytes = (*counter).tx_bytes.saturating_add(bytes as u64);
            }
            if let Ok(comm) = bpf_probe_read_kernel::<[u8; 16]>(
                leader.wrapping_add(COMM_OFFSET.load() as usize).cast(),
            ) {
                (*counter).comm = comm;
            }
            (*counter).last_seen_ns = bpf_ktime_get_ns();
        }
    }
}

#[cgroup_skb(egress)]
pub fn shaping_egress(_ctx: SkBuffContext) -> i32 {
    // The attachment is testable independently of enforcement.
    1
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // eBPF has no unwinding support. An unexpected panic must never return.
    loop {
        core::hint::spin_loop();
    }
}
