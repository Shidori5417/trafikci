#![no_std]

/// Kimlik, yeniden kullanılan PID'lerin sayaçlarını ayırır.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[cfg_attr(feature = "user", derive(serde::Serialize))]
#[repr(C)]
pub struct ProcessKey {
    pub cgroup_id: u64,
    pub start_boottime_ns: u64,
    pub pid: u32,
    #[cfg_attr(feature = "user", serde(skip))]
    pub reserved: u32,
}

/// CPU başına sayaç ve süreç etiketi.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Traffic {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_seen_ns: u64,
    pub comm: [u8; 16],
}

#[cfg(feature = "user")]
// SAFETY: repr(C), yalnızca tamsayı alanları ve açık dolgu.
unsafe impl aya::Pod for ProcessKey {}

#[cfg(feature = "user")]
// SAFETY: repr(C), dolgusu olmayan ve bit deseni kısıtlaması içermeyen alanlar.
unsafe impl aya::Pod for Traffic {}

/// LRU tablosundaki en fazla süreç ve cgroup çifti sayısı.
pub const MAX_PROCESSES: u32 = 8192;
