pub const CONTROL_PORT: u32 = 5000;
pub const EGRESS_PORT: u32 = 5001;
pub const IMPORT_PORT: u32 = 5002;
pub const EXPORT_PORT: u32 = 5003;
pub const RENEW_PORT: u32 = 5004;

pub const MODE_VARIABLE: &str = "forkbox_mode";
pub const PIDS_VARIABLE: &str = "forkbox_pids";
pub const OPEN_FILES_VARIABLE: &str = "forkbox_open_files";
pub const MEMORY_VARIABLE: &str = "forkbox_memory_mib";
pub const DISK_VARIABLE: &str = "forkbox_disk";
pub const TMP_VARIABLE: &str = "forkbox_tmp_mib";

pub const SANDBOX_MODE: &str = "sandbox";
pub const EXPORT_MODE: &str = "export";
pub const TEMPLATE_MODE: &str = "template";

pub const HELPER_READY: &str = "ready";
pub const RENEWED: &str = "renewed";
pub const QUOTA_HELD: &str = "held";
pub const HOST_SIGNALS: &str = "signals";
pub const UNCOUNTED: &str = "-";
pub const DESTROY_ORDER: &str = "destroy";

pub const MACHINE_ID_FILE: &str = "/run/machine-id";
pub const IMPORT_DONE: &str = "imported";

pub const MICRO_VM_WALL: &str = "micro-vm";
pub const USER_SPACE_KERNEL_WALL: &str = "user-space-kernel";
pub const PROCESS_WALL: &str = "process";
pub const CONTAINER_WALL: &str = "container";
pub const WALL_VARIABLE: &str = "forkbox_wall";

const SEED: usize = 64;

pub struct Renewal {
    pub seed: [u8; SEED],
    pub unix_nanos: u64,
}

impl Renewal {
    pub const SIZE: usize = SEED + 8;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..SEED].copy_from_slice(&self.seed);
        bytes[SEED..].copy_from_slice(&self.unix_nanos.to_be_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8; Self::SIZE]) -> Self {
        let mut renewal = Self {
            seed: [0; SEED],
            unix_nanos: 0,
        };
        let (seed, time) = bytes.split_at(SEED);
        renewal.seed.copy_from_slice(seed);
        for byte in time {
            renewal.unix_nanos = (renewal.unix_nanos << 8) | u64::from(*byte);
        }
        renewal
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeardownStep {
    Terminated,
    Wiped,
    Confirmed,
    Released,
}

impl TeardownStep {
    pub const ALL: [Self; 4] = [
        Self::Terminated,
        Self::Wiped,
        Self::Confirmed,
        Self::Released,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Terminated => "terminated",
            Self::Wiped => "wiped",
            Self::Confirmed => "confirmed",
            Self::Released => "released",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renewal_survives_the_trip() {
        let sent = Renewal {
            seed: std::array::from_fn(|index| index as u8),
            unix_nanos: 1_798_810_519_352_000_001,
        };
        let received = Renewal::decode(&sent.encode());
        assert_eq!(received.seed, sent.seed);
        assert_eq!(received.unix_nanos, sent.unix_nanos);
    }
}
