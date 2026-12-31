pub const CONTROL_PORT: u32 = 5000;
pub const EGRESS_PORT: u32 = 5001;
pub const IMPORT_PORT: u32 = 5002;
pub const EXPORT_PORT: u32 = 5003;

pub const MODE_VARIABLE: &str = "forkbox_mode";
pub const PIDS_VARIABLE: &str = "forkbox_pids";
pub const OPEN_FILES_VARIABLE: &str = "forkbox_open_files";
pub const MEMORY_VARIABLE: &str = "forkbox_memory_mib";
pub const TMP_VARIABLE: &str = "forkbox_tmp_mib";

pub const SANDBOX_MODE: &str = "sandbox";
pub const EXPORT_MODE: &str = "export";

pub const HELPER_READY: &str = "ready";
pub const IMPORT_DONE: &str = "imported";
