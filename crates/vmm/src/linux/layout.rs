use std::path::{Path, PathBuf};

use anyhow::bail;

use super::Role;
use super::cgroup::Cgroup;

const JAIL_USER_BASE: u32 = 200_000;

pub(crate) struct Layout {
    root: PathBuf,
    id: String,
}

pub(crate) fn parse_id(raw: &str) -> Result<String, String> {
    let suffix = raw.strip_prefix("sbx_").unwrap_or_default();
    let hex = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    if suffix.len() == 16 && suffix.bytes().all(hex) {
        Ok(format!("sbx-{suffix}"))
    } else {
        Err("not a sandbox id".into())
    }
}

impl Layout {
    pub(crate) fn new(root: PathBuf, id: String) -> Self {
        Self { root, id }
    }

    pub(crate) fn asset(&self, name: &str) -> PathBuf {
        self.root.join("assets").join(name)
    }

    pub(crate) fn require_asset(&self, name: &str) -> anyhow::Result<()> {
        let path = self.asset(name);
        if !path.is_file() {
            bail!("{} is missing", path.display());
        }
        Ok(())
    }

    pub(crate) fn cgroup(&self, role: Role) -> Cgroup {
        Cgroup::new(&self.machine_id(role))
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn root_of_sandboxes(&self) -> PathBuf {
        self.root.join("sandboxes")
    }

    pub(crate) fn state(&self) -> PathBuf {
        self.root_of_sandboxes().join(&self.id)
    }

    pub(crate) fn workspace(&self) -> PathBuf {
        self.state().join("workspace.ext4")
    }

    pub(crate) fn jail_base(&self) -> PathBuf {
        self.root.join("jail")
    }

    fn machine_id(&self, role: Role) -> String {
        let suffix = match role {
            Role::Sandbox => "run",
            Role::Export => "export",
        };
        format!("{}-{suffix}", self.id)
    }

    pub(crate) fn jail(&self, role: Role) -> PathBuf {
        self.jail_base().join(self.machine_id(role))
    }

    pub(crate) fn empty_root(&self, role: Role) -> PathBuf {
        self.jail(role).join("empty")
    }

    pub(crate) fn socket(&self, role: Role) -> PathBuf {
        self.jail(role).join("v.sock")
    }

    pub(crate) fn device(&self, role: Role) -> PathBuf {
        self.jail(role).join("device.sock")
    }

    pub(crate) fn jail_user(&self) -> u32 {
        let tail = self.id.get(self.id.len() - 4..).unwrap_or_default();
        JAIL_USER_BASE + u32::from_str_radix(tail, 16).unwrap_or_default()
    }

    pub(crate) fn leftovers(&self) -> Vec<PathBuf> {
        [
            self.jail(Role::Sandbox),
            self.jail(Role::Export),
            self.state(),
        ]
        .into_iter()
        .filter(|path| Path::exists(path))
        .collect()
    }
}
