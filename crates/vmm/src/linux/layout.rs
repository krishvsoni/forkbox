use std::path::{Path, PathBuf};

use anyhow::bail;

use super::Role;
use super::cgroup::Cgroup;

const JAIL_USER_BASE: u32 = 200_000;
const ID_LENGTH: usize = 20;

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

    pub(crate) fn of(&self, id: &str) -> Self {
        Self::new(self.root.clone(), id.to_owned())
    }

    pub(crate) fn id_in(name: &str) -> Option<String> {
        let id = name.get(..ID_LENGTH)?;
        let is_whole = matches!(name.as_bytes().get(ID_LENGTH), None | Some(b'-'));
        let known = parse_id(&id.replacen('-', "_", 1)).ok()?;
        (is_whole && known == id).then_some(known)
    }

    pub(crate) fn ledger(&self) -> PathBuf {
        self.root.join("ledger")
    }

    pub(crate) fn snapshots(&self) -> PathBuf {
        self.root.join("snapshots")
    }

    pub(crate) fn snapshot(&self, name: &str) -> PathBuf {
        self.snapshots().join(name)
    }

    pub(crate) fn refusals(&self, role: Role) -> PathBuf {
        self.jail(role).join("refused-calls")
    }

    pub(crate) fn reaper_log(&self) -> PathBuf {
        self.root.join("reaper.log")
    }

    pub(crate) fn blank_disk(&self) -> PathBuf {
        self.jail(Role::Template).join("blank")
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
            Role::Template => "template",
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
        Role::ALL
            .iter()
            .map(|role| self.jail(*role))
            .chain([self.state()])
            .filter(|path| Path::exists(path))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_sandbox_names_are_recognised() {
        let id = "sbx-0123456789abcdef";
        for name in ["sbx-0123456789abcdef", "sbx-0123456789abcdef-export"] {
            assert_eq!(Layout::id_in(name).as_deref(), Some(id));
        }
        for name in [
            "",
            "turn",
            "sbx-0123456789abcde",
            "sbx-0123456789abcdeff",
            "sbx_0123456789abcdef",
            "../../../etc/passwd/x",
        ] {
            assert_eq!(Layout::id_in(name), None, "{name}");
        }
    }
}
