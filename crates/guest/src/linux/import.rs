use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use forkbox_protocol::sandbox::IMPORT_DONE;
use tar::{Archive, EntryType};

use super::{GuestError, HOME, OUTPUT, REPOSITORY};

pub(super) fn unpack_stdin() -> Result<(), GuestError> {
    for directory in [REPOSITORY, HOME, OUTPUT] {
        fs::create_dir(directory)?;
    }
    let mut input = BufReader::new(io::stdin().lock());
    let mut length = [0u8; 8];
    input.read_exact(&mut length)?;
    let mut input = input.take(u64::from_be_bytes(length));
    unpack(&mut input, Path::new(REPOSITORY))?;
    io::copy(&mut input, &mut io::sink())?;
    if input.limit() != 0 {
        return Err(GuestError::Truncated);
    }
    println!("{IMPORT_DONE}");
    Ok(())
}

fn unpack(input: &mut impl Read, root: &Path) -> Result<(), GuestError> {
    let mut archive = Archive::new(input);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if !path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(GuestError::UnsafeEntry);
        }
        let target = root.join(&path);
        match entry.header().entry_type() {
            EntryType::Directory => fs::create_dir_all(&target)?,
            EntryType::Regular => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let executable = entry.header().mode()? & 0o111 != 0;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(if executable { 0o755 } else { 0o644 })
                    .open(&target)?;
                io::copy(&mut entry, &mut file)?;
            }
            _ => return Err(GuestError::UnsafeEntry),
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tar::{Builder, Header};

    use super::*;

    fn entry(name: &str, kind: EntryType, link: Option<&str>) -> Vec<u8> {
        let mut header = Header::new_gnu();
        header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(kind);
        header.set_mode(0o644);
        header.set_size(0);
        if let Some(target) = link {
            header.set_link_name_literal(target).unwrap();
        }
        header.set_cksum();
        let mut builder = Builder::new(Vec::new());
        builder.append(&header, io::empty()).unwrap();
        builder.into_inner().unwrap()
    }

    #[test]
    fn zip_slip_and_special_entries_are_refused() {
        let root = std::env::temp_dir().join(format!("forkbox-import-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let file = EntryType::Regular;
        for (name, kind, link) in [
            ("../escape", file, None),
            ("a/../../escape", file, None),
            ("/etc/escape", file, None),
            ("link", EntryType::Symlink, Some("/etc")),
            ("hard", EntryType::Link, Some("/etc/passwd")),
            ("pipe", EntryType::Fifo, None),
            ("disk", EntryType::Block, None),
        ] {
            let archive = entry(name, kind, link);
            let refused = unpack(&mut archive.as_slice(), &root);
            assert!(matches!(refused, Err(GuestError::UnsafeEntry)), "{name}");
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        unpack(&mut entry("a/b", file, None).as_slice(), &root).unwrap();
        assert!(root.join("a/b").is_file());
        fs::remove_dir_all(&root).unwrap();
    }
}
