use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use forkbox_protocol::microvm::IMPORT_DONE;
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
    unpack(&mut input)?;
    io::copy(&mut input, &mut io::sink())?;
    if input.limit() != 0 {
        return Err(GuestError::Truncated);
    }
    println!("{IMPORT_DONE}");
    Ok(())
}

fn unpack(input: &mut impl Read) -> Result<(), GuestError> {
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
        let target = Path::new(REPOSITORY).join(&path);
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
