use std::io;
use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use tar::{Builder, EntryType, Header};
use thiserror::Error;
use walkdir::WalkDir;

use crate::config::SourcePolicy;

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("invalid exclude pattern: {0}")]
    Pattern(#[from] globset::Error),
    #[error("cannot read the source tree: {0}")]
    Io(#[from] io::Error),
    #[error("source tree is over the {0} byte limit")]
    TooLarge(u64),
    #[error("source path is not valid UTF-8: {0}")]
    Path(PathBuf),
}

#[derive(Debug)]
pub struct PackedSource {
    pub archive: Vec<u8>,
    pub files: usize,
    pub skipped_symlinks: usize,
    pub excluded: usize,
}

pub fn pack(root: &Path, policy: &SourcePolicy) -> Result<PackedSource, SourceError> {
    let exclude = patterns(&policy.exclude)?;
    let mut builder = Builder::new(Vec::new());
    let mut packed = PackedSource {
        archive: Vec::new(),
        files: 0,
        skipped_symlinks: 0,
        excluded: 0,
    };
    let mut total = 0u64;
    let mut walk = WalkDir::new(root)
        .min_depth(1)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter();
    while let Some(entry) = walk.next() {
        let entry = entry.map_err(io::Error::from)?;
        let relative = entry.path().strip_prefix(root).unwrap_or(entry.path());
        let name = relative
            .to_str()
            .ok_or_else(|| SourceError::Path(relative.to_owned()))?
            .replace('\\', "/");
        let kind = entry.file_type();
        if exclude.is_match(&name) {
            packed.excluded += 1;
            if kind.is_dir() {
                walk.skip_current_dir();
            }
            continue;
        }
        if kind.is_file() {
            let content = std::fs::read(entry.path())?;
            total += content.len() as u64;
            if total > policy.max_bytes {
                return Err(SourceError::TooLarge(policy.max_bytes));
            }
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(content.len() as u64);
            header.set_mode(mode_of(&entry));
            builder.append_data(&mut header, &name, content.as_slice())?;
            packed.files += 1;
        } else if !kind.is_dir() {
            packed.skipped_symlinks += 1;
        }
    }
    packed.archive = builder.into_inner()?;
    Ok(packed)
}

#[cfg(unix)]
fn mode_of(entry: &walkdir::DirEntry) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let executable = entry
        .metadata()
        .is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0);
    if executable { 0o755 } else { 0o644 }
}

#[cfg(not(unix))]
fn mode_of(_: &walkdir::DirEntry) -> u32 {
    0o644
}

fn patterns(raw: &[String]) -> Result<GlobSet, globset::Error> {
    let mut builder = GlobSetBuilder::new();
    for pattern in raw {
        builder.add(
            GlobBuilder::new(pattern)
                .case_insensitive(true)
                .literal_separator(true)
                .build()?,
        );
    }
    builder.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_host_secrets_behind() {
        let root = tempfile::tempdir().unwrap();
        for (path, content) in [
            (".env", "KEY=1"),
            ("pkg/.env.local", "KEY=2"),
            (".git/config", "token"),
            ("pkg/index.js", "ok"),
        ] {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let policy = SourcePolicy {
            max_bytes: 10,
            exclude: vec!["**/.git".into(), "**/.env".into(), "**/.env.*".into()],
        };
        let packed = pack(root.path(), &policy).unwrap();
        let names: Vec<String> = tar::Archive::new(packed.archive.as_slice())
            .entries()
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, ["pkg/index.js"]);
        assert_eq!((packed.files, packed.excluded), (1, 3));

        std::fs::write(root.path().join("big"), "x".repeat(11)).unwrap();
        assert!(matches!(
            pack(root.path(), &policy),
            Err(SourceError::TooLarge(10))
        ));
    }
}
