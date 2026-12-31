use thiserror::Error;

const REGULAR_MODES: [&str; 2] = ["100644", "100755"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedFile {
    pub path: String,
    pub mode_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DiffError {
    #[error("line {0} is not part of a plain git diff")]
    Unexpected(usize),
    #[error("line {0} has an unsafe path")]
    UnsafePath(usize),
    #[error("line {0} names a different file than its section")]
    PathMismatch(usize),
    #[error("line {0} adds or changes something that is not a regular file")]
    SpecialFile(usize),
    #[error("line {0} contains a binary patch")]
    Binary(usize),
    #[error("diff ends inside a hunk")]
    TruncatedHunk,
}

#[derive(Default)]
struct Hunk {
    old: u64,
    new: u64,
}

impl Hunk {
    fn is_open(&self) -> bool {
        self.old > 0 || self.new > 0
    }
}

pub fn parse(text: &str) -> Result<Vec<ChangedFile>, DiffError> {
    let mut files: Vec<ChangedFile> = Vec::new();
    let mut hunk = Hunk::default();
    let mut in_body = false;
    for (index, line) in text.split_terminator('\n').enumerate() {
        let number = index + 1;
        if hunk.is_open() {
            consume(&mut hunk, line, number)?;
        } else if let Some(paths) = line.strip_prefix("diff --git ") {
            files.push(ChangedFile {
                path: section_path(paths, number)?,
                mode_changed: false,
            });
            in_body = false;
        } else {
            let file = files.last_mut().ok_or(DiffError::Unexpected(number))?;
            if let Some(range) = line.strip_prefix("@@ ") {
                hunk = open_hunk(range).ok_or(DiffError::Unexpected(number))?;
                in_body = true;
            } else if in_body {
                if line != "\\ No newline at end of file" {
                    return Err(DiffError::Unexpected(number));
                }
            } else {
                header(file, line, number)?;
            }
        }
    }
    if hunk.is_open() {
        return Err(DiffError::TruncatedHunk);
    }
    Ok(files)
}

fn consume(hunk: &mut Hunk, line: &str, number: usize) -> Result<(), DiffError> {
    let (old, new) = match line.as_bytes().first() {
        Some(b' ') | None => (1, 1),
        Some(b'-') => (1, 0),
        Some(b'+') => (0, 1),
        Some(b'\\') => (0, 0),
        Some(_) => return Err(DiffError::Unexpected(number)),
    };
    hunk.old = hunk
        .old
        .checked_sub(old)
        .ok_or(DiffError::Unexpected(number))?;
    hunk.new = hunk
        .new
        .checked_sub(new)
        .ok_or(DiffError::Unexpected(number))?;
    Ok(())
}

fn open_hunk(range: &str) -> Option<Hunk> {
    let (ranges, _) = range.split_once(" @@")?;
    let (old, new) = ranges.split_once(' ')?;
    Some(Hunk {
        old: line_count(old.strip_prefix('-')?)?,
        new: line_count(new.strip_prefix('+')?)?,
    })
}

fn line_count(range: &str) -> Option<u64> {
    let (start, count) = range.split_once(',').unwrap_or((range, "1"));
    start.parse::<u64>().ok()?;
    count.parse().ok()
}

fn header(file: &mut ChangedFile, line: &str, number: usize) -> Result<(), DiffError> {
    if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
        return Err(DiffError::Binary(number));
    }
    for (marker, side) in [("--- ", "a/"), ("+++ ", "b/")] {
        if let Some(named) = line.strip_prefix(marker) {
            let named = named.strip_suffix('\t').unwrap_or(named);
            let same = named == "/dev/null" || named.strip_prefix(side) == Some(&file.path);
            return if same {
                Ok(())
            } else {
                Err(DiffError::PathMismatch(number))
            };
        }
    }
    if let Some(index) = line.strip_prefix("index ") {
        return match index.split_once(' ') {
            Some((_, mode)) => regular(mode, number),
            None => Ok(()),
        };
    }
    for marker in ["new file mode ", "old mode ", "new mode "] {
        if let Some(mode) = line.strip_prefix(marker) {
            file.mode_changed |= marker != "new file mode " || mode == "100755";
            return regular(mode, number);
        }
    }
    if line.starts_with("deleted file mode ") {
        return Ok(());
    }
    Err(DiffError::Unexpected(number))
}

fn regular(mode: &str, number: usize) -> Result<(), DiffError> {
    if REGULAR_MODES.contains(&mode) {
        Ok(())
    } else {
        Err(DiffError::SpecialFile(number))
    }
}

fn section_path(paths: &str, number: usize) -> Result<String, DiffError> {
    let unsafe_path = DiffError::UnsafePath(number);
    let half = paths.len().checked_sub(1).ok_or(unsafe_path.clone())? / 2;
    let (Some(left), Some(right)) = (paths.get(..half), paths.get(half + 1..)) else {
        return Err(unsafe_path);
    };
    let old = left.strip_prefix("a/").ok_or(unsafe_path.clone())?;
    let new = right.strip_prefix("b/").ok_or(unsafe_path.clone())?;
    if old != new || paths.as_bytes().get(half) != Some(&b' ') {
        return Err(DiffError::PathMismatch(number));
    }
    let plain = |segment: &str| !matches!(segment, "" | "." | "..");
    let printable = |c: char| !c.is_control() && !matches!(c, '\\' | '"' | ':');
    if new.split('/').all(plain) && new.chars().all(printable) {
        Ok(new.to_owned())
    } else {
        Err(unsafe_path)
    }
}
