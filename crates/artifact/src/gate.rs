use forkbox_core::secrets::SecretScanner;
use forkbox_core::trust::Untrusted;
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use thiserror::Error;

use crate::diff::{DiffError, parse};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPolicy {
    pub max_bytes: u64,
    pub max_files: usize,
    pub protected: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Rejection {
    #[error("artifact is over the size limit")]
    TooLarge,
    #[error("artifact is not valid UTF-8")]
    NotText,
    #[error("{0}")]
    Malformed(#[from] DiffError),
    #[error("patch touches too many files")]
    TooManyFiles,
    #[error("patch changes a protected path: {0}")]
    ProtectedPath(String),
    #[error("patch changes the file mode of {0}")]
    ModeChange(String),
    #[error("patch contains something shaped like a secret: {0}")]
    Secret(&'static str),
}

#[derive(Debug)]
pub struct ReviewedPatch {
    pub content: Untrusted<String>,
    pub files: Vec<String>,
}

pub struct ArtifactGate {
    policy: ArtifactPolicy,
    protected: GlobSet,
    scanner: SecretScanner,
}

impl ArtifactGate {
    pub fn new(policy: ArtifactPolicy, scanner: SecretScanner) -> Result<Self, globset::Error> {
        let mut builder = GlobSetBuilder::new();
        for pattern in &policy.protected {
            builder.add(case_insensitive(pattern)?);
        }
        Ok(Self {
            protected: builder.build()?,
            policy,
            scanner,
        })
    }

    pub fn max_bytes(&self) -> u64 {
        self.policy.max_bytes
    }

    pub fn review(&self, artifact: Untrusted<Vec<u8>>) -> Result<ReviewedPatch, Rejection> {
        let bytes = artifact.into_untrusted_inner();
        if bytes.len() as u64 > self.policy.max_bytes {
            return Err(Rejection::TooLarge);
        }
        let text = String::from_utf8(bytes).map_err(|_| Rejection::NotText)?;
        let files = parse(&text)?;
        if files.len() > self.policy.max_files {
            return Err(Rejection::TooManyFiles);
        }
        if let Some(file) = files
            .iter()
            .find(|file| self.protected.is_match(&file.path))
        {
            return Err(Rejection::ProtectedPath(file.path.clone()));
        }
        if let Some(file) = files.iter().find(|file| file.mode_changed) {
            return Err(Rejection::ModeChange(file.path.clone()));
        }
        if let Some(kind) = self.scanner.find(&text) {
            return Err(Rejection::Secret(kind));
        }
        Ok(ReviewedPatch {
            files: files.into_iter().map(|file| file.path).collect(),
            content: Untrusted::new(text),
        })
    }
}

fn case_insensitive(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern)
        .case_insensitive(true)
        .literal_separator(true)
        .build()
}
