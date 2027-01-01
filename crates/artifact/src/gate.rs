use forkbox_core::denial::ArtifactDenial;
use forkbox_core::secrets::SecretScanner;
use forkbox_core::trust::Untrusted;
use forkbox_policy::{IsolationRequest, PatchPolicy, PatchPolicyError};
use serde::Deserialize;
use thiserror::Error;

use crate::diff::{DiffError, parse};
use crate::report::{self, ReportError};
use crate::table::{TableError, TableRules};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPolicy {
    pub max_bytes: u64,
    pub max_files: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Deliverable {
    #[default]
    Patch,
    Report,
    Table(TableRules),
}

impl Deliverable {
    pub fn file_name(&self) -> &'static str {
        match self {
            Self::Patch => "patch.untrusted.diff",
            Self::Report => "report.untrusted.md",
            Self::Table(_) => "table.untrusted.csv",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Rejection {
    #[error("artifact is over the size limit")]
    TooLarge,
    #[error("artifact is not valid UTF-8")]
    NotText,
    #[error("{0}")]
    Malformed(#[from] DiffError),
    #[error("{0}")]
    Report(#[from] ReportError),
    #[error("{0}")]
    Table(#[from] TableError),
    #[error("patch touches too many files")]
    TooManyFiles,
    #[error("patch changes a protected {reason} file: {path}")]
    Protected { path: String, reason: String },
    #[error("{0}")]
    Policy(#[from] PatchPolicyError),
    #[error("patch changes the file mode of {0}")]
    ModeChange(String),
    #[error("result contains something shaped like a secret: {0}")]
    Secret(&'static str),
}

impl Rejection {
    pub fn kind(&self) -> ArtifactDenial {
        match self {
            Self::TooLarge | Self::TooManyFiles => ArtifactDenial::Oversized,
            Self::Malformed(DiffError::UnsafePath(_)) => ArtifactDenial::UnsafePath,
            Self::Malformed(DiffError::SpecialFile(_)) => ArtifactDenial::NotAFile,
            Self::Protected { .. } | Self::Policy(_) => ArtifactDenial::ProtectedFile,
            Self::ModeChange(_) => ArtifactDenial::ModeChange,
            Self::Secret(_) => ArtifactDenial::Secret,
            Self::NotText | Self::Malformed(_) | Self::Report(_) | Self::Table(_) => {
                ArtifactDenial::Malformed
            }
        }
    }
}

#[derive(Debug)]
pub struct Reviewed {
    pub content: Untrusted<String>,
    pub files: Vec<String>,
}

pub struct ArtifactGate<'a> {
    limits: ArtifactPolicy,
    patches: &'a PatchPolicy,
    run: IsolationRequest,
    scanner: SecretScanner,
}

impl<'a> ArtifactGate<'a> {
    pub fn new(
        limits: ArtifactPolicy,
        patches: &'a PatchPolicy,
        run: IsolationRequest,
        scanner: SecretScanner,
    ) -> Self {
        Self {
            limits,
            patches,
            run,
            scanner,
        }
    }

    pub fn max_bytes(&self) -> u64 {
        self.limits.max_bytes
    }

    pub fn review(
        &self,
        artifact: Untrusted<Vec<u8>>,
        kind: &Deliverable,
    ) -> Result<Reviewed, Rejection> {
        let bytes = artifact.into_untrusted_inner();
        if bytes.len() as u64 > self.limits.max_bytes {
            return Err(Rejection::TooLarge);
        }
        let text = String::from_utf8(bytes).map_err(|_| Rejection::NotText)?;
        let files = match kind {
            Deliverable::Patch => self.review_patch(&text)?,
            Deliverable::Report => {
                report::check(&text)?;
                vec![kind.file_name().to_owned()]
            }
            Deliverable::Table(rules) => {
                rules.check(&text)?;
                vec![kind.file_name().to_owned()]
            }
        };
        if let Some(kind) = self.scanner.find(&text) {
            return Err(Rejection::Secret(kind));
        }
        Ok(Reviewed {
            files,
            content: Untrusted::new(text),
        })
    }

    fn review_patch(&self, text: &str) -> Result<Vec<String>, Rejection> {
        let files = parse(text)?;
        if files.len() > self.limits.max_files {
            return Err(Rejection::TooManyFiles);
        }
        if let Some(file) = files.iter().find(|file| file.mode_changed) {
            return Err(Rejection::ModeChange(file.path.clone()));
        }
        let paths: Vec<String> = files.into_iter().map(|file| file.path).collect();
        match self.patches.blocked(&self.run, &paths)?.into_iter().next() {
            Some(file) => Err(Rejection::Protected {
                path: file.path,
                reason: file.reason,
            }),
            None => Ok(paths),
        }
    }
}
