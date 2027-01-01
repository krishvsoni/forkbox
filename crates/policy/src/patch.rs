use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::isolation::IsolationRequest;
use crate::rego::Rule;

const DECISION: &str = "data.forkbox.patch.decision";

#[derive(Serialize)]
struct PatchRequest<'a> {
    #[serde(flatten)]
    run: &'a IsolationRequest,
    files: &'a [String],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchDecision {
    blocked: Vec<BlockedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedFile {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PatchPolicyError {
    #[error("patch policy is invalid: {0}")]
    Invalid(String),
    #[error("patch policy gave no usable decision: {0}")]
    NoDecision(String),
}

pub struct PatchPolicy {
    rule: Rule,
}

impl PatchPolicy {
    pub fn parse(name: &str, rego: String) -> Result<Self, PatchPolicyError> {
        Rule::parse(name, rego, DECISION)
            .map(|rule| Self { rule })
            .map_err(PatchPolicyError::Invalid)
    }

    pub fn blocked(
        &self,
        run: &IsolationRequest,
        files: &[String],
    ) -> Result<Vec<BlockedFile>, PatchPolicyError> {
        self.rule
            .evaluate(&PatchRequest { run, files })
            .map(|decision: PatchDecision| decision.blocked)
            .map_err(PatchPolicyError::NoDecision)
    }
}
