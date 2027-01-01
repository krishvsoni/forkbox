use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use forkbox_artifact::{ArtifactPolicy, Deliverable};
use forkbox_egress::{EgressPolicy, Source};
use forkbox_policy::{CommandPolicy, CommandProposal, CommandRule};
use forkbox_sandbox::{LocalSettings, ResourceLimits};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

use crate::planner::ModelSettings;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path} is invalid: {source}")]
    Parse {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub isolation: LocalSettings,
    pub resources: ResourceLimits,
    pub agent: AgentLimits,
    pub model: ModelSettings,
    pub source: SourcePolicy,
    pub commands: CommandPolicy,
    pub artifact: ArtifactPolicy,
    #[serde(default)]
    pub egress: EgressPolicy,
    #[serde(default)]
    pub credentials: BTreeMap<String, Source>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentLimits {
    pub max_turns: u32,
    pub deadline_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePolicy {
    pub max_bytes: u64,
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    pub name: String,
    pub brief: String,
    pub skills: Vec<String>,
    pub artifact: String,
    #[serde(default)]
    pub deliver: Deliverable,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub commands: Option<Vec<CommandRule>>,
    #[serde(default)]
    pub prepare: Vec<CommandProposal>,
    #[serde(default)]
    pub verify: Vec<CommandProposal>,
    #[serde(default)]
    pub collect: Vec<CommandProposal>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        load(path)
    }
}

impl Workflow {
    pub fn command_policy(&self, shared: &CommandPolicy) -> CommandPolicy {
        CommandPolicy {
            rules: self.commands.clone().unwrap_or(shared.rules.clone()),
            ..shared.clone()
        }
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        load(path)
    }
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<T, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    toml::from_str(&text).map_err(|source| ConfigError::Parse {
        path: path.to_owned(),
        source: Box::new(source),
    })
}
