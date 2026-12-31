use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use forkbox_artifact::ArtifactPolicy;
use forkbox_egress::EgressPolicy;
use forkbox_policy::{CommandPolicy, CommandProposal};
use forkbox_sandbox::{FirecrackerSettings, ResourceLimits};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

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
    pub isolation: Isolation,
    pub resources: ResourceLimits,
    pub agent: AgentLimits,
    pub source: SourcePolicy,
    pub commands: CommandPolicy,
    pub artifact: ArtifactPolicy,
    #[serde(default)]
    pub egress: EgressPolicy,
    #[serde(default)]
    pub credentials: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Isolation {
    pub firecracker: FirecrackerSettings,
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
    pub artifact: String,
    pub prepare: Vec<CommandProposal>,
    pub verify: Vec<CommandProposal>,
    pub collect: Vec<CommandProposal>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        load(path)
    }
}

impl Workflow {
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
