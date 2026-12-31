use std::fmt;

use forkbox_protocol::control::RunCmd;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Install,
    Test,
}

impl fmt::Display for Phase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Install => "install",
            Self::Test => "test",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandProposal {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub stdin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Proposal {
    RunCommand(CommandProposal),
    LoadSkill { name: String },
    SealNetwork,
    Finish { summary: String },
}

impl Proposal {
    pub fn label(&self) -> String {
        match self {
            Self::RunCommand(command) => {
                let program: String = command.program.chars().take(64).collect();
                format!("run_command {program:?}")
            }
            Self::LoadSkill { name } => {
                let name: String = name.chars().take(64).collect();
                format!("load_skill {name:?}")
            }
            Self::SealNetwork => "seal_network".to_owned(),
            Self::Finish { .. } => "finish".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostAction {
    RunCommand(RunCmd),
    LoadSkill { name: String },
    SealNetwork,
    Finish { summary: String },
}
