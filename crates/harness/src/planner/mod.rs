mod claude;
mod responses;
mod scripted;
mod settings;
mod tools;

use async_trait::async_trait;
use forkbox_policy::Proposal;
use thiserror::Error;

pub use claude::ClaudePlanner;
pub use responses::ResponsesPlanner;
pub use scripted::ScriptedPlanner;
pub use settings::{Effort, ModelError, ModelSettings, Provider};

use crate::config::Workflow;
use crate::skills::SkillLibrary;

#[derive(Debug, Error)]
pub enum PlannerError {
    #[error("model API call failed: {0}")]
    Api(String),
    #[error("the model stopped before finishing the turn: {0}")]
    Stopped(String),
    #[error("plan is invalid: {0}")]
    Script(#[from] serde_json::Error),
}

#[derive(Debug)]
pub struct ProposedCall {
    pub id: String,
    pub proposal: Result<Proposal, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub call_id: String,
    pub text: String,
    pub is_error: bool,
}

#[async_trait]
pub trait Planner: Send {
    fn model(&self) -> &str;

    async fn next(
        &mut self,
        observations: Vec<Observation>,
    ) -> Result<Vec<ProposedCall>, PlannerError>;
}

#[derive(Debug, Clone)]
pub struct Briefing {
    pub system: String,
    pub task: String,
}

impl Briefing {
    pub fn compose(workflow: &Workflow, skills: &SkillLibrary, task: &str) -> Self {
        Self {
            system: format!(
                "{}\n\nSkills you can load:\n{}",
                workflow.brief.trim(),
                skills.index()
            ),
            task: task.to_owned(),
        }
    }
}
