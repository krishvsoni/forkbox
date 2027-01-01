use std::collections::VecDeque;

use async_trait::async_trait;
use forkbox_policy::Proposal;

use super::{Observation, Planner, PlannerError, ProposedCall};

pub struct ScriptedPlanner {
    turns: VecDeque<Vec<Proposal>>,
    issued: usize,
}

impl ScriptedPlanner {
    pub fn parse(script: &str) -> Result<Self, PlannerError> {
        Ok(Self {
            turns: serde_json::from_str(script)?,
            issued: 0,
        })
    }
}

#[async_trait]
impl Planner for ScriptedPlanner {
    fn model(&self) -> &str {
        "script"
    }

    async fn next(&mut self, _: Vec<Observation>) -> Result<Vec<ProposedCall>, PlannerError> {
        let turn = self.turns.pop_front().unwrap_or_default();
        let calls = turn.into_iter().map(|proposal| {
            self.issued += 1;
            ProposedCall {
                id: format!("scripted_{}", self.issued),
                proposal: Ok(proposal),
            }
        });
        Ok(calls.collect())
    }
}
