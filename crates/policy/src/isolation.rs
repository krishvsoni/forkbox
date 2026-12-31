use forkbox_core::isolation::{IsolationTier, Trust};
use regorus::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const DECISION: &str = "data.forkbox.isolation.decision";

#[derive(Debug, Clone, Serialize)]
pub struct IsolationRequest {
    pub tenant: String,
    pub workflow: String,
    pub trust: Trust,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationDecision {
    pub required_tier: IsolationTier,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IsolationDenial {
    #[error("isolation policy is invalid: {0}")]
    InvalidPolicy(String),
    #[error("isolation policy gave no usable decision: {0}")]
    NoDecision(String),
}

pub struct IsolationPolicy {
    engine: Engine,
}

impl IsolationPolicy {
    pub fn parse(name: &str, rego: String) -> Result<Self, IsolationDenial> {
        let mut engine = Engine::new();
        engine.set_strict_builtin_errors(true);
        engine
            .add_policy(name.to_owned(), rego)
            .map_err(|error| IsolationDenial::InvalidPolicy(error.to_string()))?;
        Ok(Self { engine })
    }

    pub fn decide(&self, request: &IsolationRequest) -> Result<IsolationDecision, IsolationDenial> {
        self.evaluate(request).map_err(IsolationDenial::NoDecision)
    }

    fn evaluate(&self, request: &IsolationRequest) -> Result<IsolationDecision, String> {
        let input = serde_json::to_string(request).map_err(|error| error.to_string())?;
        let mut engine = self.engine.clone();
        engine
            .set_input_json(&input)
            .map_err(|error| error.to_string())?;
        let value = engine
            .eval_rule(DECISION.to_owned())
            .map_err(|error| error.to_string())?;
        let json = value.to_json_str().map_err(|error| error.to_string())?;
        serde_json::from_str(&json).map_err(|error| error.to_string())
    }
}
