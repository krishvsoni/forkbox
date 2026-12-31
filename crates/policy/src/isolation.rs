use forkbox_core::isolation::IsolationTier;
use regorus::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const DECISION: &str = "data.forkbox.isolation.decision";

#[derive(Debug, Clone, Serialize)]
pub struct IsolationRequest {
    pub tenant: String,
    pub workflow: String,
    pub offered_tier: IsolationTier,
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
    #[error("sandbox offers {offered} isolation but the policy requires {required}: {reason}")]
    TooWeak {
        offered: IsolationTier,
        required: IsolationTier,
        reason: String,
    },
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

    pub fn authorize(
        &self,
        request: &IsolationRequest,
    ) -> Result<IsolationDecision, IsolationDenial> {
        let decision = self
            .evaluate(request)
            .map_err(IsolationDenial::NoDecision)?;
        if request.offered_tier < decision.required_tier {
            return Err(IsolationDenial::TooWeak {
                offered: request.offered_tier,
                required: decision.required_tier,
                reason: decision.reason,
            });
        }
        Ok(decision)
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
