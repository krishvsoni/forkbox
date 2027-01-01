use forkbox_core::isolation::{IsolationTier, Trust};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::rego::Rule;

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
    rule: Rule,
}

impl IsolationPolicy {
    pub fn parse(name: &str, rego: String) -> Result<Self, IsolationDenial> {
        Rule::parse(name, rego, DECISION)
            .map(|rule| Self { rule })
            .map_err(IsolationDenial::InvalidPolicy)
    }

    pub fn decide(&self, request: &IsolationRequest) -> Result<IsolationDecision, IsolationDenial> {
        self.rule
            .evaluate(request)
            .map_err(IsolationDenial::NoDecision)
    }
}
