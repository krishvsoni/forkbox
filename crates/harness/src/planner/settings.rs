use std::collections::BTreeMap;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

use super::{Briefing, ClaudePlanner, Planner, PlannerError, ResponsesPlanner};

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("model provider {name} is not configured; this harness has: {known}")]
    Unknown { name: String, known: String },
    #[error("model provider {provider} needs the variable {variable}")]
    MissingKey { provider: String, variable: String },
    #[error("model provider {0} needs an https address, or http on this machine")]
    Address(String),
    #[error(transparent)]
    Planner(#[from] PlannerError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort {
    Low,
    Medium,
    High,
    Xhigh,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "api", rename_all = "snake_case", deny_unknown_fields)]
pub enum Provider {
    AnthropicMessages {
        model: String,
        effort: Option<Effort>,
    },
    OpenaiResponses {
        url: Url,
        key: Option<String>,
        model: String,
        effort: Option<Effort>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSettings {
    #[serde(rename = "use")]
    pub chosen: String,
    pub providers: BTreeMap<String, Provider>,
}

impl ModelSettings {
    pub fn planner(
        &self,
        choice: Option<&str>,
        variable: impl Fn(&str) -> Option<String>,
        briefing: Briefing,
    ) -> Result<Box<dyn Planner>, ModelError> {
        let choice = choice.unwrap_or(&self.chosen);
        let (name, wanted) = match choice.split_once(':') {
            Some((name, model)) if !model.is_empty() => (name, Some(model)),
            _ => (choice.trim_end_matches(':'), None),
        };
        let provider = self
            .providers
            .get(name)
            .ok_or_else(|| ModelError::Unknown {
                name: name.to_owned(),
                known: self.names(),
            })?;
        match provider {
            Provider::AnthropicMessages { model, effort } => {
                let model = wanted.unwrap_or(model);
                Ok(Box::new(ClaudePlanner::from_env(model, *effort, briefing)?))
            }
            Provider::OpenaiResponses {
                url,
                key,
                model,
                effort,
            } => {
                if !is_private_enough(url) {
                    return Err(ModelError::Address(name.to_owned()));
                }
                let key = key
                    .as_deref()
                    .map(|key| read_key(name, key, &variable))
                    .transpose()?;
                let model = wanted.unwrap_or(model);
                let planner = ResponsesPlanner::new(url, key, model, *effort, &briefing)?;
                Ok(Box::new(planner))
            }
        }
    }

    fn names(&self) -> String {
        let names: Vec<&str> = self.providers.keys().map(String::as_str).collect();
        names.join(", ")
    }
}

fn read_key(
    provider: &str,
    name: &str,
    variable: &impl Fn(&str) -> Option<String>,
) -> Result<SecretString, ModelError> {
    variable(name)
        .map(|key| key.trim().to_owned())
        .filter(|key| !key.is_empty())
        .map(SecretString::from)
        .ok_or_else(|| ModelError::MissingKey {
            provider: provider.to_owned(),
            variable: name.to_owned(),
        })
}

fn is_private_enough(url: &Url) -> bool {
    let on_this_machine = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    url.scheme() == "https" || (url.scheme() == "http" && on_this_machine)
}
