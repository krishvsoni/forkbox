use anthropic::Client;
use anthropic::types::beta::messages::{
    BetaCacheControl, BetaEffortLevel, BetaFallbacksParam, BetaMessage, BetaMessageParam,
    BetaOutputConfig, BetaStopReason, BetaThinkingConfigAdaptive, BetaTool, BetaToolInputSchema,
    BetaToolResultBlockParam, BetaToolUseBlock, MessageCreateParams,
};
use async_trait::async_trait;

use super::settings::Effort;
use super::tools;
use super::{Briefing, Observation, Planner, PlannerError, ProposedCall};

const MAX_TOKENS: i64 = 64_000;
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
const WITHOUT_THINKING: &str = "claude-haiku-4";
const WITH_FALLBACKS: [&str; 3] = ["claude-fable-5-", "claude-opus-5", "claude-sonnet-5-"];

struct Support {
    thinking: bool,
    fallbacks: bool,
}

impl Support {
    fn of(model: &str) -> Self {
        Self {
            thinking: !model.starts_with(WITHOUT_THINKING),
            fallbacks: WITH_FALLBACKS
                .iter()
                .any(|family| model.starts_with(family)),
        }
    }
}

pub struct ClaudePlanner {
    client: Client,
    name: String,
    params: MessageCreateParams,
}

impl ClaudePlanner {
    pub fn from_env(
        model: &str,
        effort: Option<Effort>,
        briefing: Briefing,
    ) -> Result<Self, PlannerError> {
        let client = Client::from_env().map_err(|error| PlannerError::Api(error.to_string()))?;
        Ok(Self::new(client, model, effort, briefing))
    }

    pub fn new(client: Client, model: &str, effort: Option<Effort>, briefing: Briefing) -> Self {
        let support = Support::of(model);
        let question = BetaMessageParam::user(briefing.task);
        let mut params = MessageCreateParams::new(model, [question], MAX_TOKENS)
            .system(briefing.system)
            .cache_control(BetaCacheControl::ephemeral());
        if support.thinking {
            params = params.thinking(BetaThinkingConfigAdaptive::new());
            if let Some(effort) = effort {
                params = params.output_config(BetaOutputConfig::new().effort(level(effort)));
            }
        }
        if support.fallbacks {
            params = params
                .add_beta(FALLBACK_BETA)
                .fallbacks(BetaFallbacksParam::Default);
        }
        for tool in tools::all() {
            params = params.add_tool(
                BetaTool::new(tool.name, BetaToolInputSchema::from_raw(tool.schema))
                    .description(tool.description)
                    .eager_input_streaming(true),
            );
        }
        Self {
            client,
            name: model.to_owned(),
            params,
        }
    }

    async fn ask(&self) -> Result<BetaMessage, PlannerError> {
        let api = |error: String| PlannerError::Api(error);
        self.client
            .beta()
            .messages()
            .create_stream(&self.params)
            .accumulate()
            .await
            .map_err(|error| api(error.to_string()))?
            .final_message()
            .await
            .map_err(|error| api(error.to_string()))
    }
}

#[async_trait]
impl Planner for ClaudePlanner {
    fn model(&self) -> &str {
        &self.name
    }

    async fn next(
        &mut self,
        observations: Vec<Observation>,
    ) -> Result<Vec<ProposedCall>, PlannerError> {
        if !observations.is_empty() {
            let results: Vec<_> = observations.into_iter().map(tool_result).collect();
            self.params.messages.push(BetaMessageParam::user(results));
        }
        loop {
            let mut reply = self.ask().await?;
            drop_refused_attempt(&mut reply);
            let paused = match &reply.stop_reason {
                Some(BetaStopReason::ToolUse | BetaStopReason::EndTurn) => false,
                Some(BetaStopReason::PauseTurn) => true,
                other => return Err(PlannerError::Stopped(format!("{other:?}"))),
            };
            let calls = reply.tool_uses().map(propose).collect();
            self.params.messages.push(reply.into());
            if !paused {
                return Ok(calls);
            }
        }
    }
}

fn level(effort: Effort) -> BetaEffortLevel {
    match effort {
        Effort::Low => BetaEffortLevel::Low,
        Effort::Medium => BetaEffortLevel::Medium,
        Effort::High => BetaEffortLevel::High,
        Effort::Xhigh => BetaEffortLevel::XHigh,
    }
}

fn tool_result(observation: Observation) -> BetaToolResultBlockParam {
    BetaToolResultBlockParam::new(observation.call_id)
        .content(observation.text)
        .is_error(observation.is_error)
}

fn drop_refused_attempt(reply: &mut BetaMessage) {
    let fallback = reply
        .content
        .iter()
        .rposition(|block| block.kind() == "fallback");
    let mut index = 0;
    reply.content.retain(|block| {
        let refused = fallback.is_some_and(|fallback| index < fallback);
        index += 1;
        !(refused && matches!(block.kind(), "thinking" | "redacted_thinking" | "tool_use"))
    });
}

fn propose(call: &BetaToolUseBlock) -> ProposedCall {
    ProposedCall {
        id: call.id.clone(),
        proposal: tools::parse(&call.name, &call.input.to_string()),
    }
}
