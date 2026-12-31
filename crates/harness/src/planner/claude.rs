use anthropic::Client;
use anthropic::types::beta::messages::{
    BetaCacheControl, BetaEffortLevel, BetaFallbacksParam, BetaMessage, BetaMessageParam,
    BetaOutputConfig, BetaStopReason, BetaThinkingConfigAdaptive, BetaTool,
    BetaToolResultBlockParam, BetaToolUseBlock, MessageCreateParams,
};
use async_trait::async_trait;
use forkbox_policy::{CommandProposal, Proposal};
use schemars::JsonSchema;
use serde::Deserialize;

use super::{Briefing, Observation, Planner, PlannerError, ProposedCall};

const MODEL: &str = "claude-opus-5-6";
const MAX_TOKENS: i64 = 64_000;
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunCommand {
    #[schemars(
        description = "Bare program name, for example npm, node or git. There is no shell."
    )]
    program: String,
    #[schemars(description = "Arguments, one per element")]
    args: Vec<String>,
    #[schemars(description = "Directory relative to the repository root, empty for the root")]
    cwd: String,
    #[schemars(description = "Text piped to the program, for example a patch for git apply")]
    stdin: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LoadSkill {
    #[schemars(description = "Name from the skill list")]
    name: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SealNetwork {}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Finish {
    #[schemars(description = "What changed, what was verified and what is still uncertain")]
    summary: String,
}

pub struct ClaudePlanner {
    client: Client,
    params: MessageCreateParams,
}

impl ClaudePlanner {
    pub fn from_env(briefing: Briefing) -> Result<Self, PlannerError> {
        let client = Client::from_env().map_err(|error| PlannerError::Api(error.to_string()))?;
        Ok(Self::new(client, briefing))
    }

    pub fn new(client: Client, briefing: Briefing) -> Self {
        let question = BetaMessageParam::user(briefing.task);
        let params = MessageCreateParams::new(MODEL, [question], MAX_TOKENS)
            .system(briefing.system)
            .thinking(BetaThinkingConfigAdaptive::new())
            .output_config(BetaOutputConfig::new().effort(BetaEffortLevel::High))
            .cache_control(BetaCacheControl::ephemeral())
            .add_beta(FALLBACK_BETA)
            .fallbacks(BetaFallbacksParam::Default)
            .add_tool(tool::<RunCommand>(
                "run_command",
                "Run one allowlisted program inside the sandbox",
            ))
            .add_tool(tool::<LoadSkill>(
                "load_skill",
                "Read a skill, or one of its references as skill/topic",
            ))
            .add_tool(tool::<SealNetwork>(
                "seal_network",
                "Permanently disconnect the sandbox from the network and enter the test phase",
            ))
            .add_tool(tool::<Finish>(
                "finish",
                "End the run and hand over the working tree",
            ));
        Self { client, params }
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

fn tool<T: JsonSchema>(name: &str, description: &str) -> BetaTool {
    BetaTool::for_type::<T>(name)
        .description(description)
        .eager_input_streaming(true)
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
        proposal: parse(call),
    }
}

fn parse(call: &BetaToolUseBlock) -> Result<Proposal, String> {
    let invalid = |error: anthropic::error::ParseJsonError| format!("invalid input: {error}");
    match call.name.as_str() {
        "run_command" => call
            .parse_input::<RunCommand>()
            .map(|input| {
                Proposal::RunCommand(CommandProposal {
                    program: input.program,
                    args: input.args,
                    cwd: input.cwd,
                    stdin: input.stdin,
                })
            })
            .map_err(invalid),
        "load_skill" => call
            .parse_input::<LoadSkill>()
            .map(|input| Proposal::LoadSkill { name: input.name })
            .map_err(invalid),
        "seal_network" => call
            .parse_input::<SealNetwork>()
            .map(|SealNetwork {}| Proposal::SealNetwork)
            .map_err(invalid),
        "finish" => call
            .parse_input::<Finish>()
            .map(|input| Proposal::Finish {
                summary: input.summary,
            })
            .map_err(invalid),
        _ => Err("unknown tool".to_owned()),
    }
}
