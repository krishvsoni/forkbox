use forkbox_policy::{CommandProposal, Proposal};
use schemars::{JsonSchema, schema_for};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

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

pub(super) struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub schema: Value,
}

pub(super) fn all() -> [Tool; 4] {
    [
        Tool {
            name: "run_command",
            description: "Run one allowlisted program inside the sandbox",
            schema: schema::<RunCommand>(),
        },
        Tool {
            name: "load_skill",
            description: "Read a skill, or one of its references as skill/topic",
            schema: schema::<LoadSkill>(),
        },
        Tool {
            name: "seal_network",
            description: "Permanently disconnect the sandbox from the network and enter the test phase",
            schema: schema::<SealNetwork>(),
        },
        Tool {
            name: "finish",
            description: "End the run and hand over the working tree",
            schema: schema::<Finish>(),
        },
    ]
}

fn schema<T: JsonSchema>() -> Value {
    let mut schema = schema_for!(T).to_value();
    if let Some(keys) = schema.as_object_mut() {
        keys.remove("$schema");
        keys.remove("title");
        keys.entry("properties").or_insert_with(|| json!({}));
    }
    schema
}

pub(super) fn parse(name: &str, input: &str) -> Result<Proposal, String> {
    match name {
        "run_command" => read(input).map(|input: RunCommand| {
            Proposal::RunCommand(CommandProposal {
                program: input.program,
                args: input.args,
                cwd: input.cwd,
                stdin: input.stdin,
            })
        }),
        "load_skill" => {
            read(input).map(|input: LoadSkill| Proposal::LoadSkill { name: input.name })
        }
        "seal_network" => read(input).map(|SealNetwork {}| Proposal::SealNetwork),
        "finish" => read(input).map(|input: Finish| Proposal::Finish {
            summary: input.summary,
        }),
        _ => Err("unknown tool".to_owned()),
    }
}

fn read<T: DeserializeOwned>(input: &str) -> Result<T, String> {
    serde_json::from_str(input).map_err(|error| format!("invalid input: {error}"))
}
