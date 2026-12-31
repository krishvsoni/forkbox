use forkbox_protocol::control::RunCmd;
use serde::Deserialize;

use crate::gate::Denial;
use crate::proposal::{CommandProposal, Phase};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandPolicy {
    pub timeout_secs: u64,
    pub output_limit_bytes: usize,
    pub max_args: usize,
    pub max_arg_bytes: usize,
    pub max_stdin_bytes: usize,
    pub rules: Vec<CommandRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRule {
    pub program: String,
    pub phases: Vec<Phase>,
    #[serde(default)]
    pub subcommands: Vec<String>,
}

impl CommandPolicy {
    pub(crate) fn authorize(
        &self,
        phase: Phase,
        proposal: CommandProposal,
    ) -> Result<RunCmd, Denial> {
        self.check_rules(phase, &proposal)?;
        self.check_sizes(&proposal)?;
        if !is_relative_and_confined(&proposal.cwd) {
            return Err(Denial::CwdEscapesWorkspace);
        }
        Ok(RunCmd {
            program: proposal.program,
            args: proposal.args,
            cwd: proposal.cwd,
            stdin: proposal.stdin,
            timeout_ms: self.timeout_secs.saturating_mul(1000),
            output_limit: self.output_limit_bytes,
        })
    }

    fn check_rules(&self, phase: Phase, proposal: &CommandProposal) -> Result<(), Denial> {
        let mut denial = Denial::ProgramNotAllowed;
        for rule in &self.rules {
            if rule.program != proposal.program {
                continue;
            }
            if !rule.phases.contains(&phase) {
                if denial == Denial::ProgramNotAllowed {
                    denial = Denial::WrongPhase(phase);
                }
            } else if rule.allows_subcommand(proposal.args.first()) {
                return Ok(());
            } else {
                denial = Denial::SubcommandNotAllowed;
            }
        }
        Err(denial)
    }

    fn check_sizes(&self, proposal: &CommandProposal) -> Result<(), Denial> {
        if proposal.args.len() > self.max_args {
            return Err(Denial::TooManyArguments);
        }
        if proposal.args.iter().map(String::len).sum::<usize>() > self.max_arg_bytes {
            return Err(Denial::ArgumentsTooLarge);
        }
        if proposal.args.iter().any(|arg| arg.contains('\0')) {
            return Err(Denial::NulByte);
        }
        let stdin = proposal.stdin.as_ref().map_or(0, String::len);
        if stdin > self.max_stdin_bytes {
            return Err(Denial::StdinTooLarge);
        }
        Ok(())
    }
}

impl CommandRule {
    fn allows_subcommand(&self, requested: Option<&String>) -> bool {
        self.subcommands.is_empty()
            || requested.is_some_and(|requested| self.subcommands.contains(requested))
    }
}

fn is_relative_and_confined(cwd: &str) -> bool {
    let plain = |segment: &str| !segment.is_empty() && segment != "." && segment != "..";
    cwd.is_empty() || (!cwd.contains(['\0', '\\']) && cwd.split('/').all(plain))
}
