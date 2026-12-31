use std::collections::BTreeSet;

use thiserror::Error;

use crate::command::CommandPolicy;
use crate::proposal::{HostAction, Phase, Proposal};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Denial {
    #[error("program is not on the allowlist")]
    ProgramNotAllowed,
    #[error("subcommand is not on the allowlist")]
    SubcommandNotAllowed,
    #[error("program is not allowed in the {0} phase")]
    WrongPhase(Phase),
    #[error("too many arguments")]
    TooManyArguments,
    #[error("arguments are too large")]
    ArgumentsTooLarge,
    #[error("argument contains a NUL byte")]
    NulByte,
    #[error("stdin is too large")]
    StdinTooLarge,
    #[error("cwd must be a plain relative path inside the repository")]
    CwdEscapesWorkspace,
    #[error("skill does not exist")]
    UnknownSkill,
    #[error("network is already sealed")]
    AlreadySealed,
}

#[derive(Debug)]
pub struct Approved<T>(T);

impl<T> Approved<T> {
    pub fn get(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

pub struct PolicyGate {
    commands: CommandPolicy,
    skills: BTreeSet<String>,
}

impl PolicyGate {
    pub fn new(commands: CommandPolicy, skills: BTreeSet<String>) -> Self {
        Self { commands, skills }
    }

    pub fn authorize(
        &self,
        phase: Phase,
        proposal: Proposal,
    ) -> Result<Approved<HostAction>, Denial> {
        let action = match proposal {
            Proposal::RunCommand(command) => {
                HostAction::RunCommand(self.commands.authorize(phase, command)?)
            }
            Proposal::LoadSkill { name } if self.skills.contains(&name) => {
                HostAction::LoadSkill { name }
            }
            Proposal::LoadSkill { .. } => return Err(Denial::UnknownSkill),
            Proposal::SealNetwork if phase == Phase::Install => HostAction::SealNetwork,
            Proposal::SealNetwork => return Err(Denial::AlreadySealed),
            Proposal::Finish { summary } => HostAction::Finish { summary },
        };
        Ok(Approved(action))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proposal::CommandProposal;

    fn gate() -> PolicyGate {
        let commands = toml::from_str(
            r#"
            timeout_secs = 60
            output_limit_bytes = 1024
            max_args = 4
            max_arg_bytes = 64
            max_stdin_bytes = 16
            rules = [
                { program = "npm", phases = ["install"], subcommands = ["ci"] },
                { program = "npm", phases = ["test"], subcommands = ["test"] },
                { program = "node", phases = ["install", "test"] },
            ]
            "#,
        )
        .unwrap();
        PolicyGate::new(commands, BTreeSet::from(["repair".to_owned()]))
    }

    fn command(program: &str, args: &[&str], cwd: &str) -> Proposal {
        Proposal::RunCommand(CommandProposal {
            program: program.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            cwd: cwd.to_owned(),
            stdin: None,
        })
    }

    fn denial(phase: Phase, proposal: Proposal) -> Denial {
        gate().authorize(phase, proposal).unwrap_err()
    }

    #[test]
    fn approves_a_listed_command_with_policy_limits() {
        let approved = gate()
            .authorize(Phase::Install, command("npm", &["ci"], "packages/a"))
            .unwrap();
        let HostAction::RunCommand(run) = approved.into_inner() else {
            panic!("expected a command");
        };
        assert_eq!(run.timeout_ms, 60_000);
        assert_eq!(run.output_limit, 1024);
    }

    #[test]
    fn denies_by_default() {
        let install = Phase::Install;
        assert_eq!(
            denial(install, command("sh", &[], "")),
            Denial::ProgramNotAllowed
        );
        assert_eq!(
            denial(install, command("/bin/node", &[], "")),
            Denial::ProgramNotAllowed
        );
        assert_eq!(
            denial(install, command("npm", &["publish"], "")),
            Denial::SubcommandNotAllowed
        );
        assert_eq!(
            denial(install, command("npm", &[], "")),
            Denial::SubcommandNotAllowed
        );
        assert_eq!(
            denial(Phase::Test, command("npm", &["ci"], "")),
            Denial::SubcommandNotAllowed
        );
    }

    #[test]
    fn rules_for_one_program_are_scoped_to_their_phase() {
        let gate = gate();
        let allowed = |phase, argument| gate.authorize(phase, command("npm", &[argument], ""));
        assert!(allowed(Phase::Install, "ci").is_ok());
        assert!(allowed(Phase::Install, "test").is_err());
        assert!(allowed(Phase::Test, "test").is_ok());
        assert!(allowed(Phase::Test, "ci").is_err());
    }

    #[test]
    fn denies_escaping_or_oversized_input() {
        for cwd in ["/etc", "..", "a/../b", "a//b", "a\\b"] {
            assert_eq!(
                denial(Phase::Test, command("node", &[], cwd)),
                Denial::CwdEscapesWorkspace,
                "{cwd}"
            );
        }
        let long = "x".repeat(65);
        assert_eq!(
            denial(Phase::Test, command("node", &[&long], "")),
            Denial::ArgumentsTooLarge
        );
        assert_eq!(
            denial(Phase::Test, command("node", &["a"; 5], "")),
            Denial::TooManyArguments
        );
        assert_eq!(
            denial(Phase::Test, command("node", &["\0"], "")),
            Denial::NulByte
        );
    }

    #[test]
    fn sealing_is_one_way() {
        assert!(
            gate()
                .authorize(Phase::Install, Proposal::SealNetwork)
                .is_ok()
        );
        assert_eq!(
            denial(Phase::Test, Proposal::SealNetwork),
            Denial::AlreadySealed
        );
    }
}
