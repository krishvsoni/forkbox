#![allow(clippy::unwrap_used, clippy::panic)]

#[allow(dead_code)]
mod support;

use forkbox_harness::{Config, SkillLibrary, Workflow};
use forkbox_policy::{CommandProposal, Phase, PolicyGate, Proposal};
use support::harness_root;

const MAX_SKILL_BYTES: usize = 5000;

fn library() -> SkillLibrary {
    SkillLibrary::load(&harness_root().join("skills")).unwrap()
}

fn commands(text: &str) -> Vec<(Vec<Phase>, CommandProposal)> {
    let mut phases: Option<Vec<Phase>> = None;
    let mut found = Vec::new();
    for line in text.lines() {
        if let Some(tag) = line.strip_prefix("```") {
            phases = match (phases.is_some(), tag) {
                (true, "") => None,
                (false, "install") => Some(vec![Phase::Install]),
                (false, "test") => Some(vec![Phase::Test]),
                (false, "any") => Some(vec![Phase::Install, Phase::Test]),
                _ => panic!("unexpected fence {line:?}"),
            };
        } else if let Some(phases) = &phases {
            let mut words: Vec<String> = serde_json::from_str(line).unwrap();
            let command = CommandProposal {
                program: words.remove(0),
                args: words,
                cwd: String::new(),
                stdin: None,
            };
            found.push((phases.clone(), command));
        }
    }
    assert!(phases.is_none(), "unclosed fence");
    found
}

#[test]
fn every_command_in_a_skill_passes_the_shipped_policy() {
    let config = Config::load(&harness_root().join("policies/default.toml")).unwrap();
    let library = library();
    let gate = PolicyGate::new(config.commands, library.loadable());
    for name in library.names() {
        let commands = commands(library.instructions(&name).unwrap());
        assert!(!commands.is_empty(), "{name} shows no commands");
        for (phases, command) in commands {
            for phase in phases {
                let result = gate.authorize(phase, Proposal::RunCommand(command.clone()));
                assert!(
                    result.is_ok(),
                    "{name}, {phase} phase: {command:?} {result:?}"
                );
            }
        }
    }
}

#[test]
fn skills_stay_short_and_say_when_to_use_them() {
    let library = library();
    for name in library.names() {
        let size = library.instructions(&name).unwrap().len();
        assert!(size <= MAX_SKILL_BYTES, "{name} has {size} bytes");
    }
    for line in library.index().lines() {
        assert!(line.contains(" Use ") && line.len() <= 200, "{line}");
    }
}

#[test]
fn the_brief_introduces_every_skill_and_no_skill_links_to_a_missing_one() {
    let library = library();
    let workflow = Workflow::load(&harness_root().join("workflows/patch.toml")).unwrap();
    for name in library.names() {
        assert!(
            workflow.brief.contains(&name),
            "the brief never mentions {name}"
        );
        let text = library.instructions(&name).unwrap();
        for before in text.split("` skill").filter(|part| part.len() < text.len()) {
            let linked = before.rsplit('`').next().unwrap();
            let complete = text.contains(&format!("`{linked}` skill"));
            assert!(
                !complete || library.names().contains(linked),
                "{name} links to {linked}"
            );
        }
    }
}

#[test]
fn references_open_one_at_a_time_and_every_mention_exists() {
    let library = library();
    let loadable = library.loadable();
    let sheets: Vec<&str> = loadable
        .iter()
        .filter_map(|name| name.strip_prefix("security-fix/"))
        .collect();
    let topics = std::fs::read_to_string(harness_root().join("scripts/owasp-topics.txt")).unwrap();
    assert_eq!(sheets, topics.lines().collect::<Vec<_>>());
    for name in library.names() {
        let text = library.instructions(&name).unwrap();
        for quoted in text
            .split('`')
            .filter(|part| part.starts_with("security-fix/"))
        {
            assert!(loadable.contains(quoted), "{name} mentions {quoted}");
        }
    }
    let skill = library.open("security-fix").unwrap();
    assert!(skill.contains("xml-external-entity-prevention") && skill.len() < 12_000);
    let sheet = library
        .open("security-fix/sql-injection-prevention")
        .unwrap();
    assert!(sheet.starts_with("Reference material.") && sheet.contains("Prepared Statements"));
}

#[test]
fn the_gate_opens_only_known_references() {
    let config = Config::load(&harness_root().join("policies/default.toml")).unwrap();
    let gate = PolicyGate::new(config.commands, library().loadable());
    let load = |name: &str| gate.authorize(Phase::Test, Proposal::LoadSkill { name: name.into() });
    assert!(load("security-fix/logging").is_ok());
    for name in [
        "security-fix/../repair/SKILL",
        "security-fix/owasp/logging",
        "security-fix/LICENSE",
        "security-fix/",
        "repair/logging",
    ] {
        assert!(load(name).is_err(), "{name}");
    }
}
