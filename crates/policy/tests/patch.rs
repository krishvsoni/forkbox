#![allow(clippy::unwrap_used)]

use forkbox_core::isolation::Trust;
use forkbox_policy::{IsolationRequest, PatchPolicy, PatchPolicyError};

const SHIPPED: &str = include_str!("../../../harness/policies/patch.rego");
const HEADER: &str = "package forkbox.patch\nimport rego.v1\n";

fn judge(rego: &str, tenant: &str, files: &[&str]) -> Result<Vec<String>, PatchPolicyError> {
    let run = IsolationRequest {
        tenant: tenant.into(),
        workflow: "patch".into(),
        trust: Trust::Hostile,
    };
    let files: Vec<String> = files.iter().map(|file| (*file).to_owned()).collect();
    let blocked = PatchPolicy::parse("patch.rego", rego.into())?.blocked(&run, &files)?;
    Ok(blocked.into_iter().map(|file| file.reason).collect())
}

#[test]
fn the_shipped_policy_blocks_files_that_run_by_themselves() {
    for (reason, paths) in [
        (
            "git or repository automation",
            &[
                ".github/workflows/x.yml",
                "packages/a/.GitHub/workflows/x.yml",
                "sub/.gitlab-ci.yml",
                ".gitattributes",
                ".githooks/pre-push",
            ][..],
        ),
        (
            "ci workflow",
            &[
                ".travis.yml",
                ".circleci/config.yml",
                ".buildkite/pipeline.yml",
                "bitbucket-pipelines.yml",
                "ci/Jenkinsfile.release",
                "docs/CODEOWNERS",
            ],
        ),
        (
            "hook",
            &[
                ".husky/pre-commit",
                ".pre-commit-config.yaml",
                "lefthook.yml",
                ".vscode/tasks.json",
                ".devcontainer/devcontainer.json",
                ".claude/settings.json",
                ".mcp.json",
                "scripts/postinstall.js",
                "hooks/pre-push.sh",
            ],
        ),
        (
            "build",
            &[
                "package.json",
                "app/package-lock.json",
                "Makefile",
                "justfile",
                "build.rs",
                ".cargo/config.toml",
                "vite.config.ts",
                "pom.xml",
                "app/build.gradle.kts",
                "setup.py",
                "requirements-dev.txt",
                "Dockerfile.prod",
                "docker-compose.override.yml",
                "compose.yaml",
                "scripts/build.sh",
            ],
        ),
    ] {
        for path in paths {
            let found = judge(SHIPPED, "local", &["src/a.js", path]).unwrap();
            assert!(found.contains(&reason.to_owned()), "{path}: {found:?}");
        }
    }
}

#[test]
fn the_shipped_policy_leaves_ordinary_source_alone() {
    let ordinary = [
        "src/amount.js",
        "src/build/index.ts",
        "src/install/mod.rs",
        "src/config.ts",
        "test/amount.test.js",
        "docs/makefile-guide.md",
        "README.md",
        "src/hooks/useCart.ts",
        "src/compose.ts",
        "data/settings.json",
    ];
    assert_eq!(judge(SHIPPED, "local", &ordinary).unwrap(), [""; 0]);
}

#[test]
fn a_policy_can_decide_by_tenant() {
    let rego = format!(
        "{HEADER}decision := {{\"blocked\": blocked}}\n\
         blocked contains {{\"path\": path, \"reason\": \"frozen\"}} if {{\n\
         input.tenant == \"t1\"\nsome path in input.files\n}}\n"
    );
    assert_eq!(judge(&rego, "t1", &["a"]).unwrap(), ["frozen"]);
    assert_eq!(judge(&rego, "t2", &["a"]).unwrap(), [""; 0]);
}

#[test]
fn a_policy_without_one_clear_answer_denies() {
    for body in [
        "",
        "decision := true",
        "decision := {}",
        "decision := {\"blocked\": [\"a\"]}",
        "decision := {\"blocked\": []} if input.tenant == \"someone\"",
    ] {
        let result = judge(&format!("{HEADER}{body}\n"), "local", &["a"]);
        assert!(
            matches!(result, Err(PatchPolicyError::NoDecision(_))),
            "{body}"
        );
    }
    assert!(matches!(
        judge("package", "local", &[]),
        Err(PatchPolicyError::Invalid(_))
    ));
}
