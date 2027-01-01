#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::future::{Future, pending, ready};
use std::sync::Arc;

use forkbox_core::identity::{OperatorId, TenantId};
use forkbox_core::isolation::{IsolationTier, Trust};
use forkbox_harness::{
    Backends, Config, Publication, PublishTarget, RunError, RunPlan, RunReport, ScriptedPlanner,
    SkillLibrary, Verdict, Workflow, execute,
};
use forkbox_policy::{IsolationPolicy, PatchPolicy};
use forkbox_protocol::control::CommandOutput;
use support::{FakeDriver, NoUpstream, NoVault, harness_root};

const PATCH: &str = "diff --git a/src/a.js b/src/a.js\nindex 1..2 100644\n--- a/src/a.js\n\
                     +++ b/src/a.js\n@@ -1 +1 @@\n-old\n+new\n";

struct Lab {
    directory: tempfile::TempDir,
    driver: FakeDriver,
    others: Vec<FakeDriver>,
    trust: Trust,
    publish: Option<PublishTarget>,
}

impl Lab {
    fn new(artifact: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("source")).unwrap();
        std::fs::write(directory.path().join("source/a.js"), "old\n").unwrap();
        Self {
            directory,
            driver: FakeDriver::new(artifact),
            others: Vec::new(),
            trust: Trust::Hostile,
            publish: None,
        }
    }

    async fn run(&self, script: &str) -> Result<RunReport, RunError> {
        self.run_until(script, pending()).await
    }

    async fn run_until(
        &self,
        script: &str,
        interrupt: impl Future<Output = ()>,
    ) -> Result<RunReport, RunError> {
        let root = harness_root();
        let plan = RunPlan {
            config: Config::load(&root.join("policies/default.toml")).unwrap(),
            workflow: Workflow::load(&root.join("workflows/patch.toml")).unwrap(),
            skills: SkillLibrary::load(&root.join("skills")).unwrap(),
            tenant: TenantId::parse("local").unwrap(),
            operator: OperatorId::parse("dev_19").unwrap(),
            trust: self.trust,
            source: self.directory.path().join("source"),
            isolation: IsolationPolicy::parse(
                "isolation.rego",
                std::fs::read_to_string(root.join("policies/isolation.rego")).unwrap(),
            )
            .unwrap(),
            patches: PatchPolicy::parse(
                "patch.rego",
                std::fs::read_to_string(root.join("policies/patch.rego")).unwrap(),
            )
            .unwrap(),
            output_root: self.directory.path().join("runs"),
            publish: self.publish.clone(),
        };
        let mut planner = ScriptedPlanner::parse(script).unwrap();
        let backends = Backends {
            drivers: std::iter::once(&self.driver)
                .chain(&self.others)
                .map(|driver| driver as _)
                .collect(),
            planner: &mut planner,
            vault: Arc::new(NoVault),
            upstream: Arc::new(NoUpstream),
        };
        execute(&plan, backends, interrupt).await
    }

    fn record(&self, file: &str) -> String {
        let run = std::fs::read_dir(self.directory.path().join("runs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        std::fs::read_to_string(run.path().join(file)).unwrap()
    }

    fn stages(&self) -> Vec<String> {
        self.record("host.jsonl")
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter_map(|row| row["stage"].as_str().map(ToOwned::to_owned))
            .collect()
    }

    fn tail(&self) -> Vec<String> {
        let calls = self.driver.calls();
        let relevant = |call: &String| !call.starts_with("run ") && call != "egress closed";
        calls.into_iter().filter(relevant).collect()
    }
}

#[tokio::test]
async fn delivers_an_untrusted_patch_through_every_stage() {
    let lab = Lab::new(PATCH);
    let report = lab
        .run(r#"[[{"action":"load_skill","name":"repair"}],[{"action":"finish","summary":"ok"}]]"#)
        .await
        .unwrap();
    let Verdict::Delivered {
        result: patch,
        files,
    } = report.verdict
    else {
        panic!("{:?}", report.verdict);
    };
    assert_eq!(files, ["src/a.js"]);
    assert_eq!(std::fs::read_to_string(patch).unwrap(), PATCH);
    assert_eq!(
        lab.stages(),
        [
            "launch",
            "import",
            "prepare",
            "agent",
            "seal",
            "verify",
            "collect",
            "stop",
            "revoke",
            "export",
            "terminate",
            "wipe",
            "confirm",
            "release"
        ]
    );
    assert_eq!(
        lab.tail(),
        ["launch", "import", "stop", "export", "destroy"]
    );
}

#[tokio::test]
async fn tests_only_run_after_egress_is_closed() {
    let lab = Lab::new(PATCH);
    lab.run("[]").await.unwrap();
    let calls = lab.driver.calls();
    let position = |wanted: &str| calls.iter().position(|call| call == wanted).unwrap();
    assert!(position("egress closed") < position("run npm test"));
}

#[tokio::test]
async fn denied_proposals_never_reach_the_guest() {
    let lab = Lab::new(PATCH);
    lab.run(
        r#"[
            [{"action":"run_command","program":"sh","args":["-c","id"]}],
            [{"action":"seal_network"}],
            [{"action":"run_command","program":"npm","args":["ci"]}],
            [{"action":"load_skill","name":"../../secrets"}]
        ]"#,
    )
    .await
    .unwrap();
    let calls = lab.driver.calls();
    assert!(
        !calls
            .iter()
            .any(|call| call.starts_with("run sh") || call == "run npm ci")
    );
    let ledger = lab.record("host.jsonl");
    assert_eq!(ledger.matches("action_denied").count(), 3);
    let signed = ledger.matches("\"operator\":\"dev_19\"").count();
    assert_eq!(signed, ledger.lines().count());
}

#[tokio::test]
async fn protected_files_are_rejected_after_a_clean_teardown() {
    let lab = Lab::new(&PATCH.replace("src/a.js", ".github/workflows/ci.yml"));
    let report = lab.run("[]").await.unwrap();
    assert!(matches!(report.verdict, Verdict::Rejected { .. }));
    assert!(!report.directory.join("patch.untrusted.diff").exists());
    assert_eq!(lab.stages().last().unwrap(), "release");
}

fn container() -> FakeDriver {
    let mut driver = FakeDriver::new(PATCH);
    driver.tier = IsolationTier::Container;
    driver
}

#[tokio::test]
async fn hostile_code_never_falls_back_to_a_weaker_tier() {
    let mut lab = Lab::new(PATCH);
    lab.driver.usable = false;
    lab.others.push(container());
    for trust in [Trust::Hostile, Trust::Untrusted] {
        lab.trust = trust;
        let error = lab.run("[]").await.unwrap_err();
        assert!(matches!(error, RunError::Placement(_)), "{error}");
        assert!(error.to_string().contains("container is too weak"));
    }
    assert!(lab.driver.calls().is_empty() && lab.others[0].calls().is_empty());
}

#[tokio::test]
async fn trusted_code_gets_the_lightest_usable_tier() {
    let mut lab = Lab::new(PATCH);
    lab.trust = Trust::Trusted;
    lab.others.push(container());
    let report = lab.run("[]").await.unwrap();
    assert_eq!(report.tier, IsolationTier::Container);
    assert!(lab.driver.calls().is_empty());

    let mut lab = Lab::new(PATCH);
    lab.trust = Trust::Trusted;
    lab.others.push(container());
    lab.others[0].usable = false;
    let report = lab.run("[]").await.unwrap();
    assert_eq!(report.tier, IsolationTier::MicroVm);
}

#[tokio::test]
async fn untrusted_code_gets_a_micro_vm_when_no_user_space_kernel_exists() {
    let mut lab = Lab::new(PATCH);
    lab.trust = Trust::Untrusted;
    lab.others.push(container());
    let report = lab.run("[]").await.unwrap();
    assert_eq!(report.tier, IsolationTier::MicroVm);
    assert!(
        lab.record("host.jsonl")
            .contains("\"required_tier\":\"user_space_kernel\"")
    );
}

#[tokio::test]
async fn interrupted_and_failed_runs_are_destroyed_without_an_export() {
    let lab = Lab::new(PATCH);
    let result = lab.run_until("[]", ready(())).await;
    assert!(matches!(result, Err(RunError::Interrupted)));
    assert_eq!(lab.tail().last().unwrap(), "destroy");
    assert!(!lab.driver.calls().contains(&"export".to_owned()));

    let mut lab = Lab::new(PATCH);
    lab.driver.respond = |_| Some(CommandOutput::default());
    assert!(matches!(lab.run("[]").await, Err(RunError::Agent(_))));
    assert_eq!(lab.tail(), ["launch", "import", "stop", "destroy"]);
}

#[tokio::test(start_paused = true)]
async fn a_silent_guest_is_cut_off_by_the_host() {
    let mut lab = Lab::new(PATCH);
    lab.driver.respond = |_| None;
    assert!(matches!(lab.run("[]").await, Err(RunError::Agent(_))));
    assert_eq!(lab.tail().last().unwrap(), "destroy");
}

#[tokio::test]
async fn unconfirmed_cleanup_is_an_error() {
    let mut lab = Lab::new(PATCH);
    lab.driver.leaks = true;
    assert!(matches!(
        lab.run("[]").await,
        Err(RunError::Teardown { .. })
    ));
    assert!(lab.record("host.jsonl").contains("teardown_failed"));
    assert_eq!(lab.stages().last().unwrap(), "wipe");
    assert!(!lab.record("host.jsonl").contains("sandbox_destroyed"));
}

#[tokio::test]
async fn guest_output_is_scrubbed_and_kept_out_of_host_telemetry() {
    let mut lab = Lab::new(PATCH);
    lab.driver.respond = |_| {
        Some(CommandOutput {
            exit_code: Some(0),
            stdout: format!("guest-marker AKIA{}", "ABCDEFGHIJKLMNOP"),
            ..CommandOutput::default()
        })
    };
    lab.run("[]").await.unwrap();
    let guest = lab.record("guest.untrusted.jsonl");
    assert!(guest.contains("guest-marker [redacted:aws_access_key]"));
    assert!(!lab.record("host.jsonl").contains("guest-marker"));
}

fn publishing(artifact: &str) -> Lab {
    let mut lab = Lab::new(artifact);
    let target = PublishTarget::parse("https://git.example.com/team/sdk", "main", "fix/cents");
    lab.publish = Some(target.unwrap());
    lab
}

#[tokio::test]
async fn an_accepted_patch_is_pushed_from_a_second_sandbox() {
    let lab = publishing(PATCH);
    let report = lab.run("[]").await.unwrap();
    assert!(matches!(
        report.publication,
        Some(Publication::Pushed { .. })
    ));
    assert_eq!(
        lab.tail(),
        [
            "launch", "import", "stop", "export", "destroy", "launch", "import", "stop", "destroy"
        ]
    );
    let calls = lab.driver.calls();
    let first_end = calls.iter().position(|call| call == "destroy").unwrap();
    let pushes: Vec<usize> = (0..calls.len())
        .filter(|index| calls[*index].starts_with("run git push"))
        .collect();
    assert!(pushes.len() == 1 && pushes[0] > first_end, "{calls:?}");
    assert!(calls[pushes[0]].ends_with("HEAD:refs/heads/fix/cents"));
}

#[tokio::test]
async fn a_rejected_patch_or_a_failed_check_is_never_published() {
    let lab = publishing(&PATCH.replace("src/a.js", ".github/workflows/ci.yml"));
    let report = lab.run("[]").await.unwrap();
    assert!(matches!(
        report.publication,
        Some(Publication::Skipped { .. })
    ));

    let mut failing = publishing(PATCH);
    failing.driver.respond = |command| {
        Some(CommandOutput {
            exit_code: Some(i32::from(command.program == "npm")),
            ..CommandOutput::default()
        })
    };
    let report = failing.run("[]").await.unwrap();
    assert!(matches!(
        report.publication,
        Some(Publication::Skipped { .. })
    ));
    for lab in [lab, failing] {
        let launches = lab.driver.calls();
        assert_eq!(launches.iter().filter(|call| *call == "launch").count(), 1);
    }
}

#[tokio::test]
async fn the_agent_can_never_push() {
    let lab = publishing(PATCH);
    let script = r#"[[{"action":"run_command","program":"git","args":["push"]}]]"#;
    lab.run(script).await.unwrap();
    assert!(!lab.driver.calls().contains(&"run git push".to_owned()));
    assert!(lab.record("host.jsonl").contains("action_denied"));
}
