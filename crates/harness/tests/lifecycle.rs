#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::future::{Future, pending, ready};
use std::sync::Arc;

use forkbox_core::identity::TenantId;
use forkbox_core::isolation::IsolationTier;
use forkbox_harness::{
    Backends, Config, RunError, RunPlan, RunReport, ScriptedPlanner, SkillLibrary, Verdict,
    Workflow, execute,
};
use forkbox_policy::{IsolationDenial, IsolationPolicy};
use forkbox_protocol::control::CommandOutput;
use support::{FakeDriver, NoUpstream, NoVault, harness_root};

const PATCH: &str = "diff --git a/src/a.js b/src/a.js\nindex 1..2 100644\n--- a/src/a.js\n\
                     +++ b/src/a.js\n@@ -1 +1 @@\n-old\n+new\n";

struct Lab {
    directory: tempfile::TempDir,
    driver: FakeDriver,
}

impl Lab {
    fn new(artifact: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("source")).unwrap();
        std::fs::write(directory.path().join("source/a.js"), "old\n").unwrap();
        Self {
            directory,
            driver: FakeDriver::new(artifact),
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
            tenant: TenantId::parse("t1").unwrap(),
            source: self.directory.path().join("source"),
            isolation: IsolationPolicy::parse(
                "isolation.rego",
                std::fs::read_to_string(root.join("policies/isolation.rego")).unwrap(),
            )
            .unwrap(),
            output_root: self.directory.path().join("runs"),
        };
        let mut planner = ScriptedPlanner::parse(script).unwrap();
        let backends = Backends {
            driver: &self.driver,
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
    let Verdict::Delivered { patch, files } = report.verdict else {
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
            "destroy",
            "confirmed"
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
    assert_eq!(lab.record("host.jsonl").matches("action_denied").count(), 3);
}

#[tokio::test]
async fn protected_files_are_rejected_after_a_clean_teardown() {
    let lab = Lab::new(&PATCH.replace("src/a.js", ".github/workflows/ci.yml"));
    let report = lab.run("[]").await.unwrap();
    assert!(matches!(report.verdict, Verdict::Rejected { .. }));
    assert!(!report.directory.join("patch.untrusted.diff").exists());
    assert_eq!(lab.stages().last().unwrap(), "confirmed");
}

#[tokio::test]
async fn refuses_a_driver_below_the_required_tier() {
    let mut lab = Lab::new(PATCH);
    lab.driver.tier = IsolationTier::SharedKernel;
    assert!(matches!(
        lab.run("[]").await,
        Err(RunError::Isolation(IsolationDenial::TooWeak { .. }))
    ));
    assert!(lab.driver.calls().is_empty());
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
    assert!(!lab.stages().contains(&"confirmed".to_owned()));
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
