#![allow(clippy::unwrap_used)]

#[path = "support/files.rs"]
mod files;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use files::copy;
use tempfile::TempDir;

const PATIENCE: Duration = Duration::from_secs(60);
const TEARDOWN: [&str; 7] = [
    "stop",
    "revoke",
    "export",
    "terminate",
    "wipe",
    "confirm",
    "release",
];
const FULL_SIZE: &str = "cpus = 2";

struct Lab {
    root: PathBuf,
    scratch: TempDir,
}

struct Running {
    command: Child,
    sandbox: String,
}

impl Lab {
    fn new() -> Self {
        Self {
            root: Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
            scratch: tempfile::tempdir().unwrap(),
        }
    }

    fn forkbox(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_forkbox"));
        command.current_dir(&self.root);
        command
    }

    fn run(&self, name: &str, trust: &str, script: &Path) -> Command {
        let mut command = self.forkbox();
        command
            .args(["run", "--source", "examples/fresh-start", "--task", "check"])
            .args(["--trust", trust, "--script"])
            .arg(script)
            .arg("--output")
            .arg(self.scratch.path().join(name));
        command
    }

    fn record(&self, name: &str, file: &str) -> String {
        let run = std::fs::read_dir(self.scratch.path().join(name))
            .ok()
            .and_then(|mut runs| runs.next())
            .and_then(Result::ok);
        run.and_then(|run| std::fs::read_to_string(run.path().join(file)).ok())
            .unwrap_or_default()
    }

    fn start_endless(&self, name: &str) -> Running {
        let script = self.scratch.path().join("endless.json");
        let wait = r#"[[{"action":"run_command","program":"node","args":["-e","setTimeout(()=>{},50000)"]}]]"#;
        std::fs::write(&script, wait).unwrap();
        let command = self
            .run(name, "hostile", &script)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_for("the agent to start", || {
            self.record(name, "host.jsonl")
                .contains("\"stage\":\"agent\"")
        });
        let sandbox = sandbox_of(&self.record(name, "host.jsonl"));
        Running { command, sandbox }
    }

    fn machine_count(&self, name: &str, state: &str) -> u64 {
        let output = self
            .forkbox()
            .args(["report", "--format", "prometheus", "--records"])
            .arg(self.scratch.path().join(name))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output));
        let before = format!("forkbox_sandboxes{{state=\"{state}\"}} ");
        field(&text(&output), &before, "\n").parse().unwrap()
    }

    fn sweep(&self) -> String {
        let output = self.forkbox().arg("sweep").output().unwrap();
        assert!(output.status.success(), "{}", text(&output));
        text(&output)
    }
}

fn text(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    format!("{stdout}\n{}", String::from_utf8_lossy(&output.stderr))
}

fn field(text: &str, before: &str, after: &str) -> String {
    let (_, rest) = text.split_once(before).unwrap();
    rest.split_once(after).unwrap().0.to_owned()
}

fn sandbox_of(record: &str) -> String {
    field(record, "\"sandbox\":\"", "\"").replace('_', "-")
}

fn wait_for(what: &str, mut happened: impl FnMut() -> bool) {
    let started = Instant::now();
    while !happened() {
        assert!(started.elapsed() < PATIENCE, "waited too long for {what}");
        sleep(Duration::from_millis(100));
    }
}

fn host(script: &str) -> String {
    let mut command = if cfg!(windows) {
        let mut command = Command::new("wsl.exe");
        command.args(["-d", "Ubuntu", "-u", "root", "--exec"]);
        command
    } else {
        let mut command = Command::new("sudo");
        command.arg("-n");
        command
    };
    let output = command.args(["sh", "-c", script]).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn traces(sandbox: &str) -> String {
    host(&format!(
        "cd /run/forkbox; ls -d ledger/{sandbox}* sandboxes/{sandbox}* jail/{sandbox}* \
         /sys/fs/cgroup/forkbox/{sandbox}* 2>/dev/null; ps -eo args | grep '^[^ ]*forkbox-vmm .*{}'",
        sandbox.replace('-', "_")
    ))
}

fn stages(host: &str) -> Vec<String> {
    host.lines()
        .filter(|line| line.contains("\"stage_entered\""))
        .map(|line| field(line, "\"stage\":\"", "\""))
        .collect()
}

fn assert_fresh_every_time(trust: &str, start: &str) {
    let lab = Lab::new();
    let plan = lab.root.join("examples/plans/fresh-start.json");
    let mut seen = BTreeSet::new();
    for name in ["first", "second", "third"] {
        let output = lab.run(name, trust, &plan).output().unwrap();
        assert!(output.status.success(), "{}", text(&output));
        let guest = lab.record(name, "guest.untrusted.jsonl");
        assert!(guest.contains("leftovers=0;"), "{guest}");
        for value in ["random=", "uuid=", "machine=", "name="] {
            let value = field(&guest, value, ";");
            assert!(value.len() > 8, "{guest}");
            assert!(seen.insert(value.clone()), "{value} came back");
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let clock: u64 = field(&guest, "clock=", ";").parse().unwrap();
        let drift = now.as_secs().abs_diff(clock / 1000);
        assert!(drift < 60, "the clock is off by {drift} seconds");

        let record = lab.record(name, "host.jsonl");
        assert!(
            record.contains(&format!("\"start\":\"{start}\"")),
            "{record}"
        );
        assert!(stages(&record).ends_with(&TEARDOWN.map(str::to_owned)));
        assert!(record.contains("\"event\":\"sandbox_destroyed\""));
        assert_eq!(traces(&sandbox_of(&record)), "");
    }
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn restored_micro_vms_share_no_randomness_identity_or_files() {
    assert_fresh_every_time("hostile", "restored");
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn other_tiers_start_fresh_as_well() {
    assert_fresh_every_time("untrusted", "booted");
    assert_fresh_every_time("trusted", "booted");
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_killed_command_leaves_nothing_behind() {
    let lab = Lab::new();
    let mut run = lab.start_endless("killed");
    assert!(traces(&run.sandbox).contains("ledger/"));
    run.command.kill().unwrap();
    run.command.wait().unwrap();
    wait_for("the cleanup", || traces(&run.sandbox).is_empty());
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_share_is_only_freed_after_an_orphan_is_really_gone() {
    let lab = Lab::new();
    let mut run = lab.start_endless("orphan");
    let sandbox = run.sandbox.clone();
    let removed = lab.machine_count("orphan", "removed_by_guard");
    let stuck_before = lab.machine_count("orphan", "stuck");
    assert!(lab.machine_count("orphan", "running") >= 1);
    assert!(!lab.sweep().contains(&sandbox), "a live sandbox was swept");

    let stuck = format!("/run/forkbox/sandboxes/{sandbox}/stuck");
    host(&format!(
        "mkdir {stuck} && mount -t tmpfs stuck {stuck}; pkill -KILL -f 'forkbox-vmm.*{}'",
        sandbox.replace('-', "_")
    ));
    run.command.kill().ok();
    run.command.wait().unwrap();
    assert!(!lab.sweep().contains(&sandbox));
    let left = traces(&sandbox);
    assert!(left.contains("ledger/"), "freed too early: {left}");
    assert_eq!(lab.machine_count("orphan", "abandoned"), 1);
    assert!(lab.machine_count("orphan", "stuck") > stuck_before);

    host(&format!("umount {stuck}"));
    assert!(lab.sweep().contains(&format!("removed {sandbox}")));
    assert_eq!(traces(&sandbox), "");
    assert_eq!(lab.machine_count("orphan", "abandoned"), 0);
    assert_eq!(lab.machine_count("orphan", "removed_by_guard"), removed + 1);
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_full_machine_refuses_another_sandbox() {
    let lab = Lab::new();
    let mut run = lab.start_endless("holder");
    let policies = lab.scratch.path().join("harness/policies");
    copy(
        &lab.root.join("harness"),
        &lab.scratch.path().join("harness"),
    );
    let usual = std::fs::read_to_string(policies.join("default.toml")).unwrap();
    assert!(usual.contains(FULL_SIZE));
    let every = format!("cpus = {}", host("nproc").trim());
    std::fs::write(
        policies.join("default.toml"),
        usual.replace(FULL_SIZE, &every),
    )
    .unwrap();

    let plan = lab.root.join("examples/plans/fresh-start.json");
    let mut second = lab.run("refused", "hostile", &plan);
    second
        .arg("--harness")
        .arg(lab.scratch.path().join("harness"));
    let refused = second.output().unwrap();
    run.command.kill().unwrap();
    run.command.wait().unwrap();
    wait_for("the cleanup", || traces(&run.sandbox).is_empty());
    assert!(!refused.status.success());
    assert!(
        text(&refused).contains("this machine is full"),
        "{}",
        text(&refused)
    );
    let record = lab.record("refused", "host.jsonl");
    assert_eq!(traces(&sandbox_of(&record)), "");
}
