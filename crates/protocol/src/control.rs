use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub session: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub session: String,
    pub id: u64,
    pub call: Call,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "method",
    content = "params",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Call {
    RunCmd(RunCmd),
    Status,
    Stop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCmd {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub stdin: Option<String>,
    pub timeout_ms: u64,
    pub output_limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub session: String,
    pub id: u64,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Outcome {
    Completed(CommandOutput),
    Failed { reason: String },
    Ready,
    Stopping,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
}

impl CommandOutput {
    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepts(call: &str) -> bool {
        let request = format!(r#"{{"session":"ses_1","id":1,"call":{call}}}"#);
        serde_json::from_str::<Request>(&request).is_ok()
    }

    #[test]
    fn only_three_methods_exist() {
        let run = r#"{"method":"run_cmd","params":{"program":"node","args":[],"cwd":"","stdin":null,"timeout_ms":1,"output_limit":1}}"#;
        assert!(accepts(run));
        assert!(accepts(r#"{"method":"status"}"#));
        assert!(accepts(r#"{"method":"stop"}"#));
        for method in ["read_file", "shell", "RunCmd", ""] {
            assert!(!accepts(&format!(r#"{{"method":"{method}"}}"#)), "{method}");
        }
    }

    #[test]
    fn unknown_fields_are_refused_at_every_level() {
        assert!(!accepts(r#"{"method":"status","root":true}"#));
        assert!(!accepts(
            r#"{"method":"run_cmd","params":{"program":"node","args":[],"cwd":"","stdin":null,"timeout_ms":1,"output_limit":1,"user":"root"}}"#
        ));
        let outcome = r#"{"kind":"ready","granted":["host"]}"#;
        assert!(serde_json::from_str::<Outcome>(outcome).is_err());
    }
}
