#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use forkbox_harness::{
    Briefing, Config, ModelError, ModelSettings, Observation, Planner, PlannerError,
};
use forkbox_policy::Proposal;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const KEY: &str = "planted-model-key";

struct Asked {
    head: String,
    body: Value,
}

struct FakeService {
    address: String,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl FakeService {
    async fn start(answers: Vec<(&'static str, Value)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}/v1", listener.local_addr().unwrap());
        let asked: Arc<Mutex<Vec<Asked>>> = Arc::default();
        let seen = Arc::clone(&asked);
        tokio::spawn(async move {
            for (status, answer) in answers {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert!(stream.read_line(&mut head).await.unwrap() > 0);
                }
                let head = head.to_lowercase();
                let length = head.lines().find_map(|line| {
                    let length = line.strip_prefix("content-length: ")?;
                    length.parse().ok()
                });
                let mut body = vec![0; length.unwrap()];
                stream.read_exact(&mut body).await.unwrap();
                let body = serde_json::from_slice(&body).unwrap();
                seen.lock().unwrap().push(Asked { head, body });
                let answer = answer.to_string();
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        Self { address, asked }
    }

    fn settings(&self) -> ModelSettings {
        settings(&format!(
            "use = 'local'\n[providers.local]\napi = 'openai_responses'\nurl = '{}'\n\
             key = 'LOCAL_KEY'\nmodel = 'small:8b'\neffort = 'low'",
            self.address
        ))
    }

    fn planner(&self) -> Box<dyn Planner> {
        let key = |name: &str| (name == "LOCAL_KEY").then(|| KEY.to_owned());
        self.settings().planner(None, key, briefing()).unwrap()
    }
}

fn settings(text: &str) -> ModelSettings {
    toml::from_str(text).unwrap()
}

fn briefing() -> Briefing {
    Briefing {
        system: "brief".into(),
        task: "fix it".into(),
    }
}

fn call(id: &str, name: &str, arguments: &Value) -> Value {
    json!({
        "type": "function_call", "id": format!("fc_{id}"), "call_id": id,
        "name": name, "arguments": arguments.to_string(), "status": "completed"
    })
}

fn completed(output: &Value) -> (&'static str, Value) {
    ("200 OK", json!({ "status": "completed", "output": output }))
}

#[tokio::test]
async fn any_responses_service_can_drive_the_agent() {
    let thought = json!({ "type": "reasoning", "id": "rs_1", "encrypted_content": "opaque" });
    let command = json!({ "program": "npm", "args": ["test"], "cwd": "", "stdin": null });
    let first = json!([
        thought,
        call("a", "run_command", &command),
        call("b", "run_command", &json!({ "program": 7 })),
        call("c", "delete_host", &json!({})),
    ]);
    let service = FakeService::start(vec![
        completed(&first),
        completed(&json!([call("d", "finish", &json!({ "summary": "done" }))])),
    ])
    .await;
    let mut planner = service.planner();
    assert_eq!(planner.model(), "small:8b");

    let calls = planner.next(vec![]).await.unwrap();
    let Ok(Proposal::RunCommand(command)) = &calls[0].proposal else {
        panic!("{calls:?}");
    };
    assert_eq!((command.program.as_str(), &command.stdin), ("npm", &None));
    assert!(calls[1].proposal.is_err());
    assert!(calls[2].proposal.is_err());

    let observations = calls.iter().map(|call| Observation {
        call_id: call.id.clone(),
        text: format!("answer to {}", call.id),
        is_error: false,
    });
    let calls = planner.next(observations.collect()).await.unwrap();
    let summary = "done".to_owned();
    assert_eq!(calls[0].proposal, Ok(Proposal::Finish { summary }));

    let asked = service.asked.lock().unwrap();
    assert!(asked[0].head.starts_with("post /v1/responses "));
    assert!(asked[0].head.contains(&format!("bearer {KEY}")));
    let body = &asked[0].body;
    assert_eq!(body["model"], "small:8b");
    assert_eq!(body["store"], false);
    assert_eq!(body["reasoning"]["effort"], "low");
    assert_eq!(body["instructions"], "brief");
    for tool in body["tools"].as_array().unwrap() {
        assert!(tool["parameters"]["properties"].is_object(), "{tool}");
    }
    let history = asked[1].body["input"].as_array().unwrap();
    assert_eq!(history.len(), 1 + 4 + 3);
    assert_eq!(history[0], asked[0].body["input"][0]);
    assert_eq!(history[1..5], *first.as_array().unwrap());
    assert_eq!(history[5]["type"], "function_call_output");
    assert_eq!(history[5]["call_id"], "a");
}

#[tokio::test]
async fn never_acts_on_an_unfinished_or_refused_answer() {
    let seal = call("a", "seal_network", &json!({}));
    let refusal = json!({ "type": "message", "content": [{ "type": "refusal", "refusal": "no" }] });
    for answer in [
        json!({
            "status": "incomplete", "output": [seal],
            "incomplete_details": { "reason": "max_output_tokens" }
        }),
        json!({ "status": "failed", "output": [seal], "error": { "message": "broken" } }),
        json!({ "status": "completed", "output": [refusal, seal] }),
        json!({ "output": [seal] }),
    ] {
        let service = FakeService::start(vec![("200 OK", answer.clone())]).await;
        let result = service.planner().next(vec![]).await;
        assert!(matches!(result, Err(PlannerError::Stopped(_))), "{answer}");
    }
}

#[tokio::test]
async fn busy_services_are_asked_again_and_other_errors_are_not() {
    let busy = json!({ "error": { "message": "slow down" } });
    let service = FakeService::start(vec![
        ("429 Too Many Requests\r\nretry-after: 0", busy.clone()),
        ("503 Service Unavailable\r\nretry-after: 0", busy),
        completed(&json!([])),
    ])
    .await;
    assert!(service.planner().next(vec![]).await.unwrap().is_empty());
    assert_eq!(service.asked.lock().unwrap().len(), 3);

    let echo = json!({ "error": { "message": format!("bad key {KEY}\u{1b}[2J") } });
    let service = FakeService::start(vec![("401 Unauthorized", echo)]).await;
    let error = service.planner().next(vec![]).await.unwrap_err();
    let text = error.to_string();
    assert!(text.contains("bad key [redacted]"), "{text}");
    assert!(!text.contains(KEY) && !text.contains('\u{1b}'), "{text}");
}

#[tokio::test]
async fn a_redirect_never_carries_the_key_away() {
    let elsewhere = FakeService::start(vec![completed(&json!([]))]).await;
    let moved: &'static str = Box::leak(
        format!("307 Moved\r\nlocation: {}/responses", elsewhere.address).into_boxed_str(),
    );
    let service = FakeService::start(vec![(moved, json!({}))]).await;
    assert!(service.planner().next(vec![]).await.is_err());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(elsewhere.asked.lock().unwrap().is_empty());
}

#[test]
fn a_wrong_provider_address_or_key_is_explained_before_anything_is_sent() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../harness"));
    let shipped = Config::load(&root.join("policies/default.toml")).unwrap();
    let choose = |choice: &str| {
        let chosen = shipped.model.planner(Some(choice), |_| None, briefing());
        chosen.err().unwrap()
    };
    assert!(choose("openai").to_string().contains("OPENAI_API_KEY"));
    assert!(choose("xai:grok-4.7").to_string().contains("XAI_API_KEY"));
    let unknown = choose("gemini").to_string();
    assert!(unknown.contains("anthropic, openai, xai"), "{unknown}");

    for (choice, model) in [
        ("openai", "gpt-6.3-astra"),
        ("openai:", "gpt-6.3-astra"),
        ("openai:gpt-6.1-sol", "gpt-6.1-sol"),
        ("xai", "grok-4.7"),
    ] {
        let key = |_: &str| Some(KEY.to_owned());
        let planner = shipped.model.planner(Some(choice), key, briefing());
        assert_eq!(planner.unwrap().model(), model);
    }

    for (url, accepted) in [
        ("http://127.0.0.1:11434/v1", true),
        ("http://localhost:11434/v1", true),
        ("http://models.example.com/v1", false),
        ("http://localhost.example.com/v1", false),
        ("file:///v1", false),
    ] {
        let text = format!(
            "use = 'x'\n[providers.x]\napi = 'openai_responses'\nurl = '{url}'\nmodel = 'm'"
        );
        let result = settings(&text).planner(None, |_| None, briefing());
        assert_eq!(result.is_ok(), accepted, "{url}");
        if let Err(error) = result {
            assert!(matches!(error, ModelError::Address(_)), "{error}");
        }
    }
}
