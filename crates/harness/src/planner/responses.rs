use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
use reqwest::{Client, StatusCode, redirect};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::sleep;
use url::Url;

use super::settings::Effort;
use super::{Briefing, Observation, Planner, PlannerError, ProposedCall, tools};

const MAX_OUTPUT_TOKENS: u32 = 64_000;
const MAX_ANSWER_BYTES: usize = 16 << 20;
const MAX_COMPLAINT_CHARS: usize = 300;
const ATTEMPTS: u32 = 4;
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
const CONNECT_DEADLINE: Duration = Duration::from_secs(15);
const ANSWER_DEADLINE: Duration = Duration::from_secs(900);
const KEEP_ALIVE: Duration = Duration::from_secs(30);

pub struct ResponsesPlanner {
    client: Client,
    endpoint: String,
    key: Option<SecretString>,
    model: String,
    request: Value,
    history: Vec<Value>,
}

#[derive(Deserialize)]
struct Answer {
    status: Option<String>,
    incomplete_details: Option<Value>,
    error: Option<Value>,
    #[serde(default)]
    output: Vec<Value>,
}

#[derive(Deserialize)]
struct FunctionCall {
    call_id: String,
    name: String,
    arguments: String,
}

enum Failure {
    Passing(String, Option<Duration>),
    Final(String),
}

impl ResponsesPlanner {
    pub fn new(
        url: &Url,
        key: Option<SecretString>,
        model: &str,
        effort: Option<Effort>,
        briefing: &Briefing,
    ) -> Result<Self, PlannerError> {
        let client = Client::builder()
            .redirect(redirect::Policy::none())
            .connect_timeout(CONNECT_DEADLINE)
            .timeout(ANSWER_DEADLINE)
            .tcp_keepalive(KEEP_ALIVE)
            .default_headers(headers(key.as_ref())?)
            .build()
            .map_err(|error| PlannerError::Api(error.to_string()))?;
        let tools = tools::all().map(|tool| {
            json!({
                "type": "function",
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.schema,
            })
        });
        let mut request = json!({
            "model": model,
            "instructions": briefing.system,
            "tools": tools,
            "max_output_tokens": MAX_OUTPUT_TOKENS,
            "store": false,
            "include": ["reasoning.encrypted_content"],
        });
        if let Some(effort) = effort {
            request["reasoning"] = json!({ "effort": effort });
        }
        Ok(Self {
            client,
            endpoint: format!("{}/responses", url.as_str().trim_end_matches('/')),
            key,
            model: model.to_owned(),
            request,
            history: vec![json!({ "role": "user", "content": briefing.task })],
        })
    }

    async fn ask(&self) -> Result<Answer, PlannerError> {
        let mut request = self.request.clone();
        request["input"] = json!(self.history);
        let body = serde_json::to_vec(&request)?;
        let mut pause = FIRST_PAUSE;
        let mut attempt = 1;
        loop {
            match self.send(body.clone()).await {
                Ok(answer) => return Ok(answer),
                Err(Failure::Passing(_, wanted)) if attempt < ATTEMPTS => {
                    sleep(wanted.unwrap_or(pause).min(LONGEST_PAUSE)).await;
                    pause *= 2;
                    attempt += 1;
                }
                Err(Failure::Passing(reason, _) | Failure::Final(reason)) => {
                    return Err(PlannerError::Api(self.without_key(&reason)));
                }
            }
        }
    }

    async fn send(&self, body: Vec<u8>) -> Result<Answer, Failure> {
        let mut response = self
            .client
            .post(&self.endpoint)
            .body(body)
            .send()
            .await
            .map_err(|error| {
                let reason = error.to_string();
                if error.is_connect() {
                    Failure::Passing(reason, None)
                } else {
                    Failure::Final(reason)
                }
            })?;
        let status = response.status();
        let wanted = response.headers().get(RETRY_AFTER).and_then(seconds);
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| Failure::Final(error.to_string()))?
        {
            if bytes.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(Failure::Final("the answer is too large".to_owned()));
            }
            bytes.extend_from_slice(&chunk);
        }
        if status.is_success() {
            return serde_json::from_slice(&bytes)
                .map_err(|error| Failure::Final(format!("unreadable answer: {error}")));
        }
        let reason = format!("{status}: {}", complaint(&bytes));
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            Err(Failure::Passing(reason, wanted))
        } else {
            Err(Failure::Final(reason))
        }
    }

    fn without_key(&self, text: &str) -> String {
        match &self.key {
            Some(key) => text.replace(key.expose_secret(), "[redacted]"),
            None => text.to_owned(),
        }
    }
}

#[async_trait]
impl Planner for ResponsesPlanner {
    fn model(&self) -> &str {
        &self.model
    }

    async fn next(
        &mut self,
        observations: Vec<Observation>,
    ) -> Result<Vec<ProposedCall>, PlannerError> {
        self.history.extend(observations.into_iter().map(|seen| {
            json!({
                "type": "function_call_output",
                "call_id": seen.call_id,
                "output": seen.text,
            })
        }));
        let answer = self.ask().await?;
        if let Some(reason) = unfinished(&answer) {
            return Err(PlannerError::Stopped(self.without_key(&reason)));
        }
        let calls = answer
            .output
            .iter()
            .filter(|item| item["type"] == "function_call")
            .map(propose)
            .collect::<Result<_, _>>()?;
        self.history.extend(answer.output);
        Ok(calls)
    }
}

fn headers(key: Option<&SecretString>) -> Result<HeaderMap, PlannerError> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(key) = key {
        let mut value = HeaderValue::from_str(&format!("Bearer {}", key.expose_secret()))
            .map_err(|_| PlannerError::Api("the key has characters no key has".to_owned()))?;
        value.set_sensitive(true);
        headers.insert(AUTHORIZATION, value);
    }
    Ok(headers)
}

fn propose(item: &Value) -> Result<ProposedCall, PlannerError> {
    let call = FunctionCall::deserialize(item)
        .map_err(|error| PlannerError::Api(format!("unreadable tool call: {error}")))?;
    Ok(ProposedCall {
        proposal: tools::parse(&call.name, &call.arguments),
        id: call.call_id,
    })
}

fn unfinished(answer: &Answer) -> Option<String> {
    let detail = |value: &Option<Value>, field: &str| {
        let text = value.as_ref().and_then(|value| value[field].as_str());
        plain(text.unwrap_or("no reason given"))
    };
    match answer.status.as_deref() {
        Some("completed") => {}
        Some("incomplete") => return Some(detail(&answer.incomplete_details, "reason")),
        Some("failed") => return Some(detail(&answer.error, "message")),
        other => return Some(format!("unexpected status {other:?}")),
    }
    let refused = answer
        .output
        .iter()
        .filter_map(|item| item["content"].as_array())
        .flatten()
        .any(|part| part["type"] == "refusal");
    refused.then(|| "refusal".to_owned())
}

fn complaint(body: &[u8]) -> String {
    let parsed = serde_json::from_slice::<Value>(body).unwrap_or_default();
    let message = parsed["error"]["message"]
        .as_str()
        .or_else(|| parsed["error"].as_str());
    plain(message.unwrap_or(&String::from_utf8_lossy(body)))
}

fn plain(text: &str) -> String {
    let printable = text.chars().filter(|letter| !letter.is_control());
    printable.take(MAX_COMPLAINT_CHARS).collect()
}

fn seconds(value: &HeaderValue) -> Option<Duration> {
    value.to_str().ok()?.parse().ok().map(Duration::from_secs)
}
