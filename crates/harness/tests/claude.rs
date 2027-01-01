#![allow(clippy::unwrap_used, clippy::panic)]

use anthropic::transport::mock::MockHttpClient;
use forkbox_harness::{Briefing, ClaudePlanner, Effort, Observation, Planner, PlannerError};
use forkbox_policy::Proposal;
use serde_json::{Value, json};

fn stream(content: &[Value], stop_reason: &str) -> Vec<(String, Value)> {
    let mut events = vec![json!({
        "type": "message_start",
        "message": {
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6",
            "content": [], "stop_reason": null, "stop_sequence": null,
            "usage": { "input_tokens": 1, "output_tokens": 1 }
        }
    })];
    for (index, call) in content.iter().enumerate() {
        events.push(json!({
            "type": "content_block_start", "index": index,
            "content_block": {
                "type": "tool_use", "id": format!("call_{index}"), "name": call["name"], "input": {}
            }
        }));
        events.push(json!({
            "type": "content_block_delta", "index": index,
            "delta": { "type": "input_json_delta", "partial_json": call["input"].to_string() }
        }));
        events.push(json!({ "type": "content_block_stop", "index": index }));
    }
    events.push(json!({
        "type": "message_delta",
        "delta": { "stop_reason": stop_reason, "stop_sequence": null },
        "usage": { "output_tokens": 2 }
    }));
    events.push(json!({ "type": "message_stop" }));
    events
        .into_iter()
        .map(|event| (event["type"].as_str().unwrap().to_owned(), event))
        .collect()
}

fn planner(api: &MockHttpClient) -> ClaudePlanner {
    planner_for(api, "claude-opus-5-6")
}

fn planner_for(api: &MockHttpClient, model: &str) -> ClaudePlanner {
    let briefing = Briefing {
        system: "brief".into(),
        task: "fix it".into(),
    };
    ClaudePlanner::new(api.client(), model, Some(Effort::High), briefing)
}

#[tokio::test]
async fn turns_tool_calls_into_proposals_and_flags_malformed_ones() {
    let api = MockHttpClient::new();
    let calls = [
        json!({ "name": "seal_network", "input": {} }),
        json!({ "name": "run_command", "input": { "program": 7 } }),
        json!({ "name": "delete_host", "input": {} }),
    ];
    api.push_events(stream(&calls, "tool_use"));
    let proposed = planner(&api).next(vec![]).await.unwrap();
    assert_eq!(proposed[0].proposal, Ok(Proposal::SealNetwork));
    assert!(proposed[1].proposal.is_err());
    assert!(proposed[2].proposal.is_err());

    let body = api.last_request().json();
    assert_eq!(body["model"], "claude-opus-5-6");
    assert_eq!(body["fallbacks"], "default");
    assert_eq!(body["output_config"]["effort"], "high");
    assert_eq!(body["tools"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn answers_every_call_in_one_message_and_keeps_history_append_only() {
    let api = MockHttpClient::new();
    let calls = [json!({ "name": "seal_network", "input": {} })];
    api.push_events(stream(&calls, "tool_use"));
    api.push_events(stream(&[], "end_turn"));
    let mut planner = planner(&api);
    planner.next(vec![]).await.unwrap();
    let observation = Observation {
        call_id: "call_0".into(),
        text: "sealed".into(),
        is_error: false,
    };
    assert!(planner.next(vec![observation]).await.unwrap().is_empty());

    let requests = api.requests();
    let first = requests[0].json();
    let second = requests[1].json();
    let messages = second["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0], first["messages"][0]);
    assert_eq!(messages[2]["content"][0]["type"], "tool_result");
    assert_eq!(messages[2]["content"][0]["tool_use_id"], "call_0");
}

#[tokio::test]
async fn never_acts_on_a_refused_or_truncated_turn() {
    for reason in ["refusal", "max_tokens"] {
        let api = MockHttpClient::new();
        let calls = [json!({ "name": "seal_network", "input": {} })];
        api.push_events(stream(&calls, reason));
        let result = planner(&api).next(vec![]).await;
        assert!(matches!(result, Err(PlannerError::Stopped(_))), "{reason}");
    }
}

#[tokio::test]
async fn sends_each_model_only_what_it_accepts() {
    for (model, thinks, falls_back) in [
        ("claude-sonnet-5-6", true, true),
        ("claude-opus-4-8", true, false),
        ("claude-haiku-5-5", true, false),
        ("claude-haiku-4-5", false, false),
    ] {
        let api = MockHttpClient::new();
        api.push_events(stream(&[], "end_turn"));
        planner_for(&api, model).next(vec![]).await.unwrap();
        let body = api.last_request().json();
        assert_eq!(body["model"], model);
        assert_eq!(body.get("thinking").is_some(), thinks, "{model}");
        assert_eq!(body.get("output_config").is_some(), thinks, "{model}");
        assert_eq!(body.get("fallbacks").is_some(), falls_back, "{model}");
    }
}
