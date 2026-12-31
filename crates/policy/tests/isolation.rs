#![allow(clippy::unwrap_used)]

use forkbox_core::isolation::IsolationTier::{self, Container, MicroVm, UserSpaceKernel};
use forkbox_core::isolation::Trust::{self, Hostile, Trusted, Untrusted};
use forkbox_policy::{IsolationDenial, IsolationPolicy, IsolationRequest};

const SHIPPED: &str = include_str!("../../../harness/policies/isolation.rego");
const HEADER: &str = "package forkbox.isolation\nimport rego.v1\n";

fn required(policy: &IsolationPolicy, tenant: &str, trust: Trust) -> IsolationTier {
    let request = IsolationRequest {
        tenant: tenant.into(),
        workflow: "patch".into(),
        trust,
    };
    policy.decide(&request).unwrap().required_tier
}

#[test]
fn the_shipped_policy_matches_the_tier_to_the_threat() {
    let policy = IsolationPolicy::parse("isolation.rego", SHIPPED.into()).unwrap();
    assert_eq!(Trust::default(), Hostile);
    for tenant in ["local", "t1"] {
        assert_eq!(required(&policy, tenant, Hostile), MicroVm);
        assert_eq!(required(&policy, tenant, Untrusted), UserSpaceKernel);
    }
    assert_eq!(required(&policy, "local", Trusted), Container);
    assert_eq!(required(&policy, "t1", Trusted), MicroVm);
}

#[test]
fn a_policy_can_decide_by_tenant() {
    let rego = format!(
        "{HEADER}{}{}",
        "default decision := {\"required_tier\": \"micro_vm\", \"reason\": \"default\"}\n",
        "decision := {\"required_tier\": \"user_space_kernel\", \"reason\": \"internal\"} if input.tenant == \"ci\"\n"
    );
    let policy = IsolationPolicy::parse("test.rego", rego).unwrap();
    assert_eq!(required(&policy, "ci", Hostile), UserSpaceKernel);
    assert_eq!(required(&policy, "t1", Hostile), MicroVm);
}

#[test]
fn a_policy_without_one_clear_answer_denies() {
    let good = r#"{"required_tier": "container", "reason": "x"}"#;
    let conflicting = r#"{"required_tier": "micro_vm", "reason": "y"}"#;
    let bodies = [
        String::new(),
        format!("decision := {good} if input.tenant == \"someone\""),
        "decision := true".into(),
        r#"decision := {"required_tier": "none", "reason": "x"}"#.into(),
        r#"decision := {"required_tier": "container"}"#.into(),
        format!("decision := {good} if true\ndecision := {conflicting} if true"),
    ];
    for body in bodies {
        let policy = IsolationPolicy::parse("test.rego", format!("{HEADER}{body}\n")).unwrap();
        let result = policy.decide(&IsolationRequest {
            tenant: "local".into(),
            workflow: "patch".into(),
            trust: Hostile,
        });
        assert!(
            matches!(result, Err(IsolationDenial::NoDecision(_))),
            "{body}"
        );
    }
    assert!(IsolationPolicy::parse("broken.rego", "package".into()).is_err());
}
