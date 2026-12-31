#![allow(clippy::unwrap_used)]

use forkbox_core::isolation::IsolationTier::{self, MicroVm, SharedKernel, UserSpaceKernel};
use forkbox_policy::{IsolationDenial, IsolationPolicy, IsolationRequest};

const SHIPPED: &str = include_str!("../../../harness/policies/isolation.rego");
const HEADER: &str = "package forkbox.isolation\nimport rego.v1\n";

fn request(tenant: &str, offered_tier: IsolationTier) -> IsolationRequest {
    IsolationRequest {
        tenant: tenant.into(),
        workflow: "patch".into(),
        offered_tier,
    }
}

#[test]
fn the_shipped_policy_accepts_only_a_micro_vm() {
    let policy = IsolationPolicy::parse("isolation.rego", SHIPPED.into()).unwrap();
    for tenant in ["local", "t1"] {
        let decision = policy.authorize(&request(tenant, MicroVm)).unwrap();
        assert_eq!(decision.required_tier, MicroVm);
        for weaker in [SharedKernel, UserSpaceKernel] {
            let denial = policy.authorize(&request(tenant, weaker)).unwrap_err();
            assert!(matches!(
                denial,
                IsolationDenial::TooWeak {
                    required: MicroVm,
                    ..
                }
            ));
        }
    }
}

#[test]
fn a_policy_can_decide_by_tenant() {
    let rego = format!(
        "{HEADER}{}{}",
        "default decision := {\"required_tier\": \"micro_vm\", \"reason\": \"default\"}\n",
        "decision := {\"required_tier\": \"user_space_kernel\", \"reason\": \"internal\"} if input.tenant == \"ci\"\n"
    );
    let policy = IsolationPolicy::parse("test.rego", rego).unwrap();
    assert!(policy.authorize(&request("ci", UserSpaceKernel)).is_ok());
    assert!(policy.authorize(&request("t1", UserSpaceKernel)).is_err());
}

#[test]
fn a_policy_without_one_clear_answer_denies() {
    let good = r#"{"required_tier": "shared_kernel", "reason": "x"}"#;
    let conflicting = r#"{"required_tier": "micro_vm", "reason": "y"}"#;
    let bodies = [
        String::new(),
        format!("decision := {good} if input.tenant == \"someone\""),
        "decision := true".into(),
        r#"decision := {"required_tier": "none", "reason": "x"}"#.into(),
        r#"decision := {"required_tier": "shared_kernel"}"#.into(),
        format!("decision := {good} if true\ndecision := {conflicting} if true"),
    ];
    for body in bodies {
        let policy = IsolationPolicy::parse("test.rego", format!("{HEADER}{body}\n")).unwrap();
        let result = policy.authorize(&request("local", MicroVm));
        assert!(
            matches!(result, Err(IsolationDenial::NoDecision(_))),
            "{body}"
        );
    }
    assert!(IsolationPolicy::parse("broken.rego", "package".into()).is_err());
}
