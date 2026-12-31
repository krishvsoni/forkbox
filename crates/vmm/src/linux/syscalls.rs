use std::collections::BTreeMap;

use anyhow::Context;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter_all_threads,
};

const NEW_NAMESPACES: u64 = 0x7e02_0080;

pub(super) type Rules = BTreeMap<i64, Vec<SeccompRule>>;

pub(super) fn always(syscalls: impl IntoIterator<Item = i64>) -> Rules {
    syscalls
        .into_iter()
        .map(|syscall| (syscall, Vec::new()))
        .collect()
}

pub(super) fn argument_is(
    argument: u8,
    values: impl IntoIterator<Item = i32>,
) -> anyhow::Result<Vec<SeccompRule>> {
    values
        .into_iter()
        .map(|value| rule(argument, SeccompCmpOp::Eq, u64::from(value.cast_unsigned())))
        .collect()
}

pub(super) fn without_namespaces() -> anyhow::Result<Vec<SeccompRule>> {
    Ok(vec![rule(0, SeccompCmpOp::MaskedEq(NEW_NAMESPACES), 0)?])
}

pub(super) fn install(rules: Rules, otherwise: SeccompAction) -> anyhow::Result<()> {
    apply(rules, SeccompAction::Allow, otherwise)
}

pub(super) fn pretend_missing(syscall: i64) -> anyhow::Result<()> {
    let missing = SeccompAction::Errno(libc::ENOSYS.unsigned_abs());
    apply(always([syscall]), missing, SeccompAction::Allow)
}

fn apply(rules: Rules, listed: SeccompAction, otherwise: SeccompAction) -> anyhow::Result<()> {
    let filter = SeccompFilter::new(
        rules,
        otherwise,
        listed,
        TargetArch::try_from(std::env::consts::ARCH)?,
    )?;
    apply_filter_all_threads(&BpfProgram::try_from(filter)?)
        .context("cannot install the syscall filter")
}

fn rule(argument: u8, operator: SeccompCmpOp, value: u64) -> anyhow::Result<SeccompRule> {
    let condition = SeccompCondition::new(argument, SeccompCmpArgLen::Dword, operator, value)?;
    Ok(SeccompRule::new(vec![condition])?)
}
