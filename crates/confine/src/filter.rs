use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter_all_threads,
};

use crate::ConfineError;

const NEW_NAMESPACES: u64 = 0x7e02_0080;

pub type Rules = BTreeMap<i64, Vec<SeccompRule>>;

pub fn always(syscalls: impl IntoIterator<Item = i64>) -> Rules {
    syscalls
        .into_iter()
        .map(|syscall| (syscall, Vec::new()))
        .collect()
}

pub fn argument_is(
    argument: u8,
    values: impl IntoIterator<Item = i32>,
) -> Result<Vec<SeccompRule>, ConfineError> {
    values
        .into_iter()
        .map(|value| rule(argument, SeccompCmpOp::Eq, u64::from(value.cast_unsigned())))
        .collect()
}

pub fn without_namespaces() -> Result<Vec<SeccompRule>, ConfineError> {
    Ok(vec![rule(0, SeccompCmpOp::MaskedEq(NEW_NAMESPACES), 0)?])
}

pub fn install(rules: Rules, otherwise: SeccompAction) -> Result<(), ConfineError> {
    apply(rules, SeccompAction::Allow, otherwise)
}

pub fn pretend_missing(syscall: i64) -> Result<(), ConfineError> {
    let missing = SeccompAction::Errno(libc::ENOSYS.unsigned_abs());
    apply(always([syscall]), missing, SeccompAction::Allow)
}

fn apply(
    rules: Rules,
    listed: SeccompAction,
    otherwise: SeccompAction,
) -> Result<(), ConfineError> {
    let filter = SeccompFilter::new(
        rules,
        otherwise,
        listed,
        TargetArch::try_from(std::env::consts::ARCH)?,
    )?;
    Ok(apply_filter_all_threads(&BpfProgram::try_from(filter)?)?)
}

fn rule(argument: u8, operator: SeccompCmpOp, value: u64) -> Result<SeccompRule, ConfineError> {
    let condition = SeccompCondition::new(argument, SeccompCmpArgLen::Dword, operator, value)?;
    Ok(SeccompRule::new(vec![condition])?)
}
