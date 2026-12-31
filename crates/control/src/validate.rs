use forkbox_protocol::control::RunCmd;
use thiserror::Error;

const MAX_ARGS: usize = 256;
const MAX_ARG_BYTES: usize = 128 * 1024;
const MAX_STDIN_BYTES: usize = 1024 * 1024;
const MAX_TIMEOUT_MS: u64 = 10 * 60 * 1000;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidCall {
    #[error("program must be a bare name")]
    Program,
    #[error("arguments exceed the protocol limits")]
    Arguments,
    #[error("stdin exceeds the protocol limit")]
    Stdin,
    #[error("timeout is outside the protocol limits")]
    Timeout,
    #[error("output limit is outside the protocol limits")]
    OutputLimit,
}

pub(crate) fn validate(call: &RunCmd) -> Result<(), InvalidCall> {
    let bare = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+');
    if call.program.is_empty()
        || call.program.starts_with(['.', '-'])
        || !call.program.bytes().all(bare)
    {
        return Err(InvalidCall::Program);
    }
    let bytes = call.args.iter().map(String::len).sum::<usize>();
    let has_nul = call.args.iter().any(|arg| arg.contains('\0'));
    if call.args.len() > MAX_ARGS || bytes > MAX_ARG_BYTES || has_nul {
        return Err(InvalidCall::Arguments);
    }
    if call.stdin.as_ref().map_or(0, String::len) > MAX_STDIN_BYTES {
        return Err(InvalidCall::Stdin);
    }
    if !(1..=MAX_TIMEOUT_MS).contains(&call.timeout_ms) {
        return Err(InvalidCall::Timeout);
    }
    if !(1..=MAX_OUTPUT_BYTES).contains(&call.output_limit) {
        return Err(InvalidCall::OutputLimit);
    }
    Ok(())
}
