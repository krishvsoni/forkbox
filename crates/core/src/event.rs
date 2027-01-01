use serde::Serialize;

use crate::isolation::{IsolationTier, Trust};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Launch,
    Import,
    Prepare,
    Agent,
    Seal,
    Verify,
    Collect,
    Stop,
    Revoke,
    Export,
    Terminate,
    Wipe,
    Confirm,
    Release,
    Publish,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HostEvent {
    RunStarted {
        trust: Trust,
        tier: IsolationTier,
        required_tier: IsolationTier,
        reason: String,
    },
    StageEntered {
        stage: Stage,
    },
    SandboxReady {
        start: String,
        elapsed_ms: u64,
    },
    SandboxDestroyed,
    SourceImported {
        files: usize,
        skipped_symlinks: usize,
        excluded: usize,
    },
    ActionApproved {
        action: String,
    },
    ActionDenied {
        action: String,
        reason: String,
    },
    CommandFinished {
        program: String,
        exit_code: Option<i32>,
        timed_out: bool,
        elapsed_ms: u64,
    },
    RpcRejected {
        reason: String,
    },
    EgressForwarded {
        method: String,
        host: String,
        path: String,
        status: u16,
        credential: Option<String>,
    },
    EgressDenied {
        method: String,
        target: String,
        reason: String,
    },
    CredentialLeased {
        credential: String,
        expires_in_secs: Option<u64>,
    },
    CredentialReleased {
        credential: String,
        revoked: bool,
    },
    CredentialNotRevoked {
        credential: String,
        reason: String,
    },
    CapabilityDenied {
        reason: String,
    },
    ArtifactDelivered {
        bytes: usize,
        files: Vec<String>,
    },
    ArtifactRejected {
        reason: String,
    },
    BranchPublished {
        repository: String,
        branch: String,
    },
    RunFailed {
        reason: String,
    },
    TeardownFailed {
        reason: String,
    },
    RunFinished,
}
