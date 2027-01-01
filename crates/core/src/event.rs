use serde::{Deserialize, Serialize};

use crate::denial::{ArtifactDenial, CapabilityDenial, EgressDenial, RpcDenial, Witness};
use crate::isolation::{IsolationTier, Trust};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HostEvent {
    RunStarted {
        trust: Trust,
        tier: IsolationTier,
        required_tier: IsolationTier,
        reason: String,
        #[serde(default)]
        model: String,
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
    LimitsHit {
        witness: Witness,
        blocked_calls: u64,
        process_limit: u64,
        memory_kills: u64,
        open_file_limit: u64,
        #[serde(default)]
        calls_uncounted: bool,
    },
    OutputScrubbed {
        patterns: usize,
    },
    OrphansRemoved {
        sandboxes: usize,
    },
    CapabilityRevoked,
    RpcRejected {
        #[serde(default)]
        kind: RpcDenial,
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
        #[serde(default)]
        kind: EgressDenial,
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
        #[serde(default)]
        kind: CapabilityDenial,
        reason: String,
    },
    ArtifactDelivered {
        bytes: usize,
        files: Vec<String>,
    },
    ArtifactRejected {
        #[serde(default)]
        kind: ArtifactDenial,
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
