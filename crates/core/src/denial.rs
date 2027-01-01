use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcDenial {
    InvalidCall,
    BrokenProtocol,
    MissedDeadline,
    #[default]
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDenial {
    Destination,
    Tunnel,
    LiteralAddress,
    PrivateAddress,
    Redirect,
    GitScope,
    Traversal,
    MalformedUrl,
    Uninspectable,
    Oversized,
    RepeatedKey,
    KeyUnavailable,
    UpstreamFailed,
    #[default]
    #[serde(other)]
    Other,
}

impl EgressDenial {
    pub fn is_policy(self) -> bool {
        !matches!(self, Self::KeyUnavailable | Self::UpstreamFailed)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityDenial {
    WrongToken,
    Replayed,
    Expired,
    Revoked,
    #[default]
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactDenial {
    UnsafePath,
    NotAFile,
    ProtectedFile,
    ModeChange,
    Oversized,
    Secret,
    Malformed,
    ExportFailed,
    #[default]
    #[serde(other)]
    Other,
}

impl ArtifactDenial {
    pub fn is_policy(self) -> bool {
        self != Self::ExportFailed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Witness {
    Host,
    Guest,
}
