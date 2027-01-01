use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub path: String,
    pub max_bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Reply {
    Ready,
    File {
        #[serde(with = "crate::bytes")]
        content: Vec<u8>,
    },
    Missing,
    Refused {
        cause: RefusalCause,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCause {
    UnsafePath,
    NotAFile,
    TooLarge,
    Failed,
}
