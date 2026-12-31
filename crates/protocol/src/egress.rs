use serde::{Deserialize, Serialize};

pub const REQUEST_BODY_LIMIT: usize = 1024 * 1024;
pub const RESPONSE_BODY_LIMIT: usize = 32 * 1024 * 1024;
pub const GUEST_PROXY_PORT: u16 = 3128;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Upbound {
    Ready,
    Request(Request),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub token: String,
    pub sequence: u64,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    #[serde(with = "crate::bytes")]
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub sequence: u64,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    #[serde(with = "crate::bytes")]
    pub body: Vec<u8>,
}
