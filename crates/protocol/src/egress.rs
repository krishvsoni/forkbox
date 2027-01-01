use serde::{Deserialize, Serialize};

pub const REQUEST_BODY_LIMIT: usize = 1024 * 1024;
pub const RESPONSE_BODY_LIMIT: usize = 32 * 1024 * 1024;
pub const TLS_CHUNK_LIMIT: usize = 16 * 1024;
pub const GUEST_PROXY_PORT: u16 = 3128;
pub const GUEST_TLS_PORT: u16 = 443;
pub const PORT_SETTING: &str = "/proc/sys/net/ipv4/ip_unprivileged_port_start";
pub const HOSTS_FILE: &str = "/run/hosts";
pub const AUTHORITY_FILE: &str = "/run/forkbox-ca.pem";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub token: String,
    pub authority: String,
    pub hosts: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Upbound {
    Ready,
    Request(Request),
    TlsOpened {
        token: String,
        sequence: u64,
    },
    TlsData {
        connection: u64,
        #[serde(with = "crate::bytes")]
        bytes: Vec<u8>,
    },
    TlsClosed {
        connection: u64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Downbound {
    Reply(Reply),
    TlsData {
        connection: u64,
        #[serde(with = "crate::bytes")]
        bytes: Vec<u8>,
    },
    TlsClosed {
        connection: u64,
    },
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
