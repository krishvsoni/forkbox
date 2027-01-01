use std::fmt;

use rand::RngCore;
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
#[error("tenant must be 1-32 characters of a-z, 0-9, '-' or '_'")]
pub struct InvalidTenant;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TenantId(String);

impl TenantId {
    pub fn parse(raw: &str) -> Result<Self, InvalidTenant> {
        let legal = |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_');
        if (1..=32).contains(&raw.len()) && raw.bytes().all(legal) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidTenant)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Error)]
#[error("operator must be 1-64 characters without control characters")]
pub struct InvalidOperator;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperatorId(String);

impl OperatorId {
    pub fn parse(raw: &str) -> Result<Self, InvalidOperator> {
        let sized = (1..=64).contains(&raw.chars().count());
        if sized && !raw.trim().is_empty() && !raw.chars().any(char::is_control) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidOperator)
        }
    }
}

macro_rules! generated_id {
    ($name:ident, $prefix:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
        pub struct $name(String);

        impl $name {
            pub fn generate() -> Self {
                Self(format!(concat!($prefix, "_{}"), random_hex(8)))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

generated_id!(RunId, "run");
generated_id!(SandboxId, "sbx");
generated_id!(SessionId, "ses");

#[derive(Debug, Clone, Serialize)]
pub struct RunIdentity {
    pub tenant: TenantId,
    pub operator: OperatorId,
    pub run: RunId,
    pub sandbox: SandboxId,
}

impl RunIdentity {
    pub fn new(tenant: TenantId, operator: OperatorId) -> Self {
        Self {
            tenant,
            operator,
            run: RunId::generate(),
            sandbox: SandboxId::generate(),
        }
    }
}

pub fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buffer);
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_rejects_path_and_flag_characters() {
        for raw in ["", "../t1", "T1", "a b", "a/b", &"x".repeat(33)] {
            assert!(TenantId::parse(raw).is_err(), "{raw}");
        }
        assert!(TenantId::parse("t1").is_ok());
    }

    #[test]
    fn operator_accepts_account_names_and_rejects_forged_lines() {
        for raw in ["dev_19", "Dev Nineteen", "OFFICE\\dev", "zoë"] {
            assert!(OperatorId::parse(raw).is_ok(), "{raw}");
        }
        for raw in ["", "  ", "dev\nroot", "a\u{1b}[2J", &"x".repeat(65)] {
            assert!(OperatorId::parse(raw).is_err(), "{raw}");
        }
    }
}
