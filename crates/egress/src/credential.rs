use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use secrecy::{ExposeSecret, SecretString};

const TOKEN_USER: &str = "x-access-token";

#[derive(Clone)]
pub enum Credential {
    Bearer(SecretString),
    GitToken(SecretString),
}

impl Credential {
    pub fn authorization(&self) -> SecretString {
        match self {
            Self::Bearer(secret) => format!("Bearer {}", secret.expose_secret()).into(),
            Self::GitToken(secret) => {
                let pair = format!("{TOKEN_USER}:{}", secret.expose_secret());
                format!("Basic {}", STANDARD.encode(pair)).into()
            }
        }
    }
}
