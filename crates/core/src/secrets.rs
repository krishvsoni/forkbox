use std::cmp::Reverse;
use std::sync::{Arc, PoisonError, RwLock};

use memchr::memmem;
use regex::{Captures, Regex};
use secrecy::{ExposeSecret, SecretString};

const KNOWN: &str = "live_credential";
const ASSIGNED: &str = "assigned_secret";
const SHORTEST_KNOWN: usize = 8;
const LEAST_ENTROPY: f64 = 3.5;
const ASSIGNMENT: &str = concat!(
    r"(?i)((?:secret|token|passwd|password|api[_-]?key|access[_-]?key|private[_-]?key|credential)",
    r#"[\w-]*["']?\s*[:=]\s*["']?)([A-Za-z0-9+/_=-]{20,})"#
);

const SIGNATURES: [(&str, &str); 9] = [
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_-]{16,}"),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "github_token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
    ),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    (
        "openai_key",
        r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}",
    ),
    (
        "private_key",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?-----END [A-Z ]*PRIVATE KEY-----)?",
    ),
    ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("xai_key", r"\bxai-[A-Za-z0-9]{20,}"),
];

#[derive(Clone)]
pub struct SecretScanner {
    signatures: Vec<(&'static str, Regex)>,
    assignment: Regex,
    known: Arc<RwLock<Vec<SecretString>>>,
}

impl SecretScanner {
    pub fn new() -> Result<Self, regex::Error> {
        let signatures = SIGNATURES
            .into_iter()
            .map(|(name, pattern)| Regex::new(pattern).map(|regex| (name, regex)))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            signatures,
            assignment: Regex::new(ASSIGNMENT)?,
            known: Arc::default(),
        })
    }

    pub fn learn(&self, secret: &SecretString) {
        let text = secret.expose_secret();
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        let is_new = known.iter().all(|held| held.expose_secret() != text);
        if text.len() >= SHORTEST_KNOWN && is_new {
            known.push(secret.clone());
            known.sort_by_key(|held| Reverse(held.expose_secret().len()));
        }
    }

    pub fn holds_known(&self, bytes: &[u8]) -> bool {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        known
            .iter()
            .any(|secret| memmem::find(bytes, secret.expose_secret().as_bytes()).is_some())
    }

    pub fn find(&self, text: &str) -> Option<&'static str> {
        if self.holds_known(text.as_bytes()) {
            return Some(KNOWN);
        }
        let signature = self
            .signatures
            .iter()
            .find(|(_, regex)| regex.is_match(text));
        signature.map(|(name, _)| *name).or_else(|| {
            self.assignment
                .captures_iter(text)
                .any(|found| looks_random(&found[2]))
                .then_some(ASSIGNED)
        })
    }

    pub fn scrub(&self, text: &str) -> String {
        self.scrub_counted(text).0
    }

    pub fn scrub_counted(&self, text: &str) -> (String, usize) {
        let mut scrubbed = text.to_owned();
        let mut hidden = 0;
        for secret in self
            .known
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            hidden += scrubbed.matches(secret.expose_secret()).count();
            scrubbed = scrubbed.replace(secret.expose_secret(), &mark(KNOWN));
        }
        for (name, regex) in &self.signatures {
            hidden += regex.find_iter(&scrubbed).count();
            scrubbed = regex.replace_all(&scrubbed, mark(name)).into_owned();
        }
        let hide = |found: &Captures<'_>| {
            if looks_random(&found[2]) {
                hidden += 1;
                format!("{}{}", &found[1], mark(ASSIGNED))
            } else {
                found[0].to_owned()
            }
        };
        let scrubbed = self.assignment.replace_all(&scrubbed, hide).into_owned();
        (scrubbed, hidden)
    }
}

fn mark(name: &str) -> String {
    format!("[redacted:{name}]")
}

fn looks_random(value: &str) -> bool {
    let mixed = value.bytes().any(|byte| byte.is_ascii_digit())
        && value.bytes().any(|byte| byte.is_ascii_alphabetic());
    mixed && entropy(value) >= LEAST_ENTROPY
}

fn entropy(value: &str) -> f64 {
    let mut counts = [0u32; 256];
    for byte in value.bytes() {
        counts[usize::from(byte)] += 1;
    }
    let length = f64::from(u32::try_from(value.len()).unwrap_or(u32::MAX));
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| f64::from(*count) / length)
        .map(|share| -share * share.log2())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_known_shapes_and_keeps_the_rest() {
        let scanner = SecretScanner::new().unwrap();
        let text = format!("before AKIA{} after", "ABCDEFGHIJKLMNOP");
        assert_eq!(
            scanner.scrub(&text),
            "before [redacted:aws_access_key] after"
        );
        assert_eq!(scanner.find("nothing to see"), None);
        assert_eq!(scanner.scrub_counted(&format!("{text} {text}")).1, 2);
        assert_eq!(scanner.scrub_counted("nothing to see").1, 0);
        for (prefix, name) in [("sk-proj-", "openai_key"), ("xai-", "xai_key")] {
            let key = format!("{prefix}{}", "a1B2".repeat(8));
            assert_eq!(scanner.find(&key), Some(name));
        }
    }

    #[test]
    fn hides_every_copy_of_a_live_credential() {
        let scanner = SecretScanner::new().unwrap();
        let copy = scanner.clone();
        scanner.learn(&"opaque k".into());
        scanner.learn(&"opaque key".into());
        scanner.learn(&"short".into());
        assert_eq!(
            copy.scrub("x opaque key, opaque key short"),
            "x [redacted:live_credential], [redacted:live_credential] short"
        );
        assert_eq!(copy.find("an opaque key"), Some(KNOWN));
        assert!(copy.holds_known(b"\xff\x00opaque key\xff"));
        assert!(!copy.holds_known(b"opaque  key"));
    }

    #[test]
    fn random_values_given_to_secret_names_are_hidden() {
        let scanner = SecretScanner::new().unwrap();
        let random = format!("{}{}", "q7Rz2mXv9Lk4", "Tn8bYc3WdP6s");
        for text in [
            format!("DB_PASSWORD={random}"),
            format!("\"apiKey\": \"{random}\""),
            format!("+const access_token = '{random}';"),
        ] {
            assert_eq!(scanner.find(&text), Some(ASSIGNED), "{text}");
            assert!(!scanner.scrub(&text).contains(&random));
        }
        for text in [
            format!("commit = {random}"),
            "token = aaaaaaaaaaaaaaaaaaaaaaaa1".to_owned(),
            "accessToken = readAccessTokenFromStorage".to_owned(),
            "password: process.env.DATABASE_PASSWORD_V2".to_owned(),
            "secret = <your-secret-goes-here>".to_owned(),
        ] {
            assert_eq!(scanner.find(&text), None, "{text}");
            assert_eq!(scanner.scrub(&text), text);
        }
    }
}
