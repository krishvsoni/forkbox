use regex::Regex;

const SIGNATURES: [(&str, &str); 7] = [
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_-]{16,}"),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "github_token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
    ),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    (
        "private_key",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?-----END [A-Z ]*PRIVATE KEY-----)?",
    ),
    ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
];

#[derive(Debug, Clone)]
pub struct SecretScanner {
    signatures: Vec<(&'static str, Regex)>,
}

impl SecretScanner {
    pub fn new() -> Result<Self, regex::Error> {
        let signatures = SIGNATURES
            .into_iter()
            .map(|(name, pattern)| Regex::new(pattern).map(|regex| (name, regex)))
            .collect::<Result<_, _>>()?;
        Ok(Self { signatures })
    }

    pub fn find(&self, text: &str) -> Option<&'static str> {
        self.signatures
            .iter()
            .find(|(_, regex)| regex.is_match(text))
            .map(|(name, _)| *name)
    }

    pub fn scrub(&self, text: &str) -> String {
        self.signatures
            .iter()
            .fold(text.to_owned(), |scrubbed, (name, regex)| {
                regex
                    .replace_all(&scrubbed, format!("[redacted:{name}]"))
                    .into_owned()
            })
    }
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
    }
}
