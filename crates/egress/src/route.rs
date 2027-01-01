use forkbox_core::denial::EgressDenial;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use thiserror::Error;
use url::{Host, Url};

use crate::git::{GitRefusal, GitScope};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Refusal {
    #[error("CONNECT tunnels are not allowed")]
    Tunnel,
    #[error("url is not a plain absolute http(s) url")]
    MalformedUrl,
    #[error("literal IP destinations are not allowed")]
    LiteralAddress,
    #[error("path contains traversal")]
    Traversal,
    #[error("destination is not on the allowlist")]
    NotAllowlisted,
    #[error("{0}")]
    Git(#[from] GitRefusal),
}

impl Refusal {
    pub(crate) fn kind(&self) -> EgressDenial {
        match self {
            Self::Tunnel => EgressDenial::Tunnel,
            Self::MalformedUrl => EgressDenial::MalformedUrl,
            Self::LiteralAddress => EgressDenial::LiteralAddress,
            Self::Traversal => EgressDenial::Traversal,
            Self::NotAllowlisted => EgressDenial::Destination,
            Self::Git(_) => EgressDenial::GitScope,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub host: String,
    pub methods: Vec<String>,
    pub path_prefix: String,
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub git: Option<GitScope>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    #[serde(default)]
    pub routes: Vec<Route>,
}

impl Route {
    pub(crate) fn repository(&self) -> Option<String> {
        let path = self.path_prefix.trim_matches('/');
        let name = path.strip_suffix(".git").unwrap_or(path);
        self.git.as_ref().map(|_| name.to_owned())
    }

    pub(crate) fn admit(&self, method: &str, url: &Url, body: &[u8]) -> Result<(), Refusal> {
        match &self.git {
            Some(scope) => Ok(scope.check(method, url, &self.path_prefix, body)?),
            None => Ok(()),
        }
    }
}

impl EgressPolicy {
    pub(crate) fn decide(&self, method: &str, raw: &str) -> Result<(Url, &Route), Refusal> {
        if method.eq_ignore_ascii_case("CONNECT") {
            return Err(Refusal::Tunnel);
        }
        let url = Url::parse(raw).map_err(|_| Refusal::MalformedUrl)?;
        self.decide_url(method, url)
    }

    pub(crate) fn decide_url(&self, method: &str, mut url: Url) -> Result<(Url, &Route), Refusal> {
        let web = matches!(url.scheme(), "http" | "https");
        let anonymous = url.username().is_empty() && url.password().is_none();
        if !web || !anonymous || url.port().is_some() {
            return Err(Refusal::MalformedUrl);
        }
        let host = match url.host() {
            Some(Host::Domain(host)) => host.to_owned(),
            Some(_) => return Err(Refusal::LiteralAddress),
            None => return Err(Refusal::MalformedUrl),
        };
        if has_traversal(url.path()) {
            return Err(Refusal::Traversal);
        }
        let route = self
            .routes
            .iter()
            .find(|route| {
                route.host == host
                    && route.methods.iter().any(|allowed| allowed == method)
                    && is_under(url.path(), &route.path_prefix)
            })
            .ok_or(Refusal::NotAllowlisted)?;
        url.set_fragment(None);
        url.set_scheme("https")
            .map_err(|()| Refusal::MalformedUrl)?;
        Ok((url, route))
    }
}

fn has_traversal(path: &str) -> bool {
    let decoded = percent_decode_str(path).decode_utf8_lossy();
    decoded.contains(['\\', '\0', '%'])
        || decoded
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
}

fn is_under(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> EgressPolicy {
        EgressPolicy {
            routes: vec![Route {
                host: "git.example.com".into(),
                methods: vec!["GET".into()],
                path_prefix: "/acme/repo.git".into(),
                credential: None,
                git: None,
            }],
        }
    }

    fn refusal(method: &str, url: &str) -> Refusal {
        policy().decide(method, url).unwrap_err()
    }

    #[test]
    fn upgrades_an_allowed_request_to_https() {
        let policy = policy();
        let (url, _) = policy
            .decide(
                "GET",
                "http://git.example.com/acme/repo.git/info/refs?service=x",
            )
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://git.example.com/acme/repo.git/info/refs?service=x"
        );
    }

    #[test]
    fn refuses_everything_else() {
        let base = "http://git.example.com/acme/repo.git";
        assert_eq!(refusal("CONNECT", "git.example.com:443"), Refusal::Tunnel);
        assert_eq!(refusal("GET", "/relative"), Refusal::MalformedUrl);
        assert_eq!(
            refusal("GET", "ftp://git.example.com/"),
            Refusal::MalformedUrl
        );
        assert_eq!(
            refusal("GET", "http://user:pw@git.example.com/acme/repo.git"),
            Refusal::MalformedUrl
        );
        assert_eq!(
            refusal("GET", "http://git.example.com:8080/acme/repo.git"),
            Refusal::MalformedUrl
        );
        assert_eq!(
            refusal("GET", "http://169.254.169.254/latest/meta-data"),
            Refusal::LiteralAddress
        );
        assert_eq!(
            refusal("GET", "http://2852039166/"),
            Refusal::LiteralAddress
        );
        assert_eq!(
            refusal("GET", "http://[fd00:ec2::254]/"),
            Refusal::LiteralAddress
        );
        assert_eq!(refusal("GET", "http://evil.test/"), Refusal::NotAllowlisted);
        assert_eq!(
            refusal("GET", "http://git.example.com.evil.test/acme/repo.git"),
            Refusal::NotAllowlisted
        );
        assert_eq!(refusal("POST", base), Refusal::NotAllowlisted);
        assert_eq!(
            refusal("GET", "http://git.example.com/acme/repo.git-other"),
            Refusal::NotAllowlisted
        );
        assert_eq!(
            refusal("GET", &format!("{base}/../secret")),
            Refusal::NotAllowlisted
        );
        assert_eq!(
            refusal("GET", &format!("{base}/..%2fsecret")),
            Refusal::Traversal
        );
        assert_eq!(
            refusal("GET", &format!("{base}/%252e%252e/x")),
            Refusal::Traversal
        );
    }
}
