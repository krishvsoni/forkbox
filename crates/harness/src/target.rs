use forkbox_egress::{GitScope, Route};
use thiserror::Error;
use url::Url;

pub const GIT_CREDENTIAL: &str = "cred_git_rw";

const MAX_NAME: usize = 200;
const SHARED_BRANCHES: [&str; 5] = ["main", "master", "develop", "trunk", "HEAD"];

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TargetError {
    #[error("repository must be a plain https url, such as https://github.com/team/project")]
    Repository,
    #[error("{0:?} is not a valid branch name")]
    Branch(String),
    #[error("{0} is a shared branch; name a new one")]
    Shared(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishTarget {
    host: String,
    path: String,
    base: String,
    branch: String,
}

impl PublishTarget {
    pub fn parse(repository: &str, base: &str, branch: &str) -> Result<Self, TargetError> {
        let url = Url::parse(repository).map_err(|_| TargetError::Repository)?;
        let plain = url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.port().is_none()
            && url.query().is_none()
            && url.fragment().is_none();
        let host = url.domain().ok_or(TargetError::Repository)?;
        let path = url.path().trim_end_matches('/').trim_end_matches(".git");
        let named = path.split('/').skip(1).all(is_plain) && path.split('/').count() > 2;
        if !plain || !named {
            return Err(TargetError::Repository);
        }
        for name in [base, branch] {
            if name.len() > MAX_NAME || name.starts_with('-') || !name.split('/').all(is_plain) {
                return Err(TargetError::Branch(name.to_owned()));
            }
        }
        let shared = |name: &&str| name.eq_ignore_ascii_case(branch);
        if branch == base || SHARED_BRANCHES.iter().any(shared) {
            return Err(TargetError::Shared(branch.to_owned()));
        }
        Ok(Self {
            host: host.to_owned(),
            path: format!("{path}.git"),
            base: base.to_owned(),
            branch: branch.to_owned(),
        })
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }

    pub fn repository(&self) -> String {
        format!("{}{}", self.host, self.path)
    }

    pub(crate) fn guest_url(&self) -> String {
        format!("http://{}{}", self.host, self.path)
    }

    pub(crate) fn base_reference(&self) -> String {
        format!("refs/heads/{}", self.base)
    }

    pub(crate) fn route(&self) -> Route {
        Route {
            host: self.host.clone(),
            methods: vec!["GET".into(), "POST".into()],
            path_prefix: self.path.clone(),
            credential: Some(GIT_CREDENTIAL.into()),
            git: Some(GitScope {
                create_branch: self.branch.clone(),
            }),
        }
    }
}

fn is_plain(segment: &str) -> bool {
    let legal = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
    !segment.is_empty()
        && !segment.starts_with('.')
        && !segment.ends_with('.')
        && !segment.ends_with(".lock")
        && !segment.contains("..")
        && segment.bytes().all(legal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_repository_and_a_new_branch() {
        for repository in [
            "https://github.com/team/sdk",
            "https://github.com/team/sdk.git",
        ] {
            let target = PublishTarget::parse(repository, "main", "fix/cve-742").unwrap();
            assert_eq!(target.repository(), "github.com/team/sdk.git");
            assert_eq!(target.guest_url(), "http://github.com/team/sdk.git");
        }
    }

    #[test]
    fn refuses_shared_branches_and_unsafe_names() {
        let parse = |branch: &str| PublishTarget::parse("https://h.example/t/r", "next", branch);
        for shared in ["next", "main", "Master"] {
            assert!(matches!(parse(shared), Err(TargetError::Shared(_))));
        }
        for name in [
            "", "-f", "a b", "a..b", "a//b", "a/.b", "a.lock", "a:b", "+a", "a~1",
        ] {
            assert!(matches!(parse(name), Err(TargetError::Branch(_))), "{name}");
        }
    }

    #[test]
    fn refuses_urls_that_carry_more_than_a_repository() {
        for url in [
            "http://github.com/t/r",
            "https://token@github.com/t/r",
            "https://github.com:8443/t/r",
            "https://github.com/t/r?x=1",
            "https://10.0.0.1/t/r",
            "https://github.com/t",
            "git@github.com:t/r",
        ] {
            let parsed = PublishTarget::parse(url, "main", "fix");
            assert_eq!(parsed, Err(TargetError::Repository), "{url}");
        }
    }
}
