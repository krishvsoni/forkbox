use serde::Deserialize;
use thiserror::Error;
use url::Url;

const HEADER: usize = 4;
const MAX_COMMANDS: usize = 64;
const PACK: &[u8] = b"PACK";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitScope {
    pub create_branch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GitRefusal {
    #[error("not a git endpoint of this repository")]
    Endpoint,
    #[error("push is malformed")]
    Malformed,
    #[error("push uses an option that is not allowed")]
    Option,
    #[error("push must change exactly one branch")]
    NotOneBranch,
    #[error("push targets a branch outside its scope")]
    WrongBranch,
    #[error("push would change or delete an existing branch")]
    NotACreation,
}

struct Update<'a> {
    old: &'a str,
    new: &'a str,
    name: &'a str,
}

impl GitScope {
    pub(crate) fn check(
        &self,
        method: &str,
        url: &Url,
        repository: &str,
        body: &[u8],
    ) -> Result<(), GitRefusal> {
        let endpoint = url.path().strip_prefix(repository);
        match (method, endpoint, url.query()) {
            (
                "GET",
                Some("/info/refs"),
                Some("service=git-upload-pack" | "service=git-receive-pack"),
            )
            | ("POST", Some("/git-upload-pack"), None) => Ok(()),
            ("POST", Some("/git-receive-pack"), None) => self.check_push(body),
            _ => Err(GitRefusal::Endpoint),
        }
    }

    fn check_push(&self, body: &[u8]) -> Result<(), GitRefusal> {
        let update = only_update(body)?;
        if update.name.strip_prefix("refs/heads/") != Some(&self.create_branch) {
            return Err(GitRefusal::WrongBranch);
        }
        if !is_zero(update.old) || is_zero(update.new) {
            return Err(GitRefusal::NotACreation);
        }
        Ok(())
    }
}

fn only_update(body: &[u8]) -> Result<Update<'_>, GitRefusal> {
    let mut rest = body;
    let mut found = None;
    for _ in 0..MAX_COMMANDS {
        let Some(line) = next_line(&mut rest)? else {
            if !rest.starts_with(PACK) {
                return Err(GitRefusal::Malformed);
            }
            return found.ok_or(GitRefusal::NotOneBranch);
        };
        let line = std::str::from_utf8(line).map_err(|_| GitRefusal::Malformed)?;
        if line.starts_with("shallow ") && found.is_none() {
            continue;
        }
        let (command, options) = line.split_once('\0').unwrap_or((line, ""));
        if options
            .split_whitespace()
            .any(|option| option == "push-options" || option.starts_with("push-cert"))
        {
            return Err(GitRefusal::Option);
        }
        let update = parse_update(command).ok_or(GitRefusal::Malformed)?;
        if found.replace(update).is_some() {
            return Err(GitRefusal::NotOneBranch);
        }
    }
    Err(GitRefusal::Malformed)
}

fn next_line<'a>(rest: &mut &'a [u8]) -> Result<Option<&'a [u8]>, GitRefusal> {
    let header = rest.get(..HEADER).ok_or(GitRefusal::Malformed)?;
    if !header.iter().all(u8::is_ascii_hexdigit) {
        return Err(GitRefusal::Malformed);
    }
    let length = std::str::from_utf8(header)
        .ok()
        .and_then(|digits| usize::from_str_radix(digits, 16).ok())
        .ok_or(GitRefusal::Malformed)?;
    if length == 0 {
        *rest = &rest[HEADER..];
        return Ok(None);
    }
    let line = rest.get(HEADER..length).ok_or(GitRefusal::Malformed)?;
    *rest = &rest[length..];
    Ok(Some(line))
}

fn parse_update(command: &str) -> Option<Update<'_>> {
    let command = command.strip_suffix('\n').unwrap_or(command);
    let (old, rest) = command.split_once(' ')?;
    let (new, name) = rest.split_once(' ')?;
    (is_object(old) && is_object(new) && old.len() == new.len()).then_some(Update {
        old,
        new,
        name,
    })
}

fn is_object(id: &str) -> bool {
    matches!(id.len(), 40 | 64) && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_zero(id: &str) -> bool {
    id.bytes().all(|byte| byte == b'0')
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO: &str = "0000000000000000000000000000000000000000";
    const TIP: &str = "1111111111111111111111111111111111111111";
    const BRANCH: &str = "refs/heads/fix/cve-742";

    fn line(text: &str) -> String {
        format!("{:04x}{text}", text.len() + HEADER)
    }

    fn push(lines: &[String]) -> Result<(), GitRefusal> {
        let body = format!("{}0000PACKdata", lines.concat());
        scope().check_push(body.as_bytes())
    }

    fn scope() -> GitScope {
        GitScope {
            create_branch: "fix/cve-742".into(),
        }
    }

    fn create(name: &str) -> String {
        line(&format!("{ZERO} {TIP} {name}\0 report-status agent=git/2"))
    }

    #[test]
    fn creates_only_the_named_branch() {
        assert_eq!(push(&[create(BRANCH)]), Ok(()));
        let shallow = line(&format!("shallow {TIP}"));
        assert_eq!(push(&[shallow, create(BRANCH)]), Ok(()));
        for name in [
            "refs/heads/main",
            "refs/heads/fix/cve-742/more",
            "refs/heads/fix/cve-742 ",
            "refs/tags/fix/cve-742",
            "fix/cve-742",
        ] {
            assert_eq!(push(&[create(name)]), Err(GitRefusal::WrongBranch));
        }
    }

    #[test]
    fn never_changes_or_deletes_an_existing_branch() {
        let overwrite = line(&format!("{TIP} {TIP} {BRANCH}\0"));
        assert_eq!(push(&[overwrite]), Err(GitRefusal::NotACreation));
        for old in [TIP, ZERO] {
            let delete = line(&format!("{old} {ZERO} {BRANCH}\0"));
            assert_eq!(push(&[delete]), Err(GitRefusal::NotACreation));
        }
    }

    #[test]
    fn a_second_branch_cannot_hide_behind_the_first() {
        let second = line(&format!("{ZERO} {TIP} refs/heads/main"));
        let both = push(&[create(BRANCH), second]);
        assert_eq!(both, Err(GitRefusal::NotOneBranch));
        assert_eq!(push(&[]), Err(GitRefusal::NotOneBranch));
    }

    #[test]
    fn refuses_push_options_and_malformed_bodies() {
        let option = line(&format!("{ZERO} {TIP} {BRANCH}\0 push-options"));
        assert_eq!(push(&[option]), Err(GitRefusal::Option));
        let complete = create(BRANCH);
        for body in ["", "00", "zzzz", "0003", "+00a", "ffff", "0000", &complete] {
            let refused = scope().check_push(body.as_bytes());
            assert!(refused.is_err(), "{body}");
        }
        assert!(scope().check_push(&[0x1f, 0x8b, 8, 0, 0]).is_err());
    }

    #[test]
    fn only_git_endpoints_of_the_repository_exist() {
        let check = |method: &str, rest: &str| {
            let url = format!("https://git.example.com/team/sdk.git{rest}");
            let url = Url::parse(&url).unwrap();
            scope().check(method, &url, "/team/sdk.git", b"")
        };
        assert!(check("GET", "/info/refs?service=git-receive-pack").is_ok());
        assert!(check("POST", "/git-upload-pack").is_ok());
        for (method, rest) in [
            ("GET", ""),
            ("GET", "/info/refs"),
            ("GET", "/info/refs?service=git-upload-pack&x=1"),
            ("GET", "/settings"),
            ("POST", "/info/lfs/objects/batch"),
            ("POST", "/git-receive-pack?x=1"),
        ] {
            assert_eq!(check(method, rest), Err(GitRefusal::Endpoint), "{rest}");
        }
    }
}
