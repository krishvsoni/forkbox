use std::sync::LazyLock;

use regex::Regex;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReportError {
    #[error("report is empty")]
    Empty,
    #[error("report line {0} has a hidden or control character")]
    HiddenCharacter(usize),
    #[error("report line {0} has HTML")]
    Html(usize),
    #[error("report line {0} has a link or image, write addresses as hxxps[:]//")]
    LiveLink(usize),
}

static HTML: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"<[A-Za-z/!?]").ok());
static LINK: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z][a-z0-9+.-]*://|\bwww\.|\]\s*[(\[:]|\b(?:data|javascript|vbscript|file|mailto):\S").ok()
});

pub fn check(text: &str) -> Result<(), ReportError> {
    if text.trim().is_empty() {
        return Err(ReportError::Empty);
    }
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.chars().any(is_hidden) {
            return Err(ReportError::HiddenCharacter(number));
        }
        if matches(&HTML, line) {
            return Err(ReportError::Html(number));
        }
        if matches(&LINK, line) {
            return Err(ReportError::LiveLink(number));
        }
    }
    Ok(())
}

pub(crate) fn is_hidden(character: char) -> bool {
    (character.is_control() && character != '\t')
        || matches!(
            character,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

fn matches(pattern: &LazyLock<Option<Regex>>, line: &str) -> bool {
    pattern.as_ref().is_none_or(|regex| regex.is_match(line))
}
