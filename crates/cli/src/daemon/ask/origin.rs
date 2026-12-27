//! The one line that says who is asking and from where, shown on approval
//! cards, in biometric prompts and on other devices: "OpenCode in oss/gbfm
//! over SSH".

use std::path::{Component, Path};

use super::{caller_display, clean_text};
use crate::protocol::{CallerClass, CallerInfo};

/// Phones show at most this many characters of a caller.
const MAX_CHARS: usize = 64;
const MAX_NAME_CHARS: usize = 20;
const UNVERIFIED: &str = " · unverified";

pub(in crate::daemon) fn describe(caller: &CallerInfo) -> String {
    if caller.class == CallerClass::App {
        return "Deadbolt".into();
    }
    let cwd = (caller.pid != 0)
        .then(|| deadbolt_os::cwd::of(caller.pid))
        .flatten();
    let home = std::env::var_os("HOME");
    compose(
        &caller_display(caller),
        cwd.as_deref(),
        home.as_deref().map(Path::new),
        over_ssh(caller),
    )
}

fn over_ssh(caller: &CallerInfo) -> bool {
    caller.ancestry.iter().any(|a| a.name.starts_with("sshd"))
}

fn compose(display: &str, cwd: Option<&Path>, home: Option<&Path>, ssh: bool) -> String {
    let (name, suffix) = match display.strip_suffix(UNVERIFIED) {
        Some(name) => (name, UNVERIFIED),
        None => (display, ""),
    };
    let name = clean_text(name, MAX_NAME_CHARS, "Local process");
    let ssh = if ssh { " over SSH" } else { "" };
    let used = name.chars().count() + ssh.len() + suffix.chars().count() + " in ".len();
    let place = cwd
        .and_then(|cwd| folder(cwd, home))
        .map(|folder| format!(" in {}", keep_end(&folder, MAX_CHARS.saturating_sub(used))))
        .unwrap_or_default();
    format!("{name}{place}{ssh}{suffix}")
}

/// The last two folders, which name a project better than a full path.
fn folder(cwd: &Path, home: Option<&Path>) -> Option<String> {
    if home == Some(cwd) {
        return Some("~".into());
    }
    let relative = home.and_then(|home| cwd.strip_prefix(home).ok());
    let names: Vec<_> = relative
        .unwrap_or(cwd)
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_string_lossy()),
            _ => None,
        })
        .collect();
    let last = names.get(names.len().saturating_sub(2)..)?;
    let joined = clean_text(&last.join("/"), usize::MAX, "");
    (!joined.is_empty()).then_some(joined)
}

fn keep_end(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.into();
    }
    let tail: String = text.chars().skip(count + 1 - max).collect();
    format!("…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(display: &str, cwd: &str, ssh: bool) -> String {
        compose(
            display,
            Some(Path::new(cwd)),
            Some(Path::new("/home/sam")),
            ssh,
        )
    }

    #[test]
    fn names_the_project_and_the_way_in() {
        assert_eq!(
            line("OpenCode", "/home/sam/source/oss/gbfm", false),
            "OpenCode in oss/gbfm"
        );
        assert_eq!(
            line("OpenCode · unverified", "/home/sam/source/oss/gbfm", true),
            "OpenCode in oss/gbfm over SSH · unverified"
        );
        assert_eq!(line("zsh", "/home/sam", false), "zsh in ~");
        assert_eq!(line("cron", "/", false), "cron");
    }

    #[test]
    fn long_names_fit_a_phone_and_keep_their_ends() {
        let long = format!("/srv/{}/{}-api", "w".repeat(40), "p".repeat(40));
        let text = line(&format!("{} · unverified", "a".repeat(40)), &long, true);
        assert_eq!(text.chars().count(), MAX_CHARS);
        assert!(text.ends_with("-api over SSH · unverified"), "{text}");
    }
}
