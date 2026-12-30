//! Asking through `$SSH_ASKPASS`, the program OpenSSH runs for passphrases
//! and confirmations (on Omarchy, the shell's fullscreen password dialog).
//! The SSH agent uses it to unlock the vault and to ask before a key signs,
//! so neither needs Vord's window.
//!
//! OpenSSH's protocol: the prompt is the only argument, the answer comes back
//! on stdout, and exit status 0 means OK. With `SSH_ASKPASS_PROMPT=confirm`
//! it's a yes/no question with nothing to type. `ASKPASS_REASON` is
//! Omarchy's: a sentence its dialog shows under the prompt; other askpass
//! programs ignore it. So are the other `ASKPASS_` variables:
//! `ASKPASS_ACTION` labels its button, and `ASKPASS_KEEP` (seconds and `lock`,
//! separated by commas) has it offer to let the approval last, under the
//! sentence in `ASKPASS_KEEP_LABEL`. What was picked comes back as one more
//! line of stdout, `keep=300`; without that line it's for this once.
//!
//! Every call blocks until the user answers: run them on a worker.

use crate::watch::Stop;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

/// The session's askpass program from `$SSH_ASKPASS`, if set and usable.
pub fn env_program() -> Option<PathBuf> {
    let raw = std::env::var_os("SSH_ASKPASS").filter(|p| !p.is_empty())?;
    usable_path(PathBuf::from(raw))
}

/// The askpass program to run: `$SSH_ASKPASS`, then a remembered path from
/// an earlier session (for XDG autostart, where shell profiles aren't read),
/// then `omarchy-askpass` on `PATH` or in Omarchy's plugin directory.
pub fn program(saved: Option<&str>) -> Option<PathBuf> {
    if let Some(program) = env_program() {
        return Some(program);
    }
    if let Some(program) = saved
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .and_then(usable_path)
    {
        return Some(program);
    }
    omarchy_askpass()
}

fn usable_path(path: PathBuf) -> Option<PathBuf> {
    // A bare name is looked up on PATH when it runs; a path must exist.
    (!path.is_absolute() || path.is_file()).then_some(path)
}

fn omarchy_askpass() -> Option<PathBuf> {
    if let Some(found) = find_in_path("omarchy-askpass") {
        return Some(found);
    }
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    omarchy_plugin_askpass(&config.join("omarchy").join("plugins"))
}

fn omarchy_plugin_askpass(plugins_dir: &Path) -> Option<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(plugins_dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path().join("bin").join("omarchy-askpass"))
        .filter(|path| path.is_file())
        .collect();
    entries.sort();
    entries.into_iter().next()
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// How long an approval lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    Once,
    For(Duration),
    UntilLocked,
}

/// What `ASKPASS_KEEP` offers.
const KEEP: &str = "300,900,3600,lock";

impl Keep {
    /// The `keep=` line, taken only when it's one of those offered.
    fn read(line: &str) -> Self {
        let Some(picked) = line.trim_end().strip_prefix("keep=") else {
            return Self::Once;
        };
        if !KEEP.split(',').any(|offered| offered == picked) {
            return Self::Once;
        }
        match picked.parse() {
            Ok(seconds) => Self::For(Duration::from_secs(seconds)),
            Err(_) => Self::UntilLocked,
        }
    }
}

/// What to ask.
#[derive(Clone, Debug, Default)]
pub struct Question {
    pub prompt: String,
    pub reason: String,
    /// The button's label, where "Authorize" or "Allow" says too little.
    pub action: Option<String>,
    /// Offer to let the approval last; the sentence says for whom and what.
    pub keep: Option<String>,
}

/// Ask for something to type (a PIN, a password). `None` when cancelled or
/// the program couldn't run.
pub fn secret(program: &Path, question: &Question) -> Option<(Zeroizing<String>, Keep)> {
    secret_until(program, question, &Stop::default())
}

/// [`secret`], until it's stopped, which closes the dialog.
pub fn secret_until(
    program: &Path,
    question: &Question,
    stop: &Stop,
) -> Option<(Zeroizing<String>, Keep)> {
    let output = run(program, question, false, stop)?;
    let text = std::str::from_utf8(&output).ok()?;
    let (secret, rest) = text.split_once('\n').unwrap_or((text, ""));
    let secret = Zeroizing::new(secret.trim_end_matches('\r').to_string());
    Some((secret, keep(question, rest)))
}

/// Ask yes or no; `None` is no.
pub fn confirm(program: &Path, question: &Question, stop: &Stop) -> Option<Keep> {
    let output = run(program, question, true, stop)?;
    Some(keep(question, std::str::from_utf8(&output).unwrap_or("")))
}

fn keep(question: &Question, output: &str) -> Keep {
    match question.keep {
        Some(_) => output
            .lines()
            .map(Keep::read)
            .find(|keep| *keep != Keep::Once)
            .unwrap_or(Keep::Once),
        None => Keep::Once,
    }
}

/// Stdout when the program says OK.
fn run(
    program: &Path,
    question: &Question,
    confirm: bool,
    stop: &Stop,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut command = Command::new(program);
    command
        .arg(&question.prompt)
        .env("ASKPASS_REASON", &question.reason)
        .stderr(Stdio::inherit());
    let keep = question.keep.is_some().then_some(KEEP);
    for (name, value) in [
        ("SSH_ASKPASS_PROMPT", confirm.then_some("confirm")),
        ("ASKPASS_ACTION", question.action.as_deref()),
        ("ASKPASS_KEEP", keep),
        ("ASKPASS_KEEP_LABEL", question.keep.as_deref()),
    ] {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    stop.output(command, b"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in askpass that echoes what it was given, or refuses.
    fn fake(dir: &Path, script: &str) -> PathBuf {
        let path = dir.join("askpass");
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn question(prompt: &str, reason: &str) -> Question {
        Question {
            prompt: prompt.into(),
            reason: reason.into(),
            ..Question::default()
        }
    }

    #[test]
    fn passes_prompt_and_reason_and_trims_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let program = fake(
            dir.path(),
            r#"printf '%s|%s|%s|%s\n' "$1" "$ASKPASS_REASON" "${SSH_ASKPASS_PROMPT:-none}" "${ASKPASS_KEEP:-none}""#,
        );
        let (answer, keep) = secret(&program, &question("Vord PIN", "git wants a key")).unwrap();
        assert_eq!(answer.as_str(), "Vord PIN|git wants a key|none|none");
        assert_eq!(keep, Keep::Once);
    }

    #[test]
    fn confirm_sets_the_openssh_mode() {
        let dir = tempfile::tempdir().unwrap();
        let program = fake(dir.path(), r#"[ "$SSH_ASKPASS_PROMPT" = confirm ]"#);
        assert_eq!(
            confirm(&program, &question("Use SSH key?", ""), &Stop::default()),
            Some(Keep::Once)
        );
        assert!(secret(&program, &question("PIN", "")).is_none());
    }

    #[test]
    fn an_approval_lasts_only_as_offered() {
        let dir = tempfile::tempdir().unwrap();
        let offer = Question {
            keep: Some("Let git use “GitHub”".into()),
            action: Some("Unlock".into()),
            ..question("PIN", "")
        };
        let program = fake(
            dir.path(),
            r#"[ "$ASKPASS_KEEP_LABEL$ASKPASS_ACTION" ] && echo 1234; echo keep=${ASKPASS_KEEP##*,}"#,
        );
        let (pin, keep) = secret(&program, &offer).unwrap();
        assert_eq!((pin.as_str(), keep), ("1234", Keep::UntilLocked));
        // Not offered, so not taken.
        let stop = Stop::default();
        assert_eq!(
            confirm(&program, &question("Use?", ""), &stop),
            Some(Keep::Once)
        );

        for (line, keep) in [
            ("keep=300", Keep::For(Duration::from_secs(300))),
            ("keep=3600", Keep::For(Duration::from_secs(3600))),
            ("keep=999999", Keep::Once),
            ("", Keep::Once),
        ] {
            let program = fake(dir.path(), &format!("echo '{line}'"));
            assert_eq!(confirm(&program, &offer, &stop), Some(keep), "{line}");
        }
        // A password that looks like the line is a password.
        let program = fake(dir.path(), "echo keep=300");
        let (password, keep) = secret(&program, &offer).unwrap();
        assert_eq!((password.as_str(), keep), ("keep=300", Keep::Once));
    }

    #[test]
    fn cancelling_or_a_missing_program_is_no() {
        let dir = tempfile::tempdir().unwrap();
        let program = fake(dir.path(), "exit 1");
        assert!(secret(&program, &question("PIN", "")).is_none());
        assert!(confirm(&program, &question("Use SSH key?", ""), &Stop::default()).is_none());
        assert!(secret(&dir.path().join("missing"), &question("PIN", "")).is_none());
    }

    #[test]
    fn finds_omarchy_plugin_and_saved_program() {
        let dir = tempfile::tempdir().unwrap();
        let plugin_bin = dir.path().join("turbinebmw.askpass").join("bin");
        std::fs::create_dir_all(&plugin_bin).unwrap();
        let askpass = plugin_bin.join("omarchy-askpass");
        std::fs::write(&askpass, "#!/bin/sh\nexit 0\n").unwrap();
        assert_eq!(omarchy_plugin_askpass(dir.path()), Some(askpass.clone()));

        let missing = dir.path().join("does-not-exist");
        assert!(usable_path(missing).is_none());
        assert_eq!(usable_path(askpass.clone()), Some(askpass));
        assert_eq!(
            usable_path(PathBuf::from("omarchy-askpass")),
            Some(PathBuf::from("omarchy-askpass"))
        );
    }
}
