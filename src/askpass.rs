//! Asking through `$SSH_ASKPASS`, the program OpenSSH runs for passphrases
//! and confirmations (on Omarchy, the shell's fullscreen password dialog).
//! The SSH agent uses it to unlock the vault and to ask before a key signs,
//! so neither needs Vord's window.
//!
//! OpenSSH's protocol: the prompt is the only argument, the answer comes back
//! on stdout, and exit status 0 means OK. With `SSH_ASKPASS_PROMPT=confirm`
//! it's a yes/no question with nothing to type. `ASKPASS_REASON` is
//! Omarchy's: a sentence its dialog shows under the prompt; other askpass
//! programs ignore it.
//!
//! Every call blocks until the user answers: run them on a worker.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

/// Ask for something to type (a PIN, a password). `None` when cancelled or
/// the program couldn't run.
pub fn secret(program: &Path, prompt: &str, reason: &str) -> Option<Zeroizing<String>> {
    let output = run(program, prompt, reason, false)?;
    let mut text = Zeroizing::new(String::from_utf8(output.to_vec()).ok()?);
    while text.ends_with(['\n', '\r']) {
        text.pop();
    }
    Some(text)
}

/// Ask yes or no.
pub fn confirm(program: &Path, prompt: &str, reason: &str) -> bool {
    run(program, prompt, reason, true).is_some()
}

/// Stdout when the program says OK.
fn run(program: &Path, prompt: &str, reason: &str, confirm: bool) -> Option<Zeroizing<Vec<u8>>> {
    let mut command = Command::new(program);
    command
        .arg(prompt)
        .env("ASKPASS_REASON", reason)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if confirm {
        command.env("SSH_ASKPASS_PROMPT", "confirm");
    } else {
        command.env_remove("SSH_ASKPASS_PROMPT");
    }
    let output = match command.output() {
        Ok(output) => output,
        Err(error) => {
            log::warn!("askpass: could not run {}: {error}", program.display());
            return None;
        }
    };
    let stdout = Zeroizing::new(output.stdout);
    output.status.success().then_some(stdout)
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

    #[test]
    fn passes_prompt_and_reason_and_trims_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let program = fake(
            dir.path(),
            r#"printf '%s|%s|%s\n' "$1" "$ASKPASS_REASON" "${SSH_ASKPASS_PROMPT:-none}""#,
        );
        let answer = secret(&program, "Vord PIN", "git wants a key").unwrap();
        assert_eq!(answer.as_str(), "Vord PIN|git wants a key|none");
    }

    #[test]
    fn confirm_sets_the_openssh_mode() {
        let dir = tempfile::tempdir().unwrap();
        let program = fake(dir.path(), r#"[ "$SSH_ASKPASS_PROMPT" = confirm ]"#);
        assert!(confirm(&program, "Use SSH key?", ""));
        assert!(secret(&program, "PIN", "").is_none());
    }

    #[test]
    fn cancelling_or_a_missing_program_is_no() {
        let dir = tempfile::tempdir().unwrap();
        let program = fake(dir.path(), "exit 1");
        assert!(secret(&program, "PIN", "").is_none());
        assert!(!confirm(&program, "Use SSH key?", ""));
        assert!(secret(&dir.path().join("missing"), "PIN", "").is_none());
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
