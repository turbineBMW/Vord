//! Unlocking with a touch of the user's watch on the NFC reader, through the
//! `watch-bump` program (~/Projects/watch-unlock).
//!
//! `watch-bump seal` seals the user key to the watch, without the watch being
//! there; the result is kept in `watch.json`. `watch-bump open` waits for a
//! touch and gives the key back: the watch's part of it never leaves the watch,
//! which must be unlocked, so the file is no use without it. `watch-bump allow`
//! waits for a touch that says yes to one request of a vault that's open.
//!
//! A touch races the dialog it can stand in for ([`either`]): the first answer
//! counts and the other program is stopped.

use crate::crypto::SymmetricKey;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use zeroize::Zeroizing;

const PROGRAM: &str = "watch-bump";

/// The program, on `PATH` or in ~/.local/bin (XDG autostart doesn't have it).
pub fn program() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/bin"));
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .chain(home)
        .map(|dir| dir.join(PROGRAM))
        .find(|path| path.is_file())
}

/// Whether a watch is paired with this computer. Blocks briefly.
pub fn paired(program: &Path) -> bool {
    Command::new(program)
        .arg("status")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Seal the user key so that only a touch opens it.
pub fn seal(program: &Path, user_key: &SymmetricKey) -> Option<String> {
    let mut command = Command::new(program);
    command.arg("seal");
    let output = Stop::default().output(command, &user_key.to_bytes())?;
    let sealed = std::str::from_utf8(&output).ok()?.trim().to_string();
    (!sealed.is_empty()).then_some(sealed)
}

/// Wait for a touch and open what [`seal`] made.
pub fn open(program: &Path, sealed: &str, stop: &Stop) -> Option<Zeroizing<Vec<u8>>> {
    let mut command = Command::new(program);
    command.arg("open");
    stop.output(command, sealed.as_bytes())
}

/// Wait for a touch that allows one request.
pub fn allow(program: &Path, stop: &Stop) -> Option<()> {
    let mut command = Command::new(program);
    command.arg("allow");
    stop.output(command, b"").map(drop)
}

/// Stops the programs started with it, and any started later.
#[derive(Clone, Default)]
pub struct Stop(Arc<Mutex<Running>>);

#[derive(Default)]
struct Running {
    stopped: bool,
    /// Not waited for yet, so the numbers are still theirs.
    pids: Vec<libc::pid_t>,
}

impl Stop {
    pub fn stop(&self) {
        let mut running = self.0.lock().unwrap();
        running.stopped = true;
        for pid in &running.pids {
            // SAFETY: a plain system call; the child is ours and not reaped.
            unsafe { libc::kill(*pid, libc::SIGTERM) };
        }
    }

    /// Whether this is the same one, not just an equal one.
    pub fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn stopped(&self) -> bool {
        self.0.lock().unwrap().stopped
    }

    /// Run `command` with `input` on stdin; its stdout when it succeeds.
    pub fn output(&self, mut command: Command, input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = {
            let mut running = self.0.lock().unwrap();
            if running.stopped {
                return None;
            }
            let child = match command.spawn() {
                Ok(child) => child,
                Err(error) => {
                    let program = command.get_program().to_string_lossy();
                    log::warn!("could not run {program}: {error}");
                    return None;
                }
            };
            running.pids.push(child.id() as libc::pid_t);
            child
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input);
        }
        // Room enough that a secret isn't left behind by the buffer growing.
        let mut output = Zeroizing::new(Vec::with_capacity(4096));
        let read = child
            .stdout
            .take()
            .is_some_and(|mut stdout| stdout.read_to_end(&mut output).is_ok());
        let pid = child.id() as libc::pid_t;
        self.0.lock().unwrap().pids.retain(|p| *p != pid);
        let ok = child.wait().is_ok_and(|status| status.success());
        (ok && read && !self.stopped()).then_some(output)
    }
}

/// Ask through a dialog and wait for a touch at once. What the dialog says is
/// final, a refusal included; the touch only ever says yes. Blocks until then,
/// and until the program that lost has gone.
pub fn either<T: Send>(
    dialog: impl FnOnce(&Stop) -> Option<T> + Send,
    touch: impl FnOnce(&Stop) -> Option<T> + Send,
) -> Option<T> {
    let (dialog_stop, touch_stop) = (Stop::default(), Stop::default());
    std::thread::scope(|scope| {
        let (send, answers) = mpsc::channel();
        let touched = send.clone();
        let (d, t) = (&dialog_stop, &touch_stop);
        scope.spawn(move || {
            let _ = send.send(Some(dialog(d)));
        });
        scope.spawn(move || {
            let _ = touched.send(touch(t).map(Some));
        });
        // `None` is a touch that can't come any more: the dialog still can.
        let answer = answers.iter().flatten().next().flatten();
        dialog_stop.stop();
        touch_stop.stop();
        answer
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    fn run(script: &'static str) -> impl FnOnce(&Stop) -> Option<String> + Send {
        move |stop| {
            let output = stop.output(sh(script), b"")?;
            Some(String::from_utf8(output.to_vec()).unwrap())
        }
    }

    #[test]
    fn the_first_answer_counts_and_stops_the_other() {
        let start = Instant::now();
        let touched = either(run("exec sleep 20"), run("printf touch"));
        assert_eq!(touched.as_deref(), Some("touch"));
        let typed = either(run("printf typed"), run("exec sleep 20"));
        assert_eq!(typed.as_deref(), Some("typed"));
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_cancelled_dialog_is_no_but_a_failed_touch_is_not() {
        assert_eq!(either(run("exit 1"), run("exec sleep 20")), None);
        let typed = either(run("sleep 0.3; printf typed"), run("exit 1"));
        assert_eq!(typed.as_deref(), Some("typed"));
    }

    #[test]
    fn input_goes_in_and_nothing_starts_once_stopped() {
        let stop = Stop::default();
        let output = stop.output(sh("cat"), b"sealed").unwrap();
        assert_eq!(output.as_slice(), b"sealed");
        stop.stop();
        assert!(stop.output(sh("echo late"), b"").is_none());
    }
}
