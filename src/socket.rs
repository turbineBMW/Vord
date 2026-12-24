//! Vord's Unix sockets in `$XDG_RUNTIME_DIR/vord` (mode 0700): the SSH
//! agent's and the browser extension's. Listening, stopping, and telling
//! who connected.

use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The directory the sockets are in.
pub fn dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("vord")
}

/// A listening socket. Dropping it stops listening at once; connections
/// already open run on until they close.
pub struct Server {
    path: PathBuf,
    /// Never written to: closing it wakes the accept thread.
    _stop: UnixStream,
}

impl Server {
    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Here, not on the accept thread, which could otherwise remove the
        // socket of an agent started right after this one.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Listen at `path` until the [`Server`] is dropped. Returns once the socket
/// is bound; accepting happens on a thread of its own, asleep until someone
/// connects, and each connection gets a thread that runs `serve_one`.
pub fn serve(
    path: PathBuf,
    name: &'static str,
    serve_one: impl Fn(UnixStream) -> std::io::Result<()> + Send + Sync + 'static,
) -> std::io::Result<Server> {
    let dir = path.parent().expect("a directory");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    // A socket left by an earlier run (Vord is single-instance).
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    // The client may be gone again between the wake-up and the accept.
    listener.set_nonblocking(true)?;
    let (stop, stopped) = UnixStream::pair()?;
    let serve_one = Arc::new(serve_one);
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            while wait_for_client(&listener, &stopped) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let serve_one = serve_one.clone();
                        let _ = std::thread::Builder::new()
                            .name(format!("{name}-client"))
                            .spawn(move || {
                                let served = stream
                                    .set_nonblocking(false)
                                    .and_then(|()| serve_one(stream));
                                if let Err(error) = served {
                                    log::debug!("{name}: a connection ended: {error}");
                                }
                            });
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                    Err(error) => {
                        log::warn!("{name}: {error}");
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        })?;
    Ok(Server { path, _stop: stop })
}

/// Sleep until a client connects (true) or the other end of `stopped`
/// closes (false).
fn wait_for_client(listener: &UnixListener, stopped: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let mut fds = [stopped.as_raw_fd(), listener.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        // SAFETY: `fds` is an array of the length given, and both
        // descriptors stay open for the call.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) } >= 0 {
            return fds[0].revents == 0;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            log::warn!("waiting for a client: {error}");
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// Who's on the other end: its process id. Refuses another user's process.
pub fn peer(stream: &UnixStream) -> std::io::Result<i32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the size given.
    let ok = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if ok != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: getuid can't fail.
    if cred.uid != unsafe { libc::getuid() } {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "another user's process",
        ));
    }
    Ok(cred.pid)
}

fn comm(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|c| c.trim().to_string())
}

fn parent(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name is in parentheses and may hold spaces; the parent's pid is
    // the second field after it.
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// The name of the process that started `pid`.
pub fn parent_name(pid: i32) -> Option<String> {
    parent(pid).and_then(comm)
}

/// A process's name, and its parent's ("ssh, from git").
pub fn process_name(pid: i32) -> String {
    match (comm(pid), parent_name(pid)) {
        (Some(name), Some(parent)) if parent != name && !is_shell(&parent) => {
            format!("{name}, from {parent}")
        }
        (Some(name), _) => name,
        (None, _) => "A program".into(),
    }
}

/// A program, to tell the ones allowed to use something from the rest: the
/// file it runs, and its name (scripts share their interpreter's file).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct App {
    exe: PathBuf,
    pub name: String,
}

impl App {
    fn of(pid: i32) -> Option<Self> {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        Some(Self {
            exe,
            name: comm(pid)?,
        })
    }

    #[cfg(test)]
    pub fn test(name: &str) -> Self {
        Self {
            exe: Path::new("/usr/bin").join(name),
            name: name.into(),
        }
    }
}

/// The program `pid` works for: `git`, when git started OpenSSH; otherwise
/// itself, as when `ssh` was typed in a terminal. `None` when that can't be
/// told.
pub fn app(pid: i32) -> Option<App> {
    let own = App::of(pid)?;
    let openssh = own
        .exe
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with("ssh"));
    if !openssh {
        return Some(own);
    }
    let parent = parent(pid)?;
    // Orphaned, or started by the session: nobody in particular.
    if parent <= 1 || comm(parent).is_some_and(|n| is_shell(&n) || n == "systemd") {
        return Some(own);
    }
    App::of(parent)
}

/// The program that started `pid`.
pub fn parent_app(pid: i32) -> Option<App> {
    parent(pid).and_then(App::of)
}

fn is_shell(name: &str) -> bool {
    matches!(name, "bash" | "zsh" | "fish" | "sh" | "dash" | "nu")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_known_by_its_file() {
        let me = app(std::process::id() as i32).unwrap();
        assert_eq!(me.exe, std::env::current_exe().unwrap());
        assert!(app(-1).is_none());
    }

    /// `ssh` started by a program counts as that program.
    #[test]
    fn openssh_works_for_its_parent() {
        // Waits for a key on its stdin.
        let Ok(mut keygen) = std::process::Command::new("ssh-keygen")
            .args(["-l", "-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            eprintln!("no ssh-keygen; skipped");
            return;
        };
        let found = app(keygen.id() as i32);
        let _ = keygen.kill();
        let _ = keygen.wait();
        assert_eq!(found, App::of(std::process::id() as i32));
    }
}
