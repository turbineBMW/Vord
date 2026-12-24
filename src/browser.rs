//! The browser extension's way in: `extension/` ⇄ the bridge ⇄ Vord.
//!
//! The browser starts `vord` as a native messaging host (its first argument
//! is then the extension's origin). That process, the bridge, holds nothing:
//! it passes frames between the browser and Vord's socket in
//! `$XDG_RUNTIME_DIR/vord`. Vord itself answers, so its lock is the only
//! lock: while it's locked there is nothing here to give.
//!
//! Both sides use native messaging's framing: a length in 4 native-endian
//! bytes, then JSON. A request has an `id` its answer repeats; an `event`
//! comes unasked.

use crate::socket::{self, Server};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Fixed by the `key` in extension/manifest.json.
pub const EXTENSION_ID: &str = "ncmkiknefhfgjafabbfpedjbfkgfabfn";
const HOST_NAME: &str = "io.github.turbinebmw.vord";
/// The most a browser takes from a native host in one message.
const MAX_FRAME: usize = 1024 * 1024;

type Frame = Zeroizing<Vec<u8>>;

pub fn socket_path() -> PathBuf {
    socket::dir().join("browser.sock")
}

fn read_frame(from: &mut impl Read) -> std::io::Result<Option<Frame>> {
    let mut length = [0u8; 4];
    match from.read_exact(&mut length) {
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let length = u32::from_ne_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(std::io::Error::new(ErrorKind::InvalidData, "bad length"));
    }
    let mut body = Zeroizing::new(vec![0u8; length]);
    from.read_exact(&mut body)?;
    Ok(Some(body))
}

fn write_frame(to: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
    to.write_all(&(body.len() as u32).to_ne_bytes())?;
    to.write_all(body)?;
    to.flush()
}

fn encode(value: &impl Serialize) -> Frame {
    // Room for any usual answer, so growing doesn't leave copies behind.
    let mut out = Zeroizing::new(Vec::with_capacity(16 * 1024));
    serde_json::to_writer(&mut *out, value).expect("serialisable");
    out
}

// ---- the bridge (its own process, started by the browser) ----------------

/// Whether these arguments are a browser starting its native host.
pub fn started_by_browser(args: &[String]) -> bool {
    args.get(1)
        .is_some_and(|a| a.starts_with("chrome-extension://"))
}

/// Pass frames both ways until the browser closes its end. Vord may come
/// and go meanwhile; without it, requests are answered with "off".
pub fn bridge() -> std::io::Result<()> {
    let out = Arc::new(Mutex::new(std::io::stdout()));
    let mut stdin = std::io::stdin().lock();
    let mut vord: Option<(UnixStream, Arc<AtomicBool>)> = None;
    while let Some(frame) = read_frame(&mut stdin)? {
        #[derive(Deserialize)]
        struct Head {
            id: u64,
            #[serde(rename = "type")]
            kind: String,
        }
        let Ok(head) = serde_json::from_slice::<Head>(&frame) else {
            continue;
        };
        if head.kind == "open" {
            // Starts Vord, or raises the window of the one running.
            let started = std::process::Command::new(own_exe()?)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .process_group(0)
                .spawn()
                .map(|mut child| {
                    std::thread::spawn(move || child.wait());
                });
            let answer = match started {
                Ok(()) => json!({ "id": head.id, "ok": true }),
                Err(error) => {
                    json!({ "id": head.id, "error": "off", "message": error.to_string() })
                }
            };
            write_frame(&mut *out.lock().unwrap(), &encode(&answer))?;
            continue;
        }
        if vord
            .as_ref()
            .is_some_and(|(_, up)| !up.load(Ordering::Acquire))
        {
            vord = None;
        }
        if vord.is_none() {
            vord = connect(&out).ok();
        }
        let sent = vord
            .as_mut()
            .is_some_and(|(stream, _)| write_frame(stream, &frame).is_ok());
        if !sent {
            vord = None;
            let answer = json!({
                "id": head.id,
                "error": "off",
                "message": "Vord isn't running, or its browser extension is off in Preferences.",
            });
            write_frame(&mut *out.lock().unwrap(), &encode(&answer))?;
        }
    }
    Ok(())
}

/// Connect to Vord, passing on what it says from a thread. The flag turns
/// false when it hangs up.
fn connect(out: &Arc<Mutex<std::io::Stdout>>) -> std::io::Result<(UnixStream, Arc<AtomicBool>)> {
    let stream = UnixStream::connect(socket_path())?;
    let up = Arc::new(AtomicBool::new(true));
    let (mut from, out, flag) = (stream.try_clone()?, out.clone(), up.clone());
    std::thread::spawn(move || {
        while let Ok(Some(frame)) = read_frame(&mut from) {
            if write_frame(&mut *out.lock().unwrap(), &frame).is_err() {
                return;
            }
        }
        flag.store(false, Ordering::Release);
        let gone = json!({ "event": "state", "state": "off" });
        let _ = write_frame(&mut *out.lock().unwrap(), &encode(&gone));
    });
    Ok((stream, up))
}

// ---- Vord's end ----------------------------------------------------------

/// What the extension asks.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Message {
    pub id: u64,
    #[serde(rename = "type")]
    pub kind: String,
    pub url: Option<String>,
    pub item: Option<String>,
    pub field: Option<String>,
    pub query: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// A connected browser.
#[derive(Clone)]
pub struct Client {
    pub id: u64,
    /// "Chromium", for prompts.
    pub browser: String,
    /// The browser, for approvals that last.
    pub app: Option<socket::App>,
    out: mpsc::Sender<Frame>,
    stream: Arc<UnixStream>,
}

impl Client {
    /// Tell the extension something it didn't ask.
    pub fn push(&self, event: &impl Serialize) {
        let _ = self.out.send(encode(event));
    }

    /// Close the connection (the extension was turned off).
    pub fn hang_up(&self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

/// The way back for one request. Dropped without an answer (a cancelled
/// dialog, a lock), it says so, and the extension never waits for nothing.
pub struct Reply {
    id: u64,
    out: Option<mpsc::Sender<Frame>>,
}

impl Reply {
    pub fn ok(mut self, body: &impl Serialize) {
        #[derive(Serialize)]
        struct Envelope<'a, T> {
            id: u64,
            #[serde(flatten)]
            body: &'a T,
        }
        if let Some(out) = self.out.take() {
            let _ = out.send(encode(&Envelope { id: self.id, body }));
        }
    }

    pub fn error(mut self, code: &str, message: &str) {
        self.fail(code, message);
    }

    fn fail(&mut self, code: &str, message: &str) {
        if let Some(out) = self.out.take() {
            let _ = out.send(encode(
                &json!({ "id": self.id, "error": code, "message": message }),
            ));
        }
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.fail("cancelled", "Cancelled.");
    }
}

pub enum Event {
    Connected(Client),
    Request(Client, Message, Reply),
    Gone(u64),
}

/// Listen for bridges. `tell` is called from connection threads.
pub fn serve(tell: impl Fn(Event) + Send + Sync + 'static) -> std::io::Result<Server> {
    socket::serve(socket_path(), "vord-browser", move |stream| {
        let pid = socket::peer(&stream)?;
        if !is_vord(pid) {
            log::warn!("browser: refused {}", socket::process_name(pid));
            return Ok(());
        }
        let browser = socket::parent_name(pid).map_or_else(|| "The browser".into(), capitalized);
        handle(stream, browser, socket::parent_app(pid), &tell)
    })
}

/// Whether a process is this program, as the bridge is. It keeps other
/// programs from talking to the socket by accident; one set on it could
/// start a bridge of its own.
fn is_vord(pid: i32) -> bool {
    let theirs = std::fs::read_link(format!("/proc/{pid}/exe")).map(undeleted);
    matches!((theirs, own_exe()), (Ok(theirs), Ok(ours)) if theirs == ours)
}

/// This program's path, also after an update replaced the file.
fn own_exe() -> std::io::Result<PathBuf> {
    std::env::current_exe().map(undeleted)
}

fn undeleted(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|p| p.strip_suffix(" (deleted)")) {
        Some(path) => path.into(),
        None => path,
    }
}

fn capitalized(name: String) -> String {
    let mut chars = name.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

fn handle(
    mut stream: UnixStream,
    browser: String,
    app: Option<socket::App>,
    tell: &dyn Fn(Event),
) -> std::io::Result<()> {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let (out, queue) = mpsc::channel::<Frame>();
    let client = Client {
        id: COUNT.fetch_add(1, Ordering::Relaxed),
        browser,
        app,
        out,
        stream: Arc::new(stream.try_clone()?),
    };
    // Answers come from the main loop, which must not wait on the browser.
    let mut to = stream.try_clone()?;
    std::thread::spawn(move || {
        for frame in queue {
            if write_frame(&mut to, &frame).is_err() {
                break;
            }
        }
    });
    tell(Event::Connected(client.clone()));
    let result = loop {
        let frame = match read_frame(&mut stream) {
            Ok(Some(frame)) => frame,
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        };
        match serde_json::from_slice::<Message>(&frame) {
            Ok(message) => {
                let reply = Reply {
                    id: message.id,
                    out: Some(client.out.clone()),
                };
                tell(Event::Request(client.clone(), message, reply));
            }
            Err(error) => log::warn!(
                "browser: a message Vord can't read ({:?})",
                error.classify()
            ),
        }
    };
    tell(Event::Gone(client.id));
    result
}

// ---- telling browsers about the bridge -----------------------------------

/// Where Chromium and its relatives keep their profiles, under ~/.config.
const BROWSERS: [&str; 7] = [
    "chromium",
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "BraveSoftware/Brave-Browser",
    "microsoft-edge",
    "vivaldi",
];

/// Write (or remove) the native messaging manifest that lets the extension,
/// and no other, start the bridge, for every browser that has a profile.
pub fn register(wanted: bool) -> std::io::Result<()> {
    register_in(&gtk::glib::user_config_dir(), &own_exe()?, wanted)
}

fn register_in(config: &Path, exe: &Path, wanted: bool) -> std::io::Result<()> {
    let manifest = json!({
        "name": HOST_NAME,
        "description": "Vord, for its browser extension",
        "path": exe,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{EXTENSION_ID}/")],
    });
    for browser in BROWSERS.map(|b| config.join(b)) {
        if !browser.is_dir() {
            continue;
        }
        let dir = browser.join("NativeMessagingHosts");
        let path = dir.join(format!("{HOST_NAME}.json"));
        if wanted {
            std::fs::create_dir_all(&dir)?;
            std::fs::write(&path, serde_json::to_vec_pretty(&manifest)?)?;
        } else if let Err(error) = std::fs::remove_file(&path) {
            if error.kind() != ErrorKind::NotFound {
                return Err(error);
            }
        }
    }
    Ok(())
}

/// The extension's folder, for "Load unpacked": where install.sh puts it,
/// or the checkout's in a debug build.
pub fn extension_dir() -> Option<PathBuf> {
    let installed = own_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.parent()?.join("share/vord-browser")));
    let checkout = cfg!(debug_assertions)
        .then(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/extension")));
    [checkout, installed]
        .into_iter()
        .flatten()
        .find(|dir| dir.join("manifest.json").is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use serde_json::Value;
    use sha2::Digest;

    fn frame(value: Value) -> Vec<u8> {
        let mut out = Vec::new();
        write_frame(&mut out, value.to_string().as_bytes()).unwrap();
        out
    }

    fn next(stream: &mut UnixStream) -> Value {
        serde_json::from_slice(&read_frame(stream).unwrap().unwrap()).unwrap()
    }

    #[test]
    fn the_extension_has_the_id_the_bridge_allows() {
        let manifest: Value =
            serde_json::from_str(include_str!("../extension/manifest.json")).unwrap();
        let key = base64::engine::general_purpose::STANDARD
            .decode(manifest["key"].as_str().unwrap())
            .unwrap();
        let id: String = sha2::Sha256::digest(key)[..16]
            .iter()
            .flat_map(|b| [b >> 4, b & 15])
            .map(|n| char::from(b'a' + n))
            .collect();
        assert_eq!(id, EXTENSION_ID);
    }

    #[test]
    fn answers_carry_the_id_and_a_dropped_reply_says_cancelled() {
        let (mut browser, server) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || {
            handle(server, "Chromium".into(), None, &|event| match event {
                Event::Connected(client) => client.push(&json!({ "event": "state" })),
                Event::Request(_, message, reply) if message.kind == "status" => {
                    reply.ok(&json!({ "state": "locked" }));
                }
                Event::Request(..) | Event::Gone(_) => {}
            })
        });
        browser
            .write_all(&frame(json!({ "id": 7, "type": "status" })))
            .unwrap();
        browser
            .write_all(&frame(json!({ "id": 8, "type": "fill" })))
            .unwrap();
        assert_eq!(next(&mut browser), json!({ "event": "state" }));
        assert_eq!(next(&mut browser), json!({ "id": 7, "state": "locked" }));
        assert_eq!(next(&mut browser)["error"], "cancelled");
        drop(browser);
        assert!(thread.join().unwrap().is_ok());
    }

    #[test]
    fn an_oversized_frame_is_refused() {
        let mut bytes: &[u8] = &u32::MAX.to_ne_bytes();
        assert!(read_frame(&mut bytes).is_err());
    }

    #[test]
    fn registers_only_where_a_browser_is() {
        let config = tempfile::tempdir().unwrap();
        std::fs::create_dir(config.path().join("chromium")).unwrap();
        register_in(config.path(), Path::new("/x/vord"), true).unwrap();
        let path = config
            .path()
            .join("chromium/NativeMessagingHosts/io.github.turbinebmw.vord.json");
        let written: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(written["path"], "/x/vord");
        assert!(!config.path().join("google-chrome").exists());
        register_in(config.path(), Path::new("/x/vord"), false).unwrap();
        assert!(!path.exists());
        register_in(config.path(), Path::new("/x/vord"), false).unwrap();
    }
}
