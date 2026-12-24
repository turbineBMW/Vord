//! An SSH agent for the vault's SSH keys, as Bitwarden's desktop app has.
//!
//! It listens on a Unix socket in `$XDG_RUNTIME_DIR/vord` (mode 0700) and
//! speaks the agent protocol's two requests that matter: list the keys,
//! and sign with one. Everything else gets a failure, as from an agent
//! that doesn't do it.
//!
//! Each connection runs on its own thread; what it needs from the vault it
//! asks the window for ([`Request`]), and waits. The window decides: it
//! knows which keys exist (their public halves, kept after locking so `ssh`
//! can still offer one), asks the user before a key is used, and hands
//! over the private key only for that one signature.

use crate::socket::{self, App, Server};
use rsa::signature::{SignatureEncoding, Signer};
use ssh_key::private::KeypairData;
use ssh_key::PrivateKey;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;
use zeroize::Zeroizing;

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
/// Bigger requests are refused; a signature request is a few KiB.
const MAX_MESSAGE: usize = 256 * 1024;
/// How long a request waits for the user (to unlock, to allow).
pub const WAIT: Duration = Duration::from_secs(120);

/// A key the agent offers: its public key in SSH wire form, and a comment
/// (the item's name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub blob: Vec<u8>,
    pub comment: String,
}

/// Who asks.
#[derive(Clone, Debug)]
pub struct Caller {
    /// "ssh, from git", for prompts.
    pub process: String,
    pub pid: i32,
    /// The program an approval can be given to for a while. `None` when it
    /// isn't known, or when ssh passes on a request from the other end of a
    /// connection (agent forwarding): that server is asked about every time.
    pub app: Option<App>,
    pub forwarded: bool,
}

impl Caller {
    fn of(pid: i32) -> Self {
        Self {
            process: socket::process_name(pid),
            pid,
            app: socket::app(pid),
            forwarded: false,
        }
    }

    fn forwarded(&mut self) {
        if !self.forwarded {
            self.forwarded = true;
            self.app = None;
            self.process.push_str(" (forwarded from a remote host)");
        }
    }
}

/// What a connection asks the window. The answer goes back on `reply`;
/// dropping it refuses.
pub enum Request {
    /// The keys to offer. The unlock prompt names the caller when the keys
    /// aren't known yet.
    List {
        caller: Caller,
        reply: mpsc::Sender<Vec<Identity>>,
    },
    /// The private key (OpenSSH format) for the key whose public half is
    /// `blob`, if the user allows the caller to use it.
    Sign {
        blob: Vec<u8>,
        caller: Caller,
        reply: mpsc::Sender<Zeroizing<String>>,
    },
}

/// Where the agent listens.
pub fn socket_path() -> PathBuf {
    socket::dir().join("ssh-agent.sock")
}

/// The public key's wire form, from an `ssh-ed25519 AAAA… comment` line.
pub fn public_blob(openssh: &str) -> Option<Vec<u8>> {
    ssh_key::PublicKey::from_openssh(openssh.trim())
        .ok()?
        .to_bytes()
        .ok()
}

/// Listen until the [`Server`] is dropped. `ask` is called from connection
/// threads.
pub fn serve(ask: impl Fn(Request) + Send + Sync + 'static) -> std::io::Result<Server> {
    serve_at(socket_path(), ask)
}

fn serve_at(
    path: PathBuf,
    ask: impl Fn(Request) + Send + Sync + 'static,
) -> std::io::Result<Server> {
    socket::serve(path, "vord-ssh-agent", move |stream| handle(stream, &ask))
}

fn read_message(stream: &mut UnixStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match stream.read_exact(&mut length) {
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_MESSAGE {
        return Err(std::io::Error::new(ErrorKind::InvalidData, "bad length"));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    Ok(Some(body))
}

fn write_message(stream: &mut UnixStream, body: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(body)
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

/// Reads the agent protocol's strings and numbers in turn.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = self.u32()? as usize;
        let (head, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(head)
    }
}

/// Serve one connection until it closes.
fn handle(mut stream: UnixStream, ask: &dyn Fn(Request)) -> std::io::Result<()> {
    let mut caller = Caller::of(socket::peer(&stream)?);
    while let Some(message) = read_message(&mut stream)? {
        if is_forwarded(&message) {
            caller.forwarded();
        }
        let answer = answer(&message, &caller, ask).unwrap_or_else(|| vec![FAILURE]);
        write_message(&mut stream, &answer)?;
    }
    Ok(())
}

/// Whether this is ssh saying (`session-bind@openssh.com`) that what follows
/// comes from the far end of a connection. One that can't be read counts.
fn is_forwarded(message: &[u8]) -> bool {
    let Some((&EXTENSION, body)) = message.split_first() else {
        return false;
    };
    let mut reader = Reader(body);
    if reader.string() != Some(b"session-bind@openssh.com") {
        return false;
    }
    // The host key, the session's id and its signature, then the flag.
    let flag = (0..3)
        .try_for_each(|_| reader.string().map(drop))
        .and_then(|()| reader.0.first());
    flag != Some(&0)
}

fn answer(message: &[u8], caller: &Caller, ask: &dyn Fn(Request)) -> Option<Vec<u8>> {
    let (&kind, body) = message.split_first()?;
    match kind {
        REQUEST_IDENTITIES => {
            let (reply, answer) = mpsc::channel();
            ask(Request::List {
                caller: caller.clone(),
                reply,
            });
            let keys = answer.recv_timeout(WAIT).ok()?;
            let mut out = vec![IDENTITIES_ANSWER];
            out.extend((keys.len() as u32).to_be_bytes());
            for key in keys {
                put_string(&mut out, &key.blob);
                put_string(&mut out, key.comment.as_bytes());
            }
            Some(out)
        }
        SIGN_REQUEST => {
            let mut reader = Reader(body);
            let blob = reader.string()?.to_vec();
            let data = reader.string()?;
            let flags = reader.u32().unwrap_or(0);
            let (reply, answer) = mpsc::channel();
            ask(Request::Sign {
                blob,
                caller: caller.clone(),
                reply,
            });
            let private = answer.recv_timeout(WAIT).ok()?;
            match sign(&private, data, flags) {
                Ok(signature) => {
                    let mut out = vec![SIGN_RESPONSE];
                    put_string(&mut out, &signature);
                    Some(out)
                }
                Err(error) => {
                    log::warn!("ssh agent: could not sign: {error}");
                    None
                }
            }
        }
        _ => None,
    }
}

/// Sign `data` with an OpenSSH private key, as the agent protocol wants
/// the signature: its algorithm's name, then the signature itself. An RSA
/// key signs with the hash the flags ask for.
pub fn sign(private: &str, data: &[u8], flags: u32) -> Result<Vec<u8>, String> {
    let key = PrivateKey::from_openssh(private.trim()).map_err(|e| e.to_string())?;
    if key.is_encrypted() {
        return Err("the key is protected by a passphrase".into());
    }
    let signature = match key.key_data() {
        KeypairData::Rsa(keypair) => {
            let private = rsa_key(keypair)?;
            let (name, bytes) = if flags & RSA_SHA2_512 != 0 {
                let signer = rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(private);
                ("rsa-sha2-512", signer.try_sign(data).map(|s| s.to_vec()))
            } else if flags & RSA_SHA2_256 != 0 {
                let signer = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private);
                ("rsa-sha2-256", signer.try_sign(data).map(|s| s.to_vec()))
            } else {
                // Plain "ssh-rsa": SHA-1, for servers that know nothing newer.
                let signer = rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(private);
                ("ssh-rsa", signer.try_sign(data).map(|s| s.to_vec()))
            };
            let bytes = bytes.map_err(|e| e.to_string())?;
            // ssh-key won't make an "ssh-rsa" signature; the form is simple.
            let mut out = Vec::new();
            put_string(&mut out, name.as_bytes());
            put_string(&mut out, &bytes);
            return Ok(out);
        }
        _ => key.try_sign(data).map_err(|e| e.to_string())?,
    };
    let mut out = Vec::new();
    ssh_encoding::Encode::encode(&signature, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// The `rsa` crate's key. ssh-key 0.6's own conversion passes the first
/// prime twice, so every RSA key would fail it; this passes both.
fn rsa_key(keypair: &ssh_key::private::RsaKeypair) -> Result<rsa::RsaPrivateKey, String> {
    let big = |m: &ssh_key::Mpint| rsa::BigUint::try_from(m).map_err(|e| e.to_string());
    rsa::RsaPrivateKey::from_components(
        big(&keypair.public.n)?,
        big(&keypair.public.e)?,
        big(&keypair.private.d)?,
        vec![big(&keypair.private.p)?, big(&keypair.private.q)?],
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::signature::Verifier;
    use ssh_key::Algorithm;
    use std::sync::Arc;

    fn key(algorithm: Algorithm) -> PrivateKey {
        let mut rng = rand::rngs::OsRng;
        PrivateKey::random(&mut rng, algorithm).unwrap()
    }

    fn identity(key: &PrivateKey, comment: &str) -> Identity {
        Identity {
            blob: key.public_key().to_bytes().unwrap(),
            comment: comment.into(),
        }
    }

    fn decode(signature: &[u8]) -> ssh_key::Signature {
        let mut reader = signature;
        ssh_encoding::Decode::decode(&mut reader).unwrap()
    }

    #[test]
    fn signatures_verify() {
        let ed25519 = key(Algorithm::Ed25519);
        let pem = ed25519.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let signature = decode(&sign(&pem, b"hello", 0).unwrap());
        assert!(ed25519
            .public_key()
            .key_data()
            .verify(b"hello", &signature)
            .is_ok());

        let ecdsa = key(Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        });
        let pem = ecdsa.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let signature = decode(&sign(&pem, b"hello", 0).unwrap());
        assert!(ecdsa
            .public_key()
            .key_data()
            .verify(b"hello", &signature)
            .is_ok());

        // RSA: the hash the flags ask for.
        let rsa = PrivateKey::new(
            KeypairData::Rsa(
                ssh_key::private::RsaKeypair::random(&mut rand::rngs::OsRng, 2048).unwrap(),
            ),
            "",
        )
        .unwrap();
        let pem = rsa.to_openssh(ssh_key::LineEnding::LF).unwrap();
        for (flags, name) in [
            (RSA_SHA2_256, "rsa-sha2-256"),
            (RSA_SHA2_512, "rsa-sha2-512"),
            (0, "ssh-rsa"),
        ] {
            let blob = sign(&pem, b"hello", flags).unwrap();
            let mut reader = Reader(&blob);
            assert_eq!(reader.string(), Some(name.as_bytes()));
            if flags != 0 {
                let signature = decode(&blob);
                assert!(rsa
                    .public_key()
                    .key_data()
                    .verify(b"hello", &signature)
                    .is_ok());
            }
        }
    }

    /// OpenSSH's own tools against the agent: `ssh-add` lists the keys,
    /// `ssh-keygen -Y` signs through it and checks the signature.
    #[test]
    fn openssh_uses_it() {
        if std::process::Command::new("ssh-keygen")
            .arg("-?")
            .output()
            .is_err()
        {
            eprintln!("no ssh-keygen; skipped");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let ed25519 = key(Algorithm::Ed25519);
        let rsa = PrivateKey::new(
            KeypairData::Rsa(
                ssh_key::private::RsaKeypair::random(&mut rand::rngs::OsRng, 2048).unwrap(),
            ),
            "",
        )
        .unwrap();
        let keys: Vec<(Identity, Zeroizing<String>)> =
            [(&ed25519, "Build server"), (&rsa, "Old box")]
                .into_iter()
                .map(|(key, name)| {
                    let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string();
                    (identity(key, name), Zeroizing::new(pem))
                })
                .collect();
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = serve_at(dir.path().join("agent").join("s.sock"), {
            let asked = asked.clone();
            move |request| match request {
                Request::List { reply, .. } => {
                    let _ = reply.send(keys.iter().map(|(i, _)| i.clone()).collect());
                }
                Request::Sign {
                    blob,
                    caller,
                    reply,
                } => {
                    asked.lock().unwrap().push(caller.process);
                    if let Some((_, pem)) = keys.iter().find(|(i, _)| i.blob == blob) {
                        let _ = reply.send(pem.clone());
                    }
                }
            }
        })
        .unwrap();
        let run = |program: &str, args: &[&str], input: Option<&[u8]>| {
            let mut child = std::process::Command::new(program)
                .args(args)
                .env("SSH_AUTH_SOCK", server.path())
                .current_dir(dir.path())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            if let Some(input) = input {
                child.stdin.take().unwrap().write_all(input).unwrap();
            }
            drop(child.stdin.take());
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "{program} {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };

        let listed = run("ssh-add", &["-L"], None);
        for (key, name) in [(&ed25519, "Build server"), (&rsa, "Old box")] {
            let line = key.public_key().to_openssh().unwrap();
            assert!(listed.contains(&format!("{line} {name}")), "{listed}");
        }

        std::fs::write(dir.path().join("data"), b"signed through Vord").unwrap();
        for (key, file) in [(&ed25519, "ed25519"), (&rsa, "rsa")] {
            let public = key.public_key().to_openssh().unwrap();
            std::fs::write(dir.path().join(format!("{file}.pub")), &public).unwrap();
            std::fs::write(dir.path().join("allowed"), format!("me {public}\n")).unwrap();
            run(
                "ssh-keygen",
                &[
                    "-Y",
                    "sign",
                    "-f",
                    &format!("{file}.pub"),
                    "-n",
                    "file",
                    "data",
                ],
                None,
            );
            let checked = run(
                "ssh-keygen",
                &[
                    "-Y", "verify", "-f", "allowed", "-I", "me", "-n", "file", "-s", "data.sig",
                ],
                Some(b"signed through Vord"),
            );
            assert!(checked.contains("Good"), "{checked}");
            std::fs::remove_file(dir.path().join("data.sig")).unwrap();
        }
        assert!(asked
            .lock()
            .unwrap()
            .iter()
            .all(|p| p.starts_with("ssh-keygen")));
    }

    /// Dropping the server ends its thread at once, and an agent started
    /// right after it on the same path keeps its socket and answers.
    #[test]
    fn stops_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent").join("s.sock");
        // `ask` lives on the accept thread, so its sender closes with it.
        let start = || {
            let (alive, ended) = mpsc::channel::<()>();
            let alive = std::sync::Mutex::new(alive);
            let server = serve_at(path.clone(), move |request| {
                let _held = &alive;
                if let Request::List { reply, .. } = request {
                    let _ = reply.send(Vec::new());
                }
            })
            .unwrap();
            (server, ended)
        };
        let gone = |ended: mpsc::Receiver<()>| {
            assert_eq!(
                ended.recv_timeout(Duration::from_secs(5)),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
        };

        let (first, first_ended) = start();
        drop(first);
        let (second, second_ended) = start();
        gone(first_ended);

        for _ in 0..2 {
            let mut client = UnixStream::connect(second.path()).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            write_message(&mut client, &[REQUEST_IDENTITIES]).unwrap();
            let list = read_message(&mut client).unwrap().unwrap();
            assert_eq!(list, [IDENTITIES_ANSWER, 0, 0, 0, 0]);
        }

        drop(second);
        gone(second_ended);
        assert!(!path.exists());
    }

    /// ssh binds a connection to its session first, and says whether it's
    /// for the session itself or for the server at its other end.
    #[test]
    fn hears_of_forwarding() {
        let bind = |flag: &[u8]| {
            let mut message = vec![EXTENSION];
            put_string(&mut message, b"session-bind@openssh.com");
            for part in [&b"host key"[..], b"session", b"signature"] {
                put_string(&mut message, part);
            }
            message.extend(flag);
            message
        };
        assert!(!is_forwarded(&bind(&[0])));
        assert!(is_forwarded(&bind(&[1])));
        assert!(is_forwarded(&bind(&[])));
        assert!(!is_forwarded(&[REQUEST_IDENTITIES]));
        let mut other = vec![EXTENSION];
        put_string(&mut other, b"query");
        assert!(!is_forwarded(&other));

        let mut caller = Caller::of(std::process::id() as i32);
        assert!(caller.app.is_some());
        caller.forwarded();
        assert!(caller.app.is_none() && caller.process.contains("remote host"));
    }

    #[test]
    fn the_protocol() {
        let key = key(Algorithm::Ed25519);
        let pem = Zeroizing::new(key.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string());
        let known = identity(&key, "Build server");
        let ask = {
            let known = known.clone();
            move |request: Request| match request {
                Request::List { reply, .. } => {
                    let _ = reply.send(vec![known.clone()]);
                }
                Request::Sign { blob, reply, .. } => {
                    if blob == known.blob {
                        let _ = reply.send(pem.clone());
                    }
                }
            }
        };
        let (mut client, server) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || handle(server, &ask));

        write_message(&mut client, &[REQUEST_IDENTITIES]).unwrap();
        let list = read_message(&mut client).unwrap().unwrap();
        let mut reader = Reader(&list[1..]);
        assert_eq!(list[0], IDENTITIES_ANSWER);
        assert_eq!(reader.u32(), Some(1));
        assert_eq!(reader.string(), Some(&known.blob[..]));
        assert_eq!(reader.string(), Some(&b"Build server"[..]));

        let mut request = vec![SIGN_REQUEST];
        put_string(&mut request, &known.blob);
        put_string(&mut request, b"session data");
        request.extend(0u32.to_be_bytes());
        write_message(&mut client, &request).unwrap();
        let signed = read_message(&mut client).unwrap().unwrap();
        assert_eq!(signed[0], SIGN_RESPONSE);
        let signature = decode(Reader(&signed[1..]).string().unwrap());
        assert!(key
            .public_key()
            .key_data()
            .verify(b"session data", &signature)
            .is_ok());

        // An unknown key, and a request the agent doesn't do.
        let mut request = vec![SIGN_REQUEST];
        put_string(&mut request, b"not a key");
        put_string(&mut request, b"x");
        write_message(&mut client, &request).unwrap();
        assert_eq!(read_message(&mut client).unwrap().unwrap(), vec![FAILURE]);
        write_message(&mut client, &[17]).unwrap();
        assert_eq!(read_message(&mut client).unwrap().unwrap(), vec![FAILURE]);

        drop(client);
        assert!(thread.join().unwrap().is_ok());
    }
}
