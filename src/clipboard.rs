//! Copying, and forgetting what was copied.
//!
//! A secret goes on the clipboard with `x-kde-passwordManagerHint: secret`
//! beside the text, which clipboard histories (cliphist, KDE's Klipper and
//! others) take as "don't keep this". After the configured delay Vord empties
//! the clipboard, but only if what's there is still what it put there.

use gtk::gdk;
use gtk::glib;
use gtk::prelude::*;
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

thread_local! {
    /// What Vord last put on the clipboard, to recognise it later.
    static OURS: RefCell<Option<gdk::ContentProvider>> = const { RefCell::new(None) };
    static GENERATION: Cell<u64> = const { Cell::new(0) };
    /// The `wl-copy` holding what [`copy_unfocused`] copied last.
    static WL_COPY: RefCell<Option<Child>> = const { RefCell::new(None) };
}

fn provider(text: &str, secret: bool) -> gdk::ContentProvider {
    let bytes = glib::Bytes::from(text.as_bytes());
    let mut providers = vec![
        gdk::ContentProvider::for_bytes("text/plain;charset=utf-8", &bytes),
        gdk::ContentProvider::for_bytes("text/plain", &bytes),
        gdk::ContentProvider::for_bytes("UTF8_STRING", &bytes),
        gdk::ContentProvider::for_bytes("TEXT", &bytes),
        gdk::ContentProvider::for_bytes("STRING", &bytes),
    ];
    if secret {
        providers.push(gdk::ContentProvider::for_bytes(
            "x-kde-passwordManagerHint",
            &glib::Bytes::from_static(b"secret"),
        ));
    }
    gdk::ContentProvider::new_union(&providers)
}

/// Copy `text`. A secret is cleared after `clear_after` seconds (0: never).
pub fn copy(widget: &impl IsA<gtk::Widget>, text: &str, secret: bool, clear_after: u32) {
    let clipboard = widget.as_ref().clipboard();
    let content = provider(text, secret);
    if let Err(error) = clipboard.set_content(Some(&content)) {
        log::warn!("could not set the clipboard: {error}");
        return;
    }
    OURS.with(|ours| ours.replace(Some(content)));
    let generation = GENERATION.with(|g| {
        g.set(g.get() + 1);
        g.get()
    });
    if secret && clear_after > 0 {
        glib::timeout_add_local_once(Duration::from_secs(clear_after.into()), move || {
            if GENERATION.with(Cell::get) == generation {
                clear(&clipboard);
            }
        });
    }
}

/// Empty the clipboard if it still holds what Vord put there.
pub fn clear(clipboard: &gdk::Clipboard) {
    let ours = OURS.with(|ours| ours.take());
    let Some(ours) = ours else { return };
    if clipboard.is_local() && clipboard.content().as_ref() == Some(&ours) {
        // An empty string rather than no content: a clipboard manager that
        // keeps the last entry alive would otherwise restore the secret.
        let _ = clipboard.set_content(Some(&provider("", false)));
    }
}

/// Copy a secret while another program has the focus. Wayland gives the
/// clipboard only to the focused window, so `wl-copy` holds it: it serves the
/// text until something else is copied or it's stopped, and stopping it
/// empties the clipboard. False when it couldn't.
pub async fn copy_unfocused(text: zeroize::Zeroizing<String>, clear_after: u32) -> bool {
    let copying = gtk::gio::spawn_blocking(move || -> std::io::Result<Child> {
        let mut child = Command::new("wl-copy")
            .args(["--foreground", "--sensitive", "--type", "text/plain"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        // Dropped once written: wl-copy reads to the end first.
        child
            .stdin
            .take()
            .expect("piped")
            .write_all(text.as_bytes())?;
        // One too old to mark the text as a secret exits at once.
        std::thread::sleep(Duration::from_millis(80));
        match child.try_wait()? {
            Some(status) => Err(std::io::Error::other(format!("wl-copy: {status}"))),
            None => Ok(child),
        }
    })
    .await;
    let child = match copying {
        Ok(Ok(child)) => child,
        Ok(Err(error)) => {
            log::warn!("could not copy: {error}");
            return false;
        }
        Err(_) => return false,
    };
    stop_wl_copy();
    let pid = child.id();
    WL_COPY.with(|c| c.replace(Some(child)));
    if clear_after > 0 {
        glib::timeout_add_local_once(Duration::from_secs(clear_after.into()), move || {
            if WL_COPY.with(|c| c.borrow().as_ref().is_some_and(|c| c.id() == pid)) {
                stop_wl_copy();
            }
        });
    }
    true
}

/// Stop the `wl-copy` we started, if any: on lock, and when Vord quits.
pub fn stop_wl_copy() {
    if let Some(mut child) = WL_COPY.with(|c| c.take()) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// On lock: forget any secret Vord copied.
pub fn clear_now(widget: &impl IsA<gtk::Widget>) {
    stop_wl_copy();
    clear(&widget.as_ref().clipboard());
}
