//! The SSH agent's side in the window: which keys it offers, asking the
//! user before one is used, and handing over the private key for that one
//! signature.
//!
//! The public halves (and the items' names) stay after locking, so `ssh`
//! can still offer a key; using one then unlocks the agent's account first.
//! Logging out (or switching the agent to another account) forgets them.
//! Before the first unlock nothing is known (no decrypted name or key is kept
//! on disk), so a request for the list waits for that unlock.
//!
//! When `settings.ssh_agent_account` pins a specific account, the agent holds
//! that account's decrypted SSH private keys (zeroed on drop) independently
//! of whichever account is shown in Vord's window. Switching accounts in the
//! window keeps the pinned SSH vault unlocked; locking (Ctrl+L, auto-lock,
//! screen lock, sleep) locks both.
//!
//! With "Ask in the password dialog" on, unlock (PIN or master password),
//! Allow/Deny and master-password re-prompt all go through `$SSH_ASKPASS`
//! (see `askpass.rs`), and the window stays where it is, hidden or not.
//!
//! The dialog that unlocks for a request allows that request too ([`For`]),
//! and only that one. With "Every time", the approval can be made to last for
//! that program and key (`grants.rs`). The idle lock leaves a key approved
//! for a time in [`State::held`] until the time is up; every other lock
//! drops it.

use super::Ui;
use crate::agent::{self, Caller, Identity, Request};
use crate::askpass::{Keep, Question};
use crate::crypto::SymmetricKey;
use crate::grants::Grants;
use crate::session;
use crate::settings;
use crate::store::{self, Account};
use crate::vault::{Keys, Kind, Vault};
use crate::watch::Stop;
use adw::prelude::*;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// `settings.ssh_agent_ask` values.
pub const ASK_EVERY_TIME: u32 = 0;
pub const ASK_ONCE_UNTIL_LOCKED: u32 = 1;
pub const ASK_NEVER: u32 = 2;
pub const ASK_ONCE_REMEMBERED: u32 = 3;

/// A key the agent offers.
#[derive(Clone)]
pub struct AgentKey {
    pub blob: Vec<u8>,
    pub name: String,
    pub item_id: String,
    pub reprompt: bool,
}

/// Decrypted SSH private keys held while the agent's account is unlocked.
/// Dropped (zeroing every key) when the agent locks or forgets its account.
struct UnlockedKeys {
    account_id: String,
    keys: HashMap<String, Zeroizing<String>>,
}

/// A request for the key list that waits for the first unlock.
pub struct Listing {
    since: Instant,
    reply: mpsc::Sender<Vec<Identity>>,
}

/// After the unlock dialog is cancelled, requests are refused without asking
/// for this long, so a retrying program doesn't bring the dialog straight back.
const QUIET: Duration = Duration::from_secs(30);

/// After an unlock for the key list, the program has this long to sign with
/// one of the keys: it still has to connect to its server.
const NEXT_KEY: Duration = Duration::from_secs(60);

/// What the user allows by unlocking: what the dialog named, nothing else
/// that happens to be waiting.
#[derive(Clone)]
pub(super) enum For {
    /// Nothing but the unlock.
    Unlock,
    /// The request to sign with this number.
    Signing(u64),
    /// One signature by this process, which wanted the list: which key it
    /// will be isn't known yet.
    NextKey(i32),
    /// One login for this page, for this connection of the browser's.
    Login(u64, url::Url),
}

/// Why an account has to be unlocked.
#[derive(Clone)]
pub(super) struct Reason {
    pub why: String,
    pub allows: For,
    /// The offer to let the approval last (see [`Question::keep`]).
    pub keep: Option<String>,
    /// Ask for the master password even when the PIN would do: the item
    /// wants it anyway.
    pub master: bool,
}

/// An unlock dialog's answer, from when it's given until the account opens.
struct Consent {
    allows: For,
    keep: Keep,
    /// The master password was typed, not the PIN.
    master: bool,
}

/// [`For::NextKey`], once unlocked.
struct NextKey {
    pid: i32,
    keep: Keep,
    master: bool,
    since: Instant,
}

/// A request to sign that waits for the vault to be unlocked.
pub struct Waiting {
    id: u64,
    since: Instant,
    key: AgentKey,
    caller: Caller,
    reply: mpsc::Sender<Zeroizing<String>>,
}

/// All SSH-agent state kept on the GTK thread.
#[derive(Default)]
pub struct State {
    /// The SSH agent, while it listens; dropping it stops it.
    server: RefCell<Option<crate::socket::Server>>,
    /// Which account `keys` and `unlocked` belong to.
    account_id: RefCell<Option<String>>,
    /// The SSH keys it offers (public halves only).
    keys: RefCell<Vec<AgentKey>>,
    /// The keys have been read from a vault since Vord started (or the
    /// agent's account changed): `keys` is the answer, even when empty.
    keys_known: Cell<bool>,
    /// Decrypted private keys for `account_id`, while unlocked.
    unlocked: RefCell<Option<UnlockedKeys>>,
    /// Bumped whenever the agent locks or switches account, so an in-flight
    /// detached unlock/sync/approval for an older state is dropped.
    epoch: Cell<u64>,
    /// Items whose keys may sign without asking, until the vault locks
    /// (`ASK_ONCE_UNTIL_LOCKED`).
    allowed: RefCell<HashSet<String>>,
    /// Approvals the user gave a program for a while (`ASK_EVERY_TIME`).
    grants: RefCell<Grants>,
    /// After the idle lock, the keys whose approvals have time left.
    held: RefCell<Option<UnlockedKeys>>,
    /// What the unlock under way allows.
    consent: RefCell<Option<Consent>>,
    next_key: RefCell<Option<NextKey>>,
    /// Numbers the requests in `waiting`.
    count: Cell<u64>,
    /// Requests to sign that wait for the agent's account to be unlocked.
    waiting: RefCell<Vec<Waiting>>,
    /// Requests for the key list that wait for the first unlock.
    listing: RefCell<Vec<Listing>>,
    /// The account an askpass or unlock dialog is asking to unlock, for the
    /// agent or the browser.
    asking: RefCell<Option<String>>,
    /// After that dialog was cancelled, don't ask again before this.
    quiet_until: Cell<Option<Instant>>,
    /// Wrong PINs in a row for a detached agent account.
    pin_attempts: Cell<u8>,
}

/// Persist `$SSH_ASKPASS` when present so future XDG autostart launches
/// (which don't read shell profiles) can still find it.
pub fn remember_env_askpass() {
    if let Some(program) = crate::askpass::env_program() {
        let value = program.to_string_lossy().into_owned();
        if settings::get().ssh_agent_askpass_program.as_deref() != Some(value.as_str()) {
            settings::update(|s| s.ssh_agent_askpass_program = Some(value));
        }
    }
}

/// The askpass program available for the SSH agent (ignoring whether the
/// switch is on, for Preferences).
pub fn resolved_askpass() -> Option<PathBuf> {
    let saved = settings::get().ssh_agent_askpass_program;
    crate::askpass::program(saved.as_deref())
}

/// The askpass program, when the user chose to be asked through it.
fn askpass() -> Option<PathBuf> {
    settings::get()
        .ssh_agent_askpass
        .then(resolved_askpass)
        .flatten()
}

/// The account the SSH agent serves: the pinned one if set (and still kept),
/// otherwise whichever account is active in the window.
pub fn target_account(ui: &Ui) -> Option<Account> {
    if let Some(pinned) = settings::get().ssh_agent_account {
        if let Some(account) = store::accounts().into_iter().find(|a| a.id() == pinned) {
            return Some(account);
        }
        settings::update(|s| s.ssh_agent_account = None);
    }
    ui.account.borrow().clone()
}

/// Whether the SSH agent currently holds unlocked private keys.
pub fn is_unlocked(ui: &Ui) -> bool {
    let Some(target) = target_account(ui) else {
        return false;
    };
    ui.agent
        .unlocked
        .borrow()
        .as_ref()
        .is_some_and(|u| u.account_id == target.id())
}

/// Whether an idle lock left keys that a program may still use.
pub fn is_holding(ui: &Ui) -> bool {
    ui.agent.held.borrow().is_some()
}

/// Start listening, if the user turned the agent on.
pub fn start(ui: &Rc<Ui>) {
    remember_env_askpass();
    if !settings::get().ssh_agent || ui.agent.server.borrow().is_some() {
        return;
    }
    let started = agent::serve(|request| {
        glib::idle_add_once(move || {
            if let Some(ui) = super::THE_UI.with(|w| w.borrow().upgrade()) {
                on_request(&ui, request);
            }
        });
    });
    match started {
        Ok(server) => {
            log::info!("ssh agent: listening on {}", server.path().display());
            ui.agent.server.replace(Some(server));
        }
        Err(error) => {
            log::warn!("ssh agent: could not start: {error}");
            ui.toast(&format!("The SSH agent couldn't start: {error}"));
        }
    }
}

pub fn stop(ui: &Ui) {
    drop(ui.agent.server.take());
    end_approvals(ui);
    ui.sync_unlocked_flag();
    ui.agent.waiting.borrow_mut().clear();
    ui.agent.listing.borrow_mut().clear();
}

/// Forget every approval that isn't kept on disk.
fn end_approvals(ui: &Ui) {
    ui.agent.allowed.borrow_mut().clear();
    ui.agent.grants.borrow_mut().clear();
    ui.agent.held.replace(None);
    ui.agent.consent.replace(None);
    ui.agent.next_key.replace(None);
}

/// Extract public identities and decrypted private keys from `vault`.
fn extract_keys(vault: &Vault) -> (Vec<AgentKey>, HashMap<String, Zeroizing<String>>) {
    let mut keys = Vec::new();
    let mut private = HashMap::new();
    for item in vault
        .items
        .iter()
        .filter(|i| i.kind == Kind::SshKey && !i.deleted && !i.damaged)
    {
        let Some(ssh) = item.ssh_key.as_ref() else {
            continue;
        };
        let Some(public) = ssh.public_key.as_deref() else {
            continue;
        };
        let Some(blob) = agent::public_blob(public) else {
            continue;
        };
        if let Some(secret) = ssh.private_key.as_deref() {
            private.insert(item.id.clone(), Zeroizing::new(secret.to_string()));
        }
        keys.push(AgentKey {
            blob,
            name: item.name.clone(),
            item_id: item.id.clone(),
            reprompt: item.reprompt,
        });
    }
    (keys, private)
}

fn apply_vault(ui: &Ui, account: &Account, vault: &Vault) {
    let (keys, private) = extract_keys(vault);
    ui.agent.account_id.replace(Some(account.id()));
    ui.agent.keys.replace(keys);
    ui.agent.keys_known.set(true);
    ui.agent.held.replace(None);
    ui.agent.unlocked.replace(Some(UnlockedKeys {
        account_id: account.id(),
        keys: private,
    }));
    ui.sync_unlocked_flag();
}

/// The SSH keys in a vault just shown in the window. Ignored when the agent
/// is pinned to a different account.
pub fn refresh_keys(ui: &Ui, vault: &Vault) {
    let Some(active) = ui.account.borrow().clone() else {
        return;
    };
    if target_account(ui).map(|a| a.id()) != Some(active.id()) {
        return;
    }
    apply_vault(ui, &active, vault);
}

/// The window's active account or the pinned-account setting changed:
/// keep the agent's state if it still serves the same account, otherwise
/// forget the old one (and adopt the active unlocked vault if it's the new one).
pub fn account_changed(ui: &Rc<Ui>) {
    let target = target_account(ui);
    let current = ui.agent.account_id.borrow().clone();
    if target.as_ref().map(Account::id) == current && current.is_some() {
        ui.sync_unlocked_flag();
        return;
    }
    forget(ui);
    if let (Some(target), Some(active)) = (target, ui.account.borrow().clone()) {
        if target.id() == active.id() {
            if let Some(vault) = ui.vault.current_vault() {
                apply_vault(ui, &active, &vault);
            }
        }
    }
    ui.sync_unlocked_flag();
    ui.update_tray();
}

/// Logged out of `account`: forget the agent's state (and clear the pin)
/// only if `account` was what the agent served.
pub fn account_logged_out(ui: &Rc<Ui>, account: &Account) {
    if settings::get().ssh_agent_account.as_deref() == Some(account.id().as_str()) {
        settings::update(|s| s.ssh_agent_account = None);
    }
    if ui.agent.account_id.borrow().as_deref() == Some(account.id().as_str()) {
        forget(ui);
    }
    ui.sync_unlocked_flag();
    ui.update_tray();
}

/// Forget the agent's keys, unlocked state and queued requests.
pub fn forget(ui: &Ui) {
    ui.agent.epoch.set(ui.agent.epoch.get() + 1);
    ui.agent.account_id.replace(None);
    ui.agent.keys.borrow_mut().clear();
    ui.agent.keys_known.set(false);
    ui.agent.unlocked.replace(None);
    end_approvals(ui);
    ui.agent.waiting.borrow_mut().clear();
    ui.agent.listing.borrow_mut().clear();
    ui.agent.pin_attempts.set(0);
    ui.sync_unlocked_flag();
}

fn identities(ui: &Ui) -> Vec<Identity> {
    ui.agent
        .keys
        .borrow()
        .iter()
        .map(|k| Identity {
            blob: k.blob.clone(),
            comment: k.name.clone(),
        })
        .collect()
}

/// Locked (Ctrl+L, screen lock, sleep, auto-lock): drop decrypted private
/// keys and transient per-session approvals, keeping public halves so `ssh`
/// can still offer a key and prompt to unlock. When it's only that nobody
/// used Vord (`idle`), keys approved for a time stay until it's up.
pub fn locked(ui: &Ui, idle: bool) {
    ui.agent.epoch.set(ui.agent.epoch.get() + 1);
    let unlocked = ui.agent.unlocked.take();
    // Locked before, some may be held from then.
    let mut held = unlocked.or_else(|| ui.agent.held.take());
    let mut grants = ui.agent.grants.take();
    end_approvals(ui);
    if idle {
        grants.keep_timed();
        if let Some(held) = &mut held {
            held.keys.retain(|item, _| grants.covers_item(item));
        }
        if let Some(held) = held.filter(|h| !h.keys.is_empty()) {
            log::info!("ssh agent: {} key(s) stay allowed", held.keys.len());
            ui.agent.held.replace(Some(held));
            ui.agent.grants.replace(grants);
        }
    }
    ui.sync_unlocked_flag();
}

/// Some approval's time is up: drop it, and a key held only for it.
fn expire(ui: &Rc<Ui>) {
    ui.agent.grants.borrow_mut().expire();
    let mut held = ui.agent.held.take();
    if let Some(held) = &mut held {
        let grants = ui.agent.grants.borrow();
        held.keys.retain(|item, _| grants.covers_item(item));
    }
    ui.agent
        .held
        .replace(held.filter(|held| !held.keys.is_empty()));
    ui.sync_unlocked_flag();
    ui.update_tray();
}

/// The window just unlocked its active account: answer what waited for it
/// if that account is what the agent serves.
pub fn unlocked(ui: &Rc<Ui>) {
    if !is_unlocked(ui) {
        return;
    }
    answer_waiting(ui);
}

fn answer_waiting(ui: &Rc<Ui>) {
    ui.agent.quiet_until.set(None);
    let listing: Vec<Listing> = ui.agent.listing.take();
    for request in listing
        .into_iter()
        .filter(|l| l.since.elapsed() < agent::WAIT)
    {
        let _ = request.reply.send(identities(ui));
    }
    let waiting: Vec<Waiting> = ui.agent.waiting.take();
    // One that waited longer than its program did has nobody to answer.
    for request in waiting
        .into_iter()
        .filter(|w| w.since.elapsed() < agent::WAIT)
    {
        let consent = {
            let consent = ui.agent.consent.borrow();
            consent
                .as_ref()
                .filter(|c| matches!(c.allows, For::Signing(id) if id == request.id))
                .map(|c| (c.keep, c.master))
        };
        match consent {
            Some((keep, master)) => {
                record_approval(ui, &request.key, &request.caller, keep);
                hand_over(ui, request.key, request.caller, request.reply, master);
            }
            None => approve(ui, request.key, request.caller, request.reply),
        }
    }
}

fn on_request(ui: &Rc<Ui>, request: Request) {
    match request {
        Request::List { caller, reply } => {
            let target = target_account(ui);
            let unknown = !ui.agent.keys_known.get() && !is_unlocked(ui) && target.is_some();
            if !unknown || quiet(ui) {
                let _ = reply.send(identities(ui));
                return;
            }
            let Some(account) = target else {
                let _ = reply.send(Vec::new());
                return;
            };
            // Locked since Vord started (or agent account changed): which keys
            // there are is in the encrypted vault. Answer once it opens.
            ui.agent.listing.borrow_mut().push(Listing {
                since: Instant::now(),
                reply,
            });
            let process = &caller.process;
            let reason = if caller.forwarded {
                Reason {
                    why: format!("{process} wants the names of the vault's SSH keys"),
                    allows: For::Unlock,
                    keep: None,
                    master: false,
                }
            } else {
                Reason {
                    why: format!("{process} wants to sign with one of the vault's SSH keys"),
                    allows: For::NextKey(caller.pid),
                    keep: offer(&caller, "that key"),
                    master: false,
                }
            };
            request_unlock(ui, askpass(), account, reason);
        }
        Request::Sign {
            blob,
            caller,
            reply,
        } => {
            let Some(key) = ui
                .agent
                .keys
                .borrow()
                .iter()
                .find(|k| k.blob == blob)
                .cloned()
            else {
                // Not one of Vord's keys: the reply drops, a refusal.
                return;
            };
            if is_unlocked(ui) {
                approve(ui, key, caller, reply);
            } else if let Some(private) = held_key(ui, &key, &caller) {
                let _ = reply.send(private);
            } else if quiet(ui) {
                // The unlock was just cancelled: the reply drops, a refusal.
            } else if let Some(account) = target_account(ui) {
                let id = ui.agent.count.get() + 1;
                ui.agent.count.set(id);
                let reason = Reason {
                    why: format!(
                        "{} wants to sign with the SSH key “{}”",
                        caller.process, key.name
                    ),
                    allows: For::Signing(id),
                    keep: offer_key(&caller, &key),
                    master: key.reprompt,
                };
                ui.agent.waiting.borrow_mut().push(Waiting {
                    id,
                    since: Instant::now(),
                    key,
                    caller,
                    reply,
                });
                request_unlock(ui, askpass(), account, reason);
            }
        }
    }
}

/// The offer to let `caller` go on using `what` for a while, when it's asked
/// about every time and is known well enough.
fn offer(caller: &Caller, what: &str) -> Option<String> {
    let app = caller.app.as_ref()?;
    (settings::get().ssh_agent_ask == ASK_EVERY_TIME)
        .then(|| format!("Let {} use {what} without asking", app.name))
}

/// As [`offer`], for one key. A protected one is never used without asking.
fn offer_key(caller: &Caller, key: &AgentKey) -> Option<String> {
    (!key.reprompt)
        .then(|| offer(caller, &format!("“{}”", key.name)))
        .flatten()
}

/// The private key an idle lock left for `caller`.
fn held_key(ui: &Ui, key: &AgentKey, caller: &Caller) -> Option<Zeroizing<String>> {
    if key.reprompt || !granted(ui, key, caller) {
        return None;
    }
    let held = ui.agent.held.borrow();
    held.as_ref()?.keys.get(&key.item_id).cloned()
}

fn granted(ui: &Ui, key: &AgentKey, caller: &Caller) -> bool {
    let grants = ui.agent.grants.borrow();
    grants.covers(caller.app.as_ref(), &key.item_id)
}

/// Whether the unlock dialog was cancelled a moment ago.
fn quiet(ui: &Ui) -> bool {
    ui.agent
        .quiet_until
        .get()
        .is_some_and(|until| Instant::now() < until)
}

/// Ask for `account` to be unlocked, through `program` or in the window.
/// False when a dialog is already asking for another account; one asking for
/// this account will do, but allows only what it was opened for.
pub(super) fn request_unlock(
    ui: &Rc<Ui>,
    program: Option<PathBuf>,
    account: Account,
    reason: Reason,
) -> bool {
    if let Some(asking) = ui.agent.asking.borrow().as_deref() {
        return asking == account.id();
    }
    let is_active = ui.account.borrow().as_ref().map(Account::id) == Some(account.id());
    match program {
        Some(program) => ask_unlock(ui, program, account, reason, None),
        None if is_active => {
            ui.toast(&format!("Unlock Vord: {}", reason.why));
            ui.window.present();
        }
        None => ask_unlock_in_window(ui, account, reason, None),
    }
    true
}

/// Whether the agent or the browser holds `account` unlocked.
fn is_open(ui: &Ui, account: &Account) -> bool {
    let id = account.id();
    (is_unlocked(ui) && ui.agent.account_id.borrow().as_deref() == Some(id.as_str()))
        || super::browser::has_open(ui, &id)
}

/// Hand an account unlocked in the background to whichever of the agent and
/// the browser it's for: one unlock serves both.
fn give(ui: &Rc<Ui>, account: &Account, keys: &Keys, vault: Vault) {
    if target_account(ui).map(|a| a.id()) == Some(account.id()) {
        apply_vault(ui, account, &vault);
    }
    super::browser::offer(ui, account, keys, &Rc::new(vault));
}

/// What opens an account.
enum With {
    Password(Zeroizing<String>),
    /// The PIN, and the user key sealed with it.
    Pin(Zeroizing<String>, String),
    /// The user key itself, from a touch of the watch.
    Watch(Zeroizing<Vec<u8>>),
}

/// Unlock `account` in the background (without touching the window's active
/// account), then answer what waited for it and refresh from the server.
fn unlock_detached(
    ui: &Rc<Ui>,
    account: Account,
    with: With,
    done: impl FnOnce(Result<(), String>) + 'static,
) {
    let ui = ui.clone();
    let epoch = ui.agent.epoch.get();
    glib::spawn_future_local(async move {
        let unlocking = account.clone();
        let using_password = matches!(with, With::Password(_));
        let using_pin = matches!(with, With::Pin(..));
        let using_watch = matches!(with, With::Watch(_));
        let result = gio::spawn_blocking(move || {
            let user_key = match with {
                With::Pin(pin, sealed) => session::unlock_with_pin(&unlocking, &sealed, &pin)?,
                With::Password(password) => session::unlock_key(&unlocking, &password)?,
                With::Watch(key) => session::unlock_with_watch(&unlocking, &key)?,
            };
            Ok::<_, session::Error>(session::open_cached(&unlocking, user_key))
        })
        .await
        .unwrap_or_else(|_| Err(session::Error::Other("Unlocking crashed.".into())));
        match result {
            Ok((keys, vault)) => {
                ui.agent.pin_attempts.set(0);
                if using_password && ui.pin_seal_for(&account).is_none() {
                    ui.rearm_pin_for(account.clone(), keys.user.clone());
                }
                if ui.agent.epoch.get() == epoch {
                    match vault {
                        Some(vault) => give(&ui, &account, &keys, vault),
                        // Never synced: the sync below brings the browser's.
                        None if target_account(&ui).map(|a| a.id()) == Some(account.id()) => {
                            apply_vault(&ui, &account, &super::empty_vault());
                        }
                        None => {}
                    }
                    ui.update_tray();
                    ui.arm_lock_timer();
                    if is_unlocked(&ui) {
                        answer_waiting(&ui);
                    }
                    sync_detached(&ui, account, keys.user);
                }
                done(Ok(()));
            }
            Err(session::Error::WrongPin) => {
                let tries = ui.agent.pin_attempts.get() + 1;
                ui.agent.pin_attempts.set(tries);
                let message = if tries >= super::PIN_ATTEMPTS {
                    ui.drop_pin_seal_for(&account);
                    "Too many wrong PINs. Unlock with the master password; the PIN works again after that.".to_string()
                } else {
                    let left = super::PIN_ATTEMPTS - tries;
                    format!(
                        "Wrong PIN. {left} more tr{} before the master password is needed.",
                        if left == 1 { "y" } else { "ies" }
                    )
                };
                done(Err(message));
            }
            Err(error) => {
                if using_watch {
                    log::warn!("background watch unlock failed: {error}");
                    store::save_watch(&account, None);
                } else if using_pin {
                    log::warn!("background PIN unlock failed: {error}");
                    ui.drop_pin_seal_for(&account);
                } else if !matches!(error, session::Error::WrongPassword) {
                    log::warn!("background unlock failed: {error}");
                }
                done(Err(error.to_string()));
            }
        }
    });
}

/// Sync an account the window doesn't show, so new or changed SSH keys and
/// logins reach the agent and the browser.
pub(super) fn sync_detached(ui: &Rc<Ui>, account: Account, user_key: SymmetricKey) {
    let epoch = ui.agent.epoch.get();
    let weak = Rc::downgrade(ui);
    glib::spawn_future_local(async move {
        let result = gio::spawn_blocking(move || {
            let before = store::load_vault(&account);
            let (account, sync) = session::sync(account)?;
            let unlocked = (before.as_ref() != Some(&sync))
                .then(|| session::open_sync(&account, user_key, &sync));
            Ok::<_, session::Error>((account, unlocked))
        })
        .await;
        let Some(ui) = weak.upgrade() else { return };
        if ui.agent.epoch.get() != epoch {
            return;
        }
        match result {
            Ok(Ok((account, Some(unlocked)))) => {
                give(&ui, &account, &unlocked.keys, unlocked.vault);
            }
            Ok(Err(error)) => log::debug!("background sync failed: {error}"),
            _ => {}
        }
    });
}

/// Added to a dialog a touch can answer.
const TOUCH: &str = " Or touch your watch to the NFC reader.";

/// What the unlock dialog's button says.
fn unlock_label(reason: &Reason) -> &'static str {
    match reason.allows {
        For::Unlock => "Unlock",
        _ => "Unlock and Allow",
    }
}

/// The unlock went through (or didn't): what it allows of the requests still
/// to come. One that was waiting has been answered by now.
fn settle(ui: &Ui, opened: bool) {
    // Locked again meanwhile, it's gone.
    let Some(consent) = ui.agent.consent.take().filter(|_| opened) else {
        return;
    };
    let Consent {
        allows,
        keep,
        master,
    } = consent;
    match allows {
        For::Unlock | For::Signing(_) => {}
        For::NextKey(pid) => {
            ui.agent.next_key.replace(Some(NextKey {
                pid,
                keep,
                master,
                since: Instant::now(),
            }));
        }
        For::Login(client, page) => super::browser::expect(ui, client, page, keep, master),
    }
}

/// Ask for the PIN (or, without one, the master password) through askpass
/// and unlock with it, allowing what it's for; ask again after a wrong one.
/// Cancelling refuses what waits and keeps quiet for a while.
fn ask_unlock(
    ui: &Rc<Ui>,
    program: PathBuf,
    account: Account,
    reason: Reason,
    error: Option<String>,
) {
    let sealed_pin = ui.pin_seal_for(&account).filter(|_| !reason.master);
    let pin = sealed_pin.is_some();
    let prompt = if pin {
        "Vord PIN"
    } else {
        "Vord master password"
    };
    // An item that wants the master password isn't opened by a touch.
    let touch = store::load_watch(&account)
        .filter(|_| !reason.master)
        .and_then(|sealed| Some((crate::watch::program()?, sealed)));
    let mut text = format!("{}. Unlock Vord ({}) to let it.", reason.why, account.email);
    if touch.is_some() {
        text.push_str(TOUCH);
    }
    if let Some(error) = error {
        text = format!("{error} {text}");
    }
    let question = Question {
        prompt: prompt.into(),
        reason: text,
        action: Some(unlock_label(&reason).into()),
        keep: reason.keep.clone(),
    };
    ui.agent.asking.replace(Some(account.id()));
    let weak = Rc::downgrade(ui);
    glib::spawn_future_local(async move {
        let asked = program.clone();
        let answer = gio::spawn_blocking(move || {
            let typed = |stop: &Stop| {
                let (secret, keep) = crate::askpass::secret_until(&asked, &question, stop)?;
                let with = match sealed_pin {
                    Some(sealed) => With::Pin(secret, sealed),
                    None => With::Password(secret),
                };
                Some((with, keep))
            };
            match touch {
                Some((program, sealed)) => crate::watch::either(typed, |stop| {
                    let key = crate::watch::open(&program, &sealed, stop)?;
                    Some((With::Watch(key), Keep::Once))
                }),
                None => typed(&Stop::default()),
            }
        })
        .await
        .ok()
        .flatten();
        let Some(ui) = weak.upgrade() else { return };
        if is_open(&ui, &account) {
            // Unlocked in the window meanwhile; that answered what waited.
            ui.agent.asking.replace(None);
            return;
        }
        let Some((with, keep)) = answer else {
            ui.agent.asking.replace(None);
            return refuse_waiting(&ui);
        };
        ui.agent.consent.replace(Some(Consent {
            allows: reason.allows.clone(),
            keep,
            master: matches!(with, With::Password(_)),
        }));
        let weak = Rc::downgrade(&ui);
        let retry_account = account.clone();
        let done = move |result: Result<(), String>| {
            let Some(ui) = weak.upgrade() else { return };
            settle(&ui, result.is_ok());
            match result {
                Ok(()) => {
                    ui.agent.asking.replace(None);
                }
                Err(message) => ask_unlock(&ui, program, retry_account, reason, Some(message)),
            }
        };
        let is_active = ui.account.borrow().as_ref().map(Account::id) == Some(account.id());
        match with {
            with if !is_active => unlock_detached(&ui, account, with, done),
            With::Pin(pin, _) => ui.unlock_with_pin(pin.to_string(), done),
            With::Password(password) => ui.unlock(password.to_string(), done),
            With::Watch(key) => ui.unlock_with_watch(key, done),
        }
    });
}

/// Fallback when askpass is off and the account isn't the one
/// currently shown in the window: ask in a dialog without switching accounts.
fn ask_unlock_in_window(ui: &Rc<Ui>, account: Account, reason: Reason, error: Option<String>) {
    let sealed_pin = ui.pin_seal_for(&account).filter(|_| !reason.master);
    let pin = sealed_pin.is_some();
    let entry = gtk::PasswordEntry::builder()
        .show_peek_icon(true)
        .activates_default(true)
        .placeholder_text(if pin { "PIN" } else { "Master password" })
        .build();
    let err_label = gtk::Label::builder()
        .css_classes(["form-error", "caption"])
        .visible(error.is_some())
        .wrap(true)
        .build();
    if let Some(message) = error {
        err_label.set_label(&message);
    }
    let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
    body.append(&entry);
    body.append(&err_label);
    let dialog = adw::AlertDialog::new(
        Some("Unlock Vord"),
        Some(&format!(
            "{}. Enter {}'s {}.",
            reason.why,
            account.email,
            if pin { "PIN" } else { "master password" }
        )),
    );
    dialog.set_extra_child(Some(&body));
    dialog.add_responses(&[("cancel", "_Cancel"), ("unlock", unlock_label(&reason))]);
    dialog.set_response_appearance("unlock", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("unlock"));
    dialog.set_close_response("cancel");
    ui.agent.asking.replace(Some(account.id()));
    let weak = Rc::downgrade(ui);
    let focus = entry.clone();
    dialog.connect_response(None, move |_, response| {
        let Some(ui) = weak.upgrade() else { return };
        if response != "unlock" {
            ui.agent.asking.replace(None);
            return refuse_waiting(&ui);
        }
        let secret = Zeroizing::new(entry.text().to_string());
        entry.set_text("");
        let weak = Rc::downgrade(&ui);
        let retry_account = account.clone();
        let reason = reason.clone();
        ui.agent.consent.replace(Some(Consent {
            allows: reason.allows.clone(),
            keep: Keep::Once,
            master: !pin,
        }));
        let with = match sealed_pin.clone() {
            Some(sealed) => With::Pin(secret, sealed),
            None => With::Password(secret),
        };
        unlock_detached(&ui, account.clone(), with, move |result| {
            let Some(ui) = weak.upgrade() else { return };
            settle(&ui, result.is_ok());
            match result {
                Ok(()) => {
                    ui.agent.asking.replace(None);
                }
                Err(message) => ask_unlock_in_window(&ui, retry_account, reason, Some(message)),
            }
        });
    });
    ui.window.present();
    ui.present_dialog(&dialog);
    dialog.set_focus(Some(&focus));
}

/// The unlock was cancelled: refuse what waits for it (dropping the replies)
/// and don't ask again for a while.
fn refuse_waiting(ui: &Ui) {
    ui.agent.waiting.borrow_mut().clear();
    ui.agent.listing.borrow_mut().clear();
    ui.agent.consent.replace(None);
    ui.agent.quiet_until.set(Some(Instant::now() + QUIET));
    super::browser::refuse_waiting(ui);
}

/// Ask (as the settings say) before a key is used.
fn approve(ui: &Rc<Ui>, key: AgentKey, caller: Caller, reply: mpsc::Sender<Zeroizing<String>>) {
    let ask = settings::get().ssh_agent_ask;
    let next = ui
        .agent
        .next_key
        .borrow_mut()
        .take_if(|next| next.pid == caller.pid && !caller.forwarded)
        .filter(|next| next.since.elapsed() < NEXT_KEY);
    if let Some(next) = next {
        record_approval(ui, &key, &caller, next.keep);
        return hand_over(ui, key, caller, reply, next.master);
    }
    let allowed = match ask {
        ASK_NEVER => true,
        ASK_ONCE_UNTIL_LOCKED => ui.agent.allowed.borrow().contains(&key.item_id),
        ASK_ONCE_REMEMBERED => {
            target_account(ui).is_some_and(|a| store::Allowed::Ssh.load(&a).contains(&key.item_id))
        }
        _ => granted(ui, &key, &caller),
    };
    // The dialog for a protected key's master password says who wants it,
    // so it's the question too.
    if allowed || (key.reprompt && askpass().is_some()) {
        return hand_over(ui, key, caller, reply, false);
    }
    let suffix = match ask {
        ASK_ONCE_UNTIL_LOCKED => " Vord won't ask again for this key until the vault locks.",
        ASK_ONCE_REMEMBERED => " Vord will remember this key and won't ask again.",
        _ => "",
    };
    let question = Question {
        prompt: "Use SSH key?".into(),
        reason: format!(
            "{} wants to sign with the SSH key “{}”.{suffix}",
            caller.process, key.name
        ),
        action: None,
        keep: offer_key(&caller, &key),
    };
    let weak = Rc::downgrade(ui);
    let allow = Box::new(move |keep| {
        let Some(ui) = weak.upgrade() else { return };
        record_approval(&ui, &key, &caller, keep);
        hand_over(&ui, key, caller, reply, false);
    });
    confirm(ui, target_account(ui), askpass(), question, allow);
}

/// Ask Allow or Deny, through `program` (or a touch of the watch, when that
/// unlocks `account`) or in the window, then run `allow`. Denied, or locked
/// meanwhile, it's dropped.
pub(super) fn confirm(
    ui: &Rc<Ui>,
    account: Option<Account>,
    program: Option<PathBuf>,
    mut question: Question,
    allow: Box<dyn FnOnce(Keep)>,
) {
    let weak = Rc::downgrade(ui);
    // Every lock bumps it, whichever account is open.
    let epoch = ui.agent.epoch.get();
    let still_open = move || {
        weak.upgrade()
            .is_some_and(|ui| ui.agent.epoch.get() == epoch)
    };
    if let Some(program) = program {
        let touch = account
            .and_then(|account| store::load_watch(&account))
            .and_then(|_| crate::watch::program());
        if touch.is_some() {
            question.reason.push_str(TOUCH);
        }
        glib::spawn_future_local(async move {
            let keep = gio::spawn_blocking(move || {
                let dialog = |stop: &Stop| crate::askpass::confirm(&program, &question, stop);
                match touch {
                    Some(watch) => crate::watch::either(dialog, |stop| {
                        crate::watch::allow(&watch, stop).map(|()| Keep::Once)
                    }),
                    None => dialog(&Stop::default()),
                }
            })
            .await
            .ok()
            .flatten();
            if let Some(keep) = keep.filter(|_| still_open()) {
                allow(keep);
            }
        });
        return;
    }
    let dialog = adw::AlertDialog::new(Some(&question.prompt), Some(&question.reason));
    dialog.add_responses(&[("deny", "_Deny"), ("allow", "_Allow")]);
    dialog.set_response_appearance("allow", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("allow"));
    dialog.set_close_response("deny");
    // Taken by either answer, so a refusal drops it at once.
    let allow = RefCell::new(Some(allow));
    dialog.connect_response(None, move |_, response| {
        if let Some(allow) = allow.take().filter(|_| response == "allow" && still_open()) {
            allow(Keep::Once);
        }
    });
    ui.window.present();
    ui.present_dialog(&dialog);
}

fn record_approval(ui: &Rc<Ui>, key: &AgentKey, caller: &Caller, keep: Keep) {
    match settings::get().ssh_agent_ask {
        ASK_EVERY_TIME if !key.reprompt => {
            let Some(app) = &caller.app else { return };
            ui.agent.grants.borrow_mut().add(app, &key.item_id, keep);
            if let Keep::For(time) = keep {
                let weak = Rc::downgrade(ui);
                glib::timeout_add_local_once(time + Duration::from_millis(100), move || {
                    if let Some(ui) = weak.upgrade() {
                        expire(&ui);
                    }
                });
            }
        }
        ASK_ONCE_UNTIL_LOCKED => {
            ui.agent.allowed.borrow_mut().insert(key.item_id.clone());
        }
        ASK_ONCE_REMEMBERED => {
            if let Some(account) = target_account(ui) {
                store::Allowed::Ssh.add(&account, &key.item_id);
            }
        }
        _ => {}
    }
}

/// Give the connection the private key, after the master password for an
/// item that asks for it, unless that was just typed (`master`).
fn hand_over(
    ui: &Rc<Ui>,
    key: AgentKey,
    caller: Caller,
    reply: mpsc::Sender<Zeroizing<String>>,
    master: bool,
) {
    let private = ui
        .agent
        .unlocked
        .borrow()
        .as_ref()
        .and_then(|u| u.keys.get(&key.item_id).cloned());
    let Some(private) = private else {
        return;
    };
    if !key.reprompt || master {
        let _ = reply.send(private);
        return;
    }
    let Some(account) = target_account(ui) else {
        return;
    };
    if let Some(program) = askpass() {
        let why = format!(
            "{} wants to sign with the protected SSH key “{}”",
            caller.process, key.name
        );
        let allow = move || drop(reply.send(private));
        ask_reprompt(ui, program, account, why, Box::new(allow), None);
        return;
    }
    let is_active = ui.account.borrow().as_ref().map(Account::id) == Some(account.id());
    if is_active {
        ui.window.present();
        let reply = RefCell::new(Some(reply));
        ui.reprompt(&key.item_id, move || {
            if let Some(reply) = reply.take() {
                let _ = reply.send(private.clone());
            }
        });
    } else {
        reprompt_in_window(
            ui,
            account,
            &key.name,
            Box::new(move || drop(reply.send(private))),
        );
    }
}

/// Verify the master password through askpass for a reprompt-protected item,
/// then run `allow`. Cancelled, or locked meanwhile, it's dropped.
pub(super) fn ask_reprompt(
    ui: &Rc<Ui>,
    program: PathBuf,
    account: Account,
    why: String,
    allow: Box<dyn FnOnce()>,
    error: Option<String>,
) {
    let mut text = format!(
        "{why}. Re-enter the master password for {} to allow it.",
        account.email
    );
    if let Some(error) = error {
        text = format!("{error} {text}");
    }
    let question = Question {
        prompt: "Vord master password".into(),
        reason: text,
        action: Some("Allow".into()),
        keep: None,
    };
    let epoch = ui.agent.epoch.get();
    let weak = Rc::downgrade(ui);
    glib::spawn_future_local(async move {
        let asked = program.clone();
        let answer = gio::spawn_blocking(move || crate::askpass::secret(&asked, &question))
            .await
            .ok()
            .flatten();
        let Some(ui) = weak.upgrade().filter(|ui| ui.agent.epoch.get() == epoch) else {
            return;
        };
        let Some((password, _)) = answer else {
            return;
        };
        let check_account = account.clone();
        let ok =
            gio::spawn_blocking(move || session::unlock_key(&check_account, &password).is_ok())
                .await
                .unwrap_or(false);
        if ui.agent.epoch.get() != epoch {
            return;
        }
        if ok {
            allow();
        } else {
            ask_reprompt(
                &ui,
                program,
                account,
                why,
                allow,
                Some("Wrong master password.".into()),
            );
        }
    });
}

/// As [`ask_reprompt`], in a dialog of the window's.
pub(super) fn reprompt_in_window(
    ui: &Rc<Ui>,
    account: Account,
    name: &str,
    allow: Box<dyn FnOnce()>,
) {
    let entry = gtk::PasswordEntry::builder()
        .show_peek_icon(true)
        .activates_default(true)
        .placeholder_text("Master password")
        .build();
    let error = gtk::Label::builder()
        .css_classes(["form-error", "caption"])
        .visible(false)
        .wrap(true)
        .build();
    let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
    body.append(&entry);
    body.append(&error);
    let dialog = adw::AlertDialog::new(
        Some("Master Password Required"),
        Some(&format!(
            "“{name}” is protected. Enter the master password for {} to use it.",
            account.email
        )),
    );
    dialog.set_extra_child(Some(&body));
    dialog.add_responses(&[("cancel", "_Cancel"), ("ok", "_Continue")]);
    dialog.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("ok"));
    dialog.set_close_response("cancel");
    let focus = entry.clone();
    let weak = Rc::downgrade(ui);
    let epoch = ui.agent.epoch.get();
    let allow = Rc::new(RefCell::new(Some(allow)));
    dialog.connect_response(Some("ok"), move |dialog, _| {
        let password = Zeroizing::new(entry.text().to_string());
        entry.set_text("");
        let (weak, account, allow, dialog, error) = (
            weak.clone(),
            account.clone(),
            allow.clone(),
            dialog.clone(),
            error.clone(),
        );
        glib::spawn_future_local(async move {
            let ok = gio::spawn_blocking(move || session::unlock_key(&account, &password).is_ok())
                .await
                .unwrap_or(false);
            let Some(ui) = weak.upgrade().filter(|ui| ui.agent.epoch.get() == epoch) else {
                return;
            };
            if ok {
                let allow = allow.borrow_mut().take();
                if let Some(allow) = allow {
                    allow();
                }
            } else {
                error.set_label("Wrong master password.");
                error.set_visible(true);
                dialog.present(Some(&ui.window));
            }
        });
    });
    ui.window.present();
    ui.present_dialog(&dialog);
    dialog.set_focus(Some(&focus));
}
