//! The browser extension's side in the window: which logins fit a page,
//! filling and copying them, and saving what was typed.
//!
//! The extension keeps no vault and no key; every secret is asked for here,
//! one at a time, when the user picks a login. So Vord's lock is the
//! browser's lock: Ctrl+L, the idle timer, the screen lock and sleep all end
//! in [`locked`], after which there is nothing to answer with. Filling,
//! copying, searching or saving from the browser counts as using Vord and
//! starts the idle timer again; looking at pages doesn't.
//!
//! Before a password or a code leaves, Vord asks (`settings.browser_ask`, as
//! for SSH keys), so a program posing as the browser can't take the vault
//! quietly while it's unlocked.
//!
//! As with the SSH agent, `settings.browser_account` can pin an account,
//! which then stays unlocked for the browser whichever account the window
//! shows. When both are pinned to the same one, one unlock serves both.

use super::agent::{
    For, Reason, ASK_EVERY_TIME, ASK_NEVER, ASK_ONCE_REMEMBERED, ASK_ONCE_UNTIL_LOCKED,
};
use super::Ui;
use crate::askpass::{Keep, Question};
use crate::browser::{self, Client, Event, Message, Reply};
use crate::crypto::SymmetricKey;
use crate::edit;
use crate::grants::Grants;
use crate::matching::{self, Fit};
use crate::session;
use crate::settings;
use crate::socket;
use crate::store::{self, Account, Allowed};
use crate::vault::{Item, Keys, Kind, Vault};
use adw::prelude::*;
use gtk::{gio, glib};
use serde::Serialize;
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

/// How long a request to unlock waits for the user.
const WAIT: Duration = crate::agent::WAIT;
/// After the master password for a protected item, it isn't asked again for
/// this long: filling a login and copying its code are two requests.
const REPROMPT: Duration = Duration::from_secs(60);
/// With "Every time", an Allow covers the few requests of the one fill it was
/// for: each frame of the page, and the code to copy.
const SAME_FILL: Duration = Duration::from_secs(5);
/// After an unlock for a page, how long the user has to pick its login.
const PICK: Duration = Duration::from_secs(60);
/// The most items a search answers with.
const FOUND: usize = 50;

/// The unlocked account the browser is served from.
struct Open {
    account_id: String,
    keys: Keys,
    vault: Rc<Vault>,
}

/// A login the user allowed by unlocking for a page.
struct Expected {
    client: u64,
    page: url::Url,
    keep: Keep,
    /// With the master password, so a protected one too.
    master: bool,
    since: Instant,
}

#[derive(Default)]
pub struct State {
    server: RefCell<Option<socket::Server>>,
    clients: RefCell<Vec<Client>>,
    open: RefCell<Option<Open>>,
    /// Bumped on every lock, as [`Ui::epoch`].
    epoch: Cell<u64>,
    /// Requests to unlock that wait for it.
    waiting: RefCell<Vec<(Instant, Reply)>>,
    /// The login last used on each site, to offer first. Forgotten on lock.
    last_used: RefCell<HashMap<String, String>>,
    /// Logins the browser may have without asking, until the vault locks.
    allowed: RefCell<HashSet<String>>,
    /// The login allowed last, and when.
    just_allowed: RefCell<Option<(String, Instant)>>,
    /// Logins a browser may have for a while, with "Every time".
    grants: RefCell<Grants>,
    expected: RefCell<Option<Expected>>,
    /// A dialog is asking about a login. One at a time: a program after the
    /// whole vault gets refusals, not a pile of dialogs.
    asking: Cell<bool>,
    /// The protected item the master password was just given for.
    reprompt_passed: RefCell<Option<(String, Instant)>>,
    /// Syncs a pinned account the window doesn't show.
    timer: RefCell<Option<glib::SourceId>>,
}

/// A login as the extension lists it: nothing secret.
#[derive(Serialize)]
struct Row<'a> {
    id: &'a str,
    name: &'a str,
    username: &'a str,
    site: String,
    totp: bool,
    protected: bool,
}

impl<'a> Row<'a> {
    fn new(item: &'a Item) -> Self {
        let login = item.login.as_ref();
        Self {
            id: &item.id,
            name: &item.name,
            username: login.and_then(|l| l.username.as_deref()).unwrap_or(""),
            site: item.icon_host().unwrap_or_default(),
            totp: login.is_some_and(|l| l.totp.is_some()),
            protected: item.reprompt,
        }
    }
}

// ---- listening -----------------------------------------------------------

/// Start listening, if the user turned the extension on.
pub fn start(ui: &Rc<Ui>) {
    if !settings::get().browser || ui.browser.server.borrow().is_some() {
        return;
    }
    // Each start, so a moved Vord or a new browser is picked up.
    if let Err(error) = browser::register(true) {
        log::warn!("browser: could not register with the browser: {error}");
        ui.toast(&format!("Vord couldn't register with the browser: {error}"));
    }
    let started = browser::serve(|event| {
        glib::idle_add_once(move || {
            if let Some(ui) = super::THE_UI.with(|w| w.borrow().upgrade()) {
                on_event(&ui, event);
            }
        });
    });
    match started {
        Ok(server) => {
            log::info!("browser: listening on {}", server.path().display());
            ui.browser.server.replace(Some(server));
            account_changed(ui);
        }
        Err(error) => {
            log::warn!("browser: could not start: {error}");
            ui.toast(&format!("The browser extension couldn't start: {error}"));
        }
    }
}

/// The extension was turned off: hang up and forget.
pub fn stop(ui: &Ui) {
    drop(ui.browser.server.take());
    for client in ui.browser.clients.take() {
        client.hang_up();
    }
    forget(ui);
    if let Err(error) = browser::register(false) {
        log::warn!("browser: could not unregister: {error}");
    }
}

/// The browsers connected now, for Preferences.
pub fn connected(ui: &Ui) -> Vec<String> {
    let mut names: Vec<String> = ui
        .browser
        .clients
        .borrow()
        .iter()
        .map(|c| c.browser.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn on_event(ui: &Rc<Ui>, event: Event) {
    match event {
        // It may have been on its way when the extension was turned off.
        Event::Connected(client) if ui.browser.server.borrow().is_none() => client.hang_up(),
        Event::Connected(client) => {
            client.push(&json!({ "event": "state", "state": status(ui).state }));
            ui.browser.clients.borrow_mut().push(client);
        }
        Event::Gone(id) => ui.browser.clients.borrow_mut().retain(|c| c.id != id),
        Event::Request(client, message, reply) => {
            if ui.browser.server.borrow().is_some() {
                on_request(ui, &client, &message, reply);
            }
        }
    }
}

// ---- which account, locked or not ----------------------------------------

/// The account the browser is served from: the pinned one if it's still
/// kept, otherwise the one active in the window.
pub fn target_account(ui: &Ui) -> Option<Account> {
    if let Some(pinned) = settings::get().browser_account {
        if let Some(account) = store::accounts().into_iter().find(|a| a.id() == pinned) {
            return Some(account);
        }
        settings::update(|s| s.browser_account = None);
    }
    ui.account.borrow().clone()
}

pub fn is_unlocked(ui: &Ui) -> bool {
    ui.browser.open.borrow().is_some()
}

pub fn has_open(ui: &Ui, account_id: &str) -> bool {
    ui.browser
        .open
        .borrow()
        .as_ref()
        .is_some_and(|o| o.account_id == account_id)
}

/// An account was unlocked or synced: keep it if it's the browser's.
pub fn offer(ui: &Rc<Ui>, account: &Account, keys: &Keys, vault: &Rc<Vault>) {
    if ui.browser.server.borrow().is_none()
        || target_account(ui).map(|a| a.id()) != Some(account.id())
    {
        return;
    }
    let first = ui
        .browser
        .open
        .replace(Some(Open {
            account_id: account.id(),
            keys: keys.clone(),
            vault: vault.clone(),
        }))
        .is_none();
    ui.sync_unlocked_flag();
    if first {
        start_timer(ui);
        push_state(ui);
    }
    let waiting = ui.browser.waiting.take();
    for (_, reply) in waiting.into_iter().filter(|(t, _)| t.elapsed() < WAIT) {
        reply.ok(&status(ui));
    }
}

/// The window shows a vault, new or synced.
pub fn refresh(ui: &Rc<Ui>, vault: &Rc<Vault>) {
    let Some(account) = ui.account.borrow().clone() else {
        return;
    };
    let keys = ui.session.borrow().as_ref().map(|s| s.keys.clone());
    if let Some(keys) = keys {
        offer(ui, &account, &keys, vault);
    }
}

/// The window's account or the pinned one changed.
pub fn account_changed(ui: &Rc<Ui>) {
    let target = target_account(ui).map(|a| a.id());
    if target.as_deref().is_some_and(|id| has_open(ui, id)) {
        return;
    }
    forget(ui);
    if target.is_some() && target == ui.account.borrow().as_ref().map(Account::id) {
        if let Some(vault) = ui.vault.current_vault() {
            refresh(ui, &vault);
        }
    }
}

pub fn account_logged_out(ui: &Ui, account: &Account) {
    if settings::get().browser_account.as_deref() == Some(account.id().as_str()) {
        settings::update(|s| s.browser_account = None);
        forget(ui);
    } else if has_open(ui, &account.id()) {
        forget(ui);
    }
}

/// Drop everything decrypted, and tell the browsers.
pub fn forget(ui: &Ui) {
    let state = &ui.browser;
    state.epoch.set(state.epoch.get() + 1);
    state.last_used.borrow_mut().clear();
    state.reprompt_passed.replace(None);
    state.allowed.borrow_mut().clear();
    state.just_allowed.replace(None);
    state.grants.borrow_mut().clear();
    state.expected.replace(None);
    state.waiting.take();
    if let Some(timer) = state.timer.take() {
        timer.remove();
    }
    if state.open.take().is_some() {
        crate::clipboard::clear_now(&ui.window);
    }
    ui.sync_unlocked_flag();
    push_state(ui);
}

/// Locked, for whatever reason.
pub fn locked(ui: &Ui) {
    forget(ui);
}

/// The dialog to unlock was cancelled.
pub fn refuse_waiting(ui: &Ui) {
    drop(ui.browser.waiting.take());
}

fn start_timer(ui: &Rc<Ui>) {
    let weak = Rc::downgrade(ui);
    let timer = glib::timeout_add_local(super::AUTO_SYNC, move || {
        let Some(ui) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        sync(&ui);
        glib::ControlFlow::Continue
    });
    if let Some(old) = ui.browser.timer.replace(Some(timer)) {
        old.remove();
    }
}

/// Sync the browser's account, unless the window has it open and does.
fn sync(ui: &Rc<Ui>) {
    let Some(user_key) = user_key(ui) else { return };
    let Some(account) = target_account(ui) else {
        return;
    };
    if !shown(ui, &account) {
        super::agent::sync_detached(ui, account, user_key);
    }
}

fn user_key(ui: &Ui) -> Option<SymmetricKey> {
    ui.browser
        .open
        .borrow()
        .as_ref()
        .map(|o| o.keys.user.clone())
}

/// Whether the window has `account` unlocked.
fn shown(ui: &Ui, account: &Account) -> bool {
    ui.is_unlocked() && ui.account.borrow().as_ref().map(Account::id) == Some(account.id())
}

#[derive(Serialize)]
struct Status {
    state: &'static str,
    account: String,
    colors: std::collections::BTreeMap<String, String>,
}

fn status(ui: &Ui) -> Status {
    let account = target_account(ui);
    Status {
        state: match (&account, is_unlocked(ui)) {
            (None, _) => "no-account",
            (_, true) => "unlocked",
            (_, false) => "locked",
        },
        account: account.map(|a| a.email).unwrap_or_default(),
        colors: crate::omarchy::colors(),
    }
}

fn push_state(ui: &Ui) {
    let state = status(ui).state;
    for client in ui.browser.clients.borrow().iter() {
        client.push(&json!({ "event": "state", "state": state }));
    }
}

fn askpass() -> Option<PathBuf> {
    settings::get()
        .browser_askpass
        .then(super::agent::resolved_askpass)
        .flatten()
}

// ---- requests ------------------------------------------------------------

fn on_request(ui: &Rc<Ui>, client: &Client, message: &Message, reply: Reply) {
    match message.kind.as_str() {
        "status" => return reply.ok(&status(ui)),
        "show" => {
            ui.window.present();
            return reply.ok(&json!({}));
        }
        "lock" => {
            ui.lock();
            return reply.ok(&status(ui));
        }
        "unlock" => return unlock(ui, client, message, reply),
        "generate" => {
            use crate::generator::{self, Kind};
            let options = settings::get().generator;
            let value = zeroize::Zeroizing::new(match options.kind {
                Kind::Passphrase => generator::passphrase(&options.passphrase),
                _ => generator::password(&options.password),
            });
            return reply.ok(&json!({ "password": value.as_str() }));
        }
        _ => {}
    }
    let vault = ui.browser.open.borrow().as_ref().map(|o| o.vault.clone());
    let Some(vault) = vault else {
        return reply.error("locked", "Vord is locked.");
    };
    match message.kind.as_str() {
        "logins" => logins(ui, &vault, message, reply),
        "search" => search(ui, &vault, message, reply),
        "fill" => fill(ui, client, &vault, message, reply),
        "copy" => copy(ui, client, &vault, message, reply),
        "check" => check(&vault, message, reply),
        "save" => save(ui, client, &vault, message, reply),
        _ => reply.error("unknown", "This Vord doesn't know that request; update it."),
    }
}

/// Unlock. For a page, that allows one of its logins too, so picking it
/// doesn't ask again.
fn unlock(ui: &Rc<Ui>, client: &Client, message: &Message, reply: Reply) {
    if is_unlocked(ui) {
        return reply.ok(&status(ui));
    }
    let Some(account) = target_account(ui) else {
        ui.window.present();
        return reply.error("no-account", "Log in to Vord first.");
    };
    ui.browser
        .waiting
        .borrow_mut()
        .push((Instant::now(), reply));
    let page = page(message).and_then(|page| Some((page.host_str()?.to_string(), page)));
    let reason = match page {
        Some((host, page)) => Reason {
            why: format!("{} wants to use a login for {host}", client.browser),
            allows: For::Login(client.id, page),
            keep: offer_to_last(client, &format!("the login for {host}")),
            master: false,
        },
        None => Reason {
            why: format!("{} wants to see your logins", client.browser),
            allows: For::Unlock,
            keep: None,
            master: false,
        },
    };
    if !super::agent::request_unlock(ui, askpass(), account, reason) {
        refuse_waiting(ui);
    }
}

/// The user unlocked for `page`: one of its logins may go without asking.
pub(super) fn expect(ui: &Ui, client: u64, page: url::Url, keep: Keep, master: bool) {
    ui.browser.expected.replace(Some(Expected {
        client,
        page,
        keep,
        master,
        since: Instant::now(),
    }));
}

/// Take what the unlock allowed, if `item` is a login it was for.
fn take_expected(ui: &Ui, client: &Client, item: &Item) -> Option<Expected> {
    let vault = ui.browser.open.borrow().as_ref()?.vault.clone();
    let mut expected = ui.browser.expected.borrow_mut();
    expected
        .take_if(|e| {
            let fit = matching::fit(item, &e.page, &vault.equivalent_domains);
            e.client == client.id && matches!(fit, Fit::Site | Fit::Host)
        })
        .filter(|e| e.since.elapsed() < PICK)
}

/// The offer to let the browser go on using `what` for a while.
fn offer_to_last(client: &Client, what: &str) -> Option<String> {
    let known = client.app.is_some() && settings::get().browser_ask == ASK_EVERY_TIME;
    known.then(|| format!("Let {} use {what} without asking", client.browser))
}

/// The user allowed a login: remember it as the settings and `keep` say.
fn record(ui: &Ui, client: &Client, id: String, keep: Keep) {
    let state = &ui.browser;
    match settings::get().browser_ask {
        ASK_ONCE_UNTIL_LOCKED => {
            state.allowed.borrow_mut().insert(id);
        }
        ASK_ONCE_REMEMBERED => {
            if let Some(account) = target_account(ui) {
                Allowed::Browser.add(&account, &id);
            }
        }
        _ => {
            if let Some(app) = &client.app {
                state.grants.borrow_mut().add(app, &id, keep);
            }
            state.just_allowed.replace(Some((id, Instant::now())));
        }
    }
}

fn page(message: &Message) -> Option<url::Url> {
    message.url.as_deref().and_then(matching::page)
}

/// The page's logins, the likeliest first.
fn logins(ui: &Rc<Ui>, vault: &Vault, message: &Message, reply: Reply) {
    let Some(page) = page(message) else {
        return reply.ok(&json!({ "items": [] }));
    };
    let last =
        matching::site(&page).and_then(|site| ui.browser.last_used.borrow().get(&site).cloned());
    let mut found: Vec<(bool, bool, &Item)> = vault
        .items
        .iter()
        .filter_map(|item| {
            let fit = matching::fit(item, &page, &vault.equivalent_domains);
            (fit != Fit::No).then(|| (last.as_ref() != Some(&item.id), fit != Fit::Host, item))
        })
        .collect();
    // Stable: the vault is sorted by name.
    found.sort_by_key(|(not_last, not_host, _)| (*not_last, *not_host));
    let items: Vec<Row> = found.iter().map(|(.., item)| Row::new(item)).collect();
    reply.ok(&json!({ "items": items, "last": last }));
}

fn search(ui: &Rc<Ui>, vault: &Vault, message: &Message, reply: Reply) {
    ui.arm_lock_timer();
    let query = message.query.as_deref().unwrap_or("");
    let items: Vec<Row> = vault
        .items
        .iter()
        .filter(|i| i.kind == Kind::Login && !i.deleted)
        .filter(|i| crate::vault::search_matches(&i.search_text(), query))
        .take(FOUND)
        .map(Row::new)
        .collect();
    reply.ok(&json!({ "items": items }));
}

fn find<'a>(vault: &'a Vault, message: &Message) -> Option<&'a Item> {
    vault
        .item(message.item.as_deref()?)
        .filter(|i| i.kind == Kind::Login && !i.deleted)
}

fn code(item: &Item) -> Option<String> {
    let text = item.login.as_ref()?.totp.as_ref()?;
    crate::totp::Totp::parse(text).map(|t| t.now().0)
}

/// Hand over one login, for a page it belongs to.
fn fill(ui: &Rc<Ui>, client: &Client, vault: &Vault, message: &Message, reply: Reply) {
    let (Some(item), Some(page)) = (find(vault, message), page(message)) else {
        return reply.error("missing", "That login is no longer in the vault.");
    };
    match matching::fit(item, &page, &vault.equivalent_domains) {
        Fit::No => return reply.error("mismatch", "That login is for another site."),
        Fit::Insecure => {
            return reply.error(
                "insecure",
                "This page isn't encrypted (http), and the login was saved for https. Copy it if you're sure.",
            )
        }
        Fit::Site | Fit::Host => {}
    }
    let host = page.host_str().unwrap_or("this page").to_string();
    let why = format!(
        "{} wants to fill the login “{}” on {host}",
        client.browser, item.name
    );
    let weak = Rc::downgrade(ui);
    let item = item.clone();
    approved(ui, client, &item.clone(), why, reply, move |reply| {
        let Some(ui) = weak.upgrade() else { return };
        if let Some(site) = matching::site(&page) {
            let mut last = ui.browser.last_used.borrow_mut();
            last.insert(site, item.id.clone());
        }
        ui.arm_lock_timer();
        #[derive(Serialize)]
        struct Filled<'a> {
            username: &'a str,
            password: &'a str,
            totp: Option<&'a str>,
        }
        let login = item.login.as_ref();
        let code = code(&item).map(zeroize::Zeroizing::new);
        reply.ok(&Filled {
            username: login.and_then(|l| l.username.as_deref()).unwrap_or(""),
            password: login.and_then(|l| l.password.as_ref()).map_or("", |p| p),
            totp: code.as_ref().map(|c| c.as_str()),
        });
    });
}

/// Put one field on the clipboard, cleared as Vord's own copies are.
fn copy(ui: &Rc<Ui>, client: &Client, vault: &Vault, message: &Message, reply: Reply) {
    let Some(item) = find(vault, message) else {
        return reply.error("missing", "That login is no longer in the vault.");
    };
    let field = message.field.clone().unwrap_or_default();
    // A code is read when it's copied, not before the user answers.
    let text = {
        let (item, field) = (item.clone(), field.clone());
        move || {
            let login = item.login.as_ref()?;
            match field.as_str() {
                "username" => login.username.clone(),
                "password" => login.password.as_ref().map(|p| p.to_string()),
                "totp" => code(&item),
                _ => None,
            }
            .filter(|t| !t.is_empty())
            .map(zeroize::Zeroizing::new)
        }
    };
    if text().is_none() {
        return reply.error("missing", "That login has nothing there to copy.");
    }
    let weak = Rc::downgrade(ui);
    let put = move |reply: Reply| {
        let (Some(ui), Some(text)) = (weak.upgrade(), text()) else {
            return;
        };
        ui.arm_lock_timer();
        let epoch = ui.browser.epoch.get();
        glib::spawn_future_local(async move {
            let clear = settings::get().clear_clipboard_seconds;
            if !crate::clipboard::copy_unfocused(text, clear).await {
                return reply.error(
                    "copy",
                    "Copying from the browser needs wl-clipboard 2.3 or newer.",
                );
            }
            if ui.browser.epoch.get() != epoch {
                // Locked while it was on its way.
                crate::clipboard::clear_now(&ui.window);
                return;
            }
            reply.ok(&json!({ "clears": clear }));
        });
    };
    if field == "username" {
        return put(reply);
    }
    let what = if field == "totp" { "code" } else { "password" };
    let why = format!(
        "{} wants to copy the {what} of the login “{}”",
        client.browser, item.name
    );
    approved(ui, client, item, why, reply, put);
}

/// Clears [`State::asking`] when the dialog is answered or closed.
struct Asking(Weak<Ui>);

impl Drop for Asking {
    fn drop(&mut self) {
        if let Some(ui) = self.0.upgrade() {
            ui.browser.asking.set(false);
        }
    }
}

/// Run `then` once the user (as the settings say) allows the browser to have
/// a login. A protected one asks for the master password instead.
fn approved(
    ui: &Rc<Ui>,
    client: &Client,
    item: &Item,
    why: String,
    reply: Reply,
    then: impl FnOnce(Reply) + 'static,
) {
    let state = &ui.browser;
    let expected = take_expected(ui, client, item);
    if item.reprompt {
        if expected.is_some_and(|e| e.master) {
            state
                .reprompt_passed
                .replace(Some((item.id.clone(), Instant::now())));
        }
        return guarded(ui, item, why, move || then(reply));
    }
    if let Some(expected) = expected {
        record(ui, client, item.id.clone(), expected.keep);
        return then(reply);
    }
    let ask = settings::get().browser_ask;
    let recent = |at: &Instant| at.elapsed() < SAME_FILL;
    let allowed = match ask {
        ASK_NEVER => true,
        ASK_ONCE_UNTIL_LOCKED => state.allowed.borrow().contains(&item.id),
        ASK_ONCE_REMEMBERED => {
            target_account(ui).is_some_and(|a| Allowed::Browser.load(&a).contains(&item.id))
        }
        _ => {
            state.grants.borrow().covers(client.app.as_ref(), &item.id)
                || matches!(&*state.just_allowed.borrow(), Some((id, at)) if *id == item.id && recent(at))
        }
    };
    if allowed {
        return then(reply);
    }
    if state.asking.replace(true) {
        return reply.error("busy", "Vord is already asking about a login.");
    }
    let asking = Asking(Rc::downgrade(ui));
    let suffix = match ask {
        ASK_ONCE_UNTIL_LOCKED => " Vord won't ask again for this login until the vault locks.",
        ASK_ONCE_REMEMBERED => " Vord will remember this login and won't ask again.",
        _ => "",
    };
    let question = Question {
        prompt: "Use login?".into(),
        reason: format!("{why}.{suffix}"),
        action: None,
        keep: offer_to_last(client, &format!("“{}”", item.name)),
    };
    let weak = Rc::downgrade(ui);
    let (id, client) = (item.id.clone(), client.clone());
    let since = Instant::now();
    let allow = Box::new(move |keep| {
        drop(asking);
        // The extension has given up on an answer this late.
        let Some(ui) = weak.upgrade().filter(|_| since.elapsed() < WAIT) else {
            return;
        };
        record(&ui, &client, id, keep);
        then(reply);
    });
    super::agent::confirm(ui, target_account(ui), askpass(), question, allow);
}

/// Run `then`, after the master password for an item that asks for it.
fn guarded(ui: &Rc<Ui>, item: &Item, why: String, then: impl FnOnce() + 'static) {
    let passed = ui
        .browser
        .reprompt_passed
        .borrow()
        .as_ref()
        .is_some_and(|(id, at)| *id == item.id && at.elapsed() < REPROMPT);
    if !item.reprompt || passed {
        return then();
    }
    let Some(account) = target_account(ui) else {
        return;
    };
    let weak = Rc::downgrade(ui);
    let epoch = ui.browser.epoch.get();
    let id = item.id.clone();
    let allow = Box::new(move || {
        // Locked while it asked: `then` drops, a refusal.
        if let Some(ui) = weak.upgrade().filter(|ui| ui.browser.epoch.get() == epoch) {
            ui.browser
                .reprompt_passed
                .replace(Some((id, Instant::now())));
            then();
        }
    });
    match askpass() {
        Some(program) => super::agent::ask_reprompt(ui, program, account, why, allow, None),
        None => super::agent::reprompt_in_window(ui, account, &item.name, allow),
    }
}

// ---- saving ----------------------------------------------------------------

/// What saving a typed login would do.
#[derive(Debug, PartialEq)]
enum Plan<'a> {
    /// The vault has it already, or there's nothing to save.
    Nothing,
    Add,
    Update(&'a str),
}

fn plan<'a>(vault: &'a Vault, page: &url::Url, username: &str, password: &str) -> Plan<'a> {
    if password.is_empty() {
        return Plan::Nothing;
    }
    let here: Vec<(&Item, &crate::vault::Login)> = vault
        .items
        .iter()
        .filter(|i| matching::fit(i, page, &vault.equivalent_domains) != Fit::No)
        .filter_map(|i| Some((i, i.login.as_ref()?)))
        .collect();
    let same_user: Vec<_> = here
        .iter()
        .filter(|(_, l)| {
            username.is_empty()
                || l.username
                    .as_deref()
                    .unwrap_or("")
                    .eq_ignore_ascii_case(username)
        })
        .collect();
    if same_user
        .iter()
        .any(|(_, l)| l.password.as_ref().is_some_and(|p| p.as_str() == password))
    {
        return Plan::Nothing;
    }
    match same_user[..] {
        // A change-password form often doesn't say for whom; guess only when
        // there's one it can be.
        [(item, _)] if item.edit && !item.damaged => Plan::Update(&item.id),
        [_] => Plan::Nothing,
        [] => Plan::Add,
        _ if username.is_empty() => Plan::Nothing,
        // Several with the same name: the likeliest is the first.
        [(first, _), ..] if first.edit && !first.damaged => Plan::Update(&first.id),
        _ => Plan::Nothing,
    }
}

/// A login was typed into a page: is it worth offering to save?
fn check(vault: &Vault, message: &Message, reply: Reply) {
    let typed = (
        message.username.as_deref().unwrap_or(""),
        message.password.as_deref().unwrap_or(""),
    );
    let plan = page(message).map_or(Plan::Nothing, |page| plan(vault, &page, typed.0, typed.1));
    match plan {
        Plan::Nothing => reply.ok(&json!({ "action": "none" })),
        Plan::Add => reply.ok(&json!({ "action": "add" })),
        Plan::Update(id) => {
            let name = vault.item(id).map_or("", |i| i.name.as_str());
            reply.ok(&json!({ "action": "update", "name": name }));
        }
    }
}

/// Save a typed login: what [`plan`] says now, whatever was offered before.
fn save(ui: &Rc<Ui>, client: &Client, vault: &Rc<Vault>, message: &Message, reply: Reply) {
    let Some(page) = page(message) else {
        return reply.error("missing", "There's no website to save this for.");
    };
    let username = zeroize::Zeroizing::new(message.username.clone().unwrap_or_default());
    let password = zeroize::Zeroizing::new(message.password.clone().unwrap_or_default());
    let item = match plan(vault, &page, &username, &password) {
        Plan::Nothing => return reply.ok(&json!({ "saved": false })),
        Plan::Add => None,
        Plan::Update(id) => vault.item(id).cloned(),
    };
    let weak = Rc::downgrade(ui);
    let saving = vault.clone();
    let id = item.as_ref().map(|i| i.id.clone());
    let go = move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.arm_lock_timer();
        let body = ui.browser.open.borrow().as_ref().map(|open| {
            save_body(
                &open.keys,
                &saving,
                id.as_deref(),
                &page,
                &username,
                &password,
            )
        });
        match body {
            Some(Ok(body)) => send_save(&ui, id, body, reply),
            Some(Err(why)) => reply.error("save", &why),
            None => reply.error("locked", "Vord is locked."),
        }
    };
    match item {
        Some(item) => {
            let why = format!(
                "{} wants to change the password of the protected login “{}”",
                client.browser, item.name
            );
            guarded(ui, &item, why, go);
        }
        None => go(),
    }
}

/// The encrypted request that adds a login, or changes `id`'s password.
fn save_body(
    keys: &Keys,
    vault: &Vault,
    id: Option<&str>,
    page: &url::Url,
    username: &str,
    password: &str,
) -> Result<serde_json::Value, String> {
    let now = session::now_iso();
    let saver = edit::Saver {
        user_id: vault.user_id.as_deref(),
        now: &now,
    };
    let set = |draft: &mut edit::Draft, field: &str, value: &str| {
        if let Some(i) = edit::position(Kind::Login, field) {
            draft.values[i] = value.to_string().into();
        }
    };
    let Some(id) = id else {
        let mut draft = edit::Draft::new(Kind::Login);
        draft.name = page.host_str().unwrap_or("Login").to_string().into();
        draft.uris.push(edit::Uri {
            uri: matching::origin(page).into(),
            origin: None,
        });
        set(&mut draft, "username", username);
        set(&mut draft, "password", password);
        return Ok(edit::request(&draft, None, &keys.user, &saver));
    };
    let failed = |error| {
        log::warn!("cannot save item {id}: {error}");
        "This item can't be saved: part of it won't open.".to_string()
    };
    let raw = vault
        .raw(id)
        .ok_or("That login is no longer in the vault.")?;
    let key = edit::item_key(raw, keys).map_err(failed)?;
    let original = edit::Draft::open(raw, &key).map_err(failed)?;
    let mut draft = original.clone();
    set(&mut draft, "password", password);
    let base = edit::Base {
        raw,
        original: &original,
    };
    Ok(edit::request(&draft, Some(base), &key, &saver))
}

fn send_save(ui: &Rc<Ui>, id: Option<String>, body: serde_json::Value, reply: Reply) {
    let (Some(account), Some(user_key)) = (target_account(ui), user_key(ui)) else {
        return;
    };
    let updated = id.is_some();
    let change = session::Change::SaveItem {
        id,
        body,
        collections: Vec::new(),
        move_collections: false,
    };
    let epoch = ui.browser.epoch.get();
    let ui = ui.clone();
    glib::spawn_future_local(async move {
        let result = gio::spawn_blocking(move || {
            let (account, sync, _) = session::change(account, change)?;
            let unlocked = session::open_sync(&account, user_key, &sync);
            Ok::<_, session::Error>((account, unlocked))
        })
        .await
        .unwrap_or_else(|_| Err(session::Error::Other("Saving crashed.".into())));
        let (account, unlocked) = match result {
            Ok(saved) => saved,
            Err(error) => {
                log::warn!("browser: a save failed: {error}");
                return reply.error("save", &error.to_string());
            }
        };
        let active = ui.account.borrow().as_ref().map(Account::id) == Some(account.id());
        if active {
            ui.account.replace(Some(account.clone()));
        }
        if ui.browser.epoch.get() == epoch {
            let vault = Rc::new(unlocked.vault);
            if shown(&ui, &account) {
                if let Some(session) = ui.session.borrow_mut().as_mut() {
                    session.keys = unlocked.keys;
                }
                ui.vault.show_vault(&ui, vault, false);
            } else {
                offer(&ui, &account, &unlocked.keys, &vault);
            }
        }
        reply.ok(&json!({ "saved": true, "updated": updated }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> (Keys, Vault) {
        let user = SymmetricKey::from_bytes(&[7; 64]).unwrap();
        let login = |id: &str, name: &str, password: &str, uri: &str, edit: bool| {
            json!({
                "id": id, "type": 1, "edit": edit, "name": user.encrypt_text(id),
                "login": {
                    "username": user.encrypt_text(name),
                    "password": user.encrypt_text(password),
                    "uris": [{ "uri": user.encrypt_text(uri), "match": null }],
                    "fido2Credentials": [{ "keep": "me" }],
                },
            })
        };
        let sync = json!({
            "profile": { "id": "me" },
            "ciphers": [
                login("gh", "Octocat", "old", "https://github.com", true),
                login("bc-1", "a@x.com", "one", "https://basecamp.com", true),
                login("bc-2", "b@x.com", "two", "https://basecamp.com", true),
                login("ro", "team", "theirs", "https://shared.com", false),
            ],
        });
        let keys = Keys::new(user, &sync, None);
        let vault = Vault::open(&sync, &keys);
        (keys, vault)
    }

    #[test]
    fn what_a_typed_login_would_do() {
        let (_, vault) = vault();
        let planned = |address: &str, username: &str, password: &str| {
            plan(
                &vault,
                &matching::page(address).unwrap(),
                username,
                password,
            )
        };
        let github = "https://github.com/session";
        assert_eq!(planned(github, "octocat", "old"), Plan::Nothing);
        assert_eq!(planned(github, "octocat", "new"), Plan::Update("gh"));
        assert_eq!(planned(github, "", "new"), Plan::Update("gh"));
        assert_eq!(planned(github, "someone", "new"), Plan::Add);
        assert_eq!(planned(github, "octocat", ""), Plan::Nothing);
        assert_eq!(planned("https://new.com", "me", "x"), Plan::Add);
        // Which of two it is for isn't said, so nothing is overwritten.
        assert_eq!(planned("https://basecamp.com", "", "x"), Plan::Nothing);
        assert_eq!(
            planned("https://basecamp.com", "b@x.com", "x"),
            Plan::Update("bc-2")
        );
        assert_eq!(planned("https://shared.com", "team", "x"), Plan::Nothing);
    }

    #[test]
    fn an_update_changes_only_the_password() {
        let (keys, vault) = vault();
        let page = matching::page("https://github.com/x").unwrap();
        let body = save_body(&keys, &vault, Some("gh"), &page, "ignored", "new").unwrap();
        let raw = vault.raw("gh").unwrap();
        assert_eq!(body["name"], raw["name"]);
        assert_eq!(body["login"]["username"], raw["login"]["username"]);
        assert_eq!(body["login"]["uris"], raw["login"]["uris"]);
        assert_eq!(
            body["login"]["fido2Credentials"],
            raw["login"]["fido2Credentials"]
        );
        assert_ne!(body["login"]["password"], raw["login"]["password"]);
        assert_eq!(body["passwordHistory"].as_array().unwrap().len(), 1);

        let body = save_body(&keys, &vault, None, &page, "me", "pw").unwrap();
        let open = |v: &serde_json::Value| {
            let text = v.as_str().unwrap();
            text.parse::<crate::crypto::EncString>()
                .unwrap()
                .decrypt_text(&keys.user)
                .unwrap()
        };
        assert_eq!(open(&body["name"]), "github.com");
        assert_eq!(open(&body["login"]["uris"][0]["uri"]), "https://github.com");
        assert_eq!(open(&body["login"]["password"]), "pw");
    }
}
