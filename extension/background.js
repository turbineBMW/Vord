// The extension's hub. It talks to Vord (through the `vord` native host),
// to the popup, and to page.js in the tabs.
//
// Nothing from the vault is kept here. A login is asked for when the user
// picks it, passed into the page, and gone. While Vord is locked there is
// nothing to ask. The one secret held is what the user themselves typed into
// a page, between sending the form and answering "Save this login?".
"use strict";

const HOST = "io.github.turbinebmw.vord";
// Longer than Vord waits for its own dialogs, so its answer comes first.
const TIMEOUT = 130_000;
// How long a typed login waits for the answer to the save bar.
const OFFER_FOR = 120_000;

let port = null;
let nextId = 1;
const waiting = new Map(); // request id -> { resolve, reject, timer }
let state = "off"; // off | no-account | locked | unlocked

const typed = new Map(); // tab id -> { url, username, password, at, shown }
const usernames = new Map(); // tab id -> { username, site, at }, for two-page logins

class VordError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

// ---- Vord ------------------------------------------------------------------

function connect() {
  if (port) return port;
  const opened = chrome.runtime.connectNative(HOST);
  port = opened;
  opened.onMessage.addListener((message) => {
    if (message.event === "state") return setState(message.state);
    const request = waiting.get(message.id);
    if (!request) return;
    waiting.delete(message.id);
    clearTimeout(request.timer);
    if (message.error) {
      if (message.error === "off" || message.error === "locked") setState(message.error);
      request.reject(new VordError(message.error, message.message));
    } else {
      if (message.state) setState(message.state);
      request.resolve(message);
    }
  });
  opened.onDisconnect.addListener(() => {
    const missing = /not found|forbidden/i.test(chrome.runtime.lastError?.message ?? "");
    if (port === opened) port = null;
    setState("off");
    rejectAll(
      missing
        ? "Turn on the browser extension in Vord's Preferences, then try again."
        : "Lost the connection to Vord.",
    );
  });
  return opened;
}

function rejectAll(why) {
  for (const { reject, timer } of waiting.values()) {
    clearTimeout(timer);
    reject(new VordError("off", why));
  }
  waiting.clear();
}

function ask(type, fields = {}) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    const timer = setTimeout(() => {
      waiting.delete(id);
      reject(new VordError("timeout", "Vord didn't answer."));
    }, TIMEOUT);
    waiting.set(id, { resolve, reject, timer });
    connect().postMessage({ id, type, ...fields });
  });
}

function setState(next) {
  if (next === state) return;
  state = next;
  if (state === "off") rejectAll("Vord was closed.");
  if (state !== "unlocked") {
    // Locking forgets what was typed too, and takes down the save bars.
    for (const [tabId, offer] of typed) if (offer.shown) hideBar(tabId);
    typed.clear();
    usernames.clear();
  }
  refreshBadges();
}

// ---- the toolbar button ------------------------------------------------------

async function refreshBadges() {
  await chrome.action.setTitle({ title: state === "unlocked" ? "Vord" : `Vord (${state === "locked" ? "locked" : "not connected"})` });
  for (const tab of await chrome.tabs.query({ active: true })) await refreshBadge(tab);
}

/** How many logins the tab's site has. */
async function refreshBadge(tab) {
  let text = "";
  // Vord may have started since: ask, and hear its state.
  if (state === "off" && port) ask("status").catch(() => {});
  if (state === "unlocked" && isWeb(tab.url)) {
    try {
      const { items } = await ask("logins", { url: tab.url });
      if (items.length) text = String(items.length);
    } catch {
      // Locked meanwhile: no badge.
    }
  }
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: "#5b6078" });
    await chrome.action.setBadgeTextColor({ tabId: tab.id, color: "#ffffff" });
    await chrome.action.setBadgeText({ tabId: tab.id, text });
  } catch {
    // The tab was closed.
  }
}

/** Say what went wrong where a shortcut has no other place to: on the button. */
async function complain(tabId, error) {
  if (error.code === "cancelled") return;
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#c01c28" });
    await chrome.action.setBadgeText({ tabId, text: "!" });
    await chrome.action.setTitle({ tabId, title: `Vord: ${error.message}` });
  } catch {
    // The tab was closed.
  }
}

const isWeb = (url) => /^https?:\/\//.test(url ?? "");

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (tab) refreshBadge(tab);
});
chrome.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.status !== "complete") return;
  if (tab.active) refreshBadge(tab);
  offerToSave(tabId);
});
chrome.tabs.onRemoved.addListener((tabId) => {
  typed.delete(tabId);
  usernames.delete(tabId);
});

// ---- filling -----------------------------------------------------------------

/** Run a function of page.js (loading it into tabs older than the extension). */
async function inFrames(tabId, target, func, args = []) {
  const where = { tabId, ...target };
  await chrome.scripting.executeScript({ target: where, files: ["page.js"] });
  return chrome.scripting.executeScript({ target: where, func, args });
}

/** What each frame of the tab could take, the ones with a password first. */
async function fillableFrames(tab) {
  const found = await inFrames(tab.id, { allFrames: true }, () => globalThis.vordPage.survey());
  return found
    .filter(({ result }) => result && isWeb(result.url) && (result.password || result.username || result.code))
    .map(({ documentId, frameId, result }) => ({ documentId, top: frameId === 0, ...result }))
    .sort((a, b) => b.password - a.password || b.top - a.top);
}

/**
 * Fill a login into the tab. Vord checks it against the tab's address and
 * against that of every frame it goes into, so an embedded page of another
 * site gets nothing. Returns whether anything was filled.
 */
async function fill(tab, item) {
  const login = await ask("fill", { item, url: tab.url });
  const frames = await fillableFrames(tab);
  let filled = false;
  let code = false;
  for (const frame of frames) {
    if (!frame.top) {
      try {
        await ask("fill", { item, url: frame.url });
      } catch {
        continue;
      }
    }
    // By document, not by frame: one that navigated meanwhile isn't filled.
    const done = await inFrames(
      tab.id,
      { documentIds: [frame.documentId] },
      (login) => globalThis.vordPage.fill(login),
      [{ username: login.username, password: login.password, totp: login.totp }],
    ).catch(() => []);
    const result = done[0]?.result;
    filled ||= Boolean(result?.filled);
    code ||= Boolean(result?.code);
  }
  // The code is usually asked for on the next page; have it ready to paste.
  const copied =
    filled && !code && login.totp
      ? await ask("copy", { item, field: "totp" }).then(() => true, () => false)
      : false;
  return { filled, copied };
}

async function fillByShortcut(tab) {
  if (!isWeb(tab?.url)) return;
  try {
    const status = await ask("status");
    if (status.state !== "unlocked") await ask("unlock", { url: tab.url });
    // It may have taken a while, and the tab may be elsewhere now.
    tab = await chrome.tabs.get(tab.id);
    const { items, last } = await ask("logins", { url: tab.url });
    // One login, or the one used here last; otherwise the user picks.
    if (items.length === 1 || (last && items[0]?.id === last)) {
      const { filled } = await fill(tab, items[0].id);
      if (!filled) throw new VordError("nothing", "There's nothing to fill on this page.");
      refreshBadge(tab);
    } else {
      await chrome.action.openPopup();
    }
  } catch (error) {
    complain(tab.id, error);
  }
}

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== "fill") return;
  fillByShortcut(tab ?? (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0]);
});

// ---- saving ------------------------------------------------------------------

/** After a form was sent: offer to save what was typed, if Vord lacks it. */
async function offerToSave(tabId) {
  const offer = typed.get(tabId);
  if (!offer) return;
  if (Date.now() - offer.at > OFFER_FOR) return void typed.delete(tabId);
  try {
    const { url, username, password } = offer;
    offer.plan ??= await ask("check", { url, username, password });
    if (typed.get(tabId) !== offer) return;
    if (offer.plan.action === "none") return void typed.delete(tabId);
    const { never = [] } = await chrome.storage.local.get("never");
    if (never.includes(new URL(url).hostname)) return void typed.delete(tabId);
    offer.shown = true;
    await inFrames(tabId, { frameIds: [0] }, (offer) => globalThis.vordPage.showBar(offer), [
      { action: offer.plan.action, name: offer.plan.name ?? "", site: new URL(url).hostname, username },
    ]);
  } catch {
    // Locked, or a page scripts can't touch (the next one may be fine).
  }
}

function hideBar(tabId) {
  inFrames(tabId, { frameIds: [0] }, () => globalThis.vordPage.hideBar()).catch(() => {});
}

/**
 * Messages from page.js. A page's process could forge any of these, so none
 * of them gets anything from the vault back, and what's saved is what was
 * offered, for the address the browser says the message came from.
 */
async function fromPage(message, sender) {
  const tabId = sender.tab.id;
  const url = sender.url;
  if (!isWeb(url)) return;
  switch (message.type) {
    case "username":
      usernames.set(tabId, { username: String(message.username), host: new URL(url).hostname, at: Date.now() });
      return;
    case "typed": {
      if (state !== "unlocked") return;
      const earlier = usernames.get(tabId);
      let username = String(message.username ?? "");
      if (!username && earlier && earlier.host === new URL(url).hostname && Date.now() - earlier.at < OFFER_FOR) {
        username = earlier.username;
      }
      const offer = { url, username, password: String(message.password), at: Date.now(), shown: false };
      typed.set(tabId, offer);
      setTimeout(() => typed.get(tabId) === offer && !offer.shown && typed.delete(tabId), OFFER_FOR);
      // Most logins load a page next, which offers (see onUpdated). One that
      // stays on its page is offered after a moment.
      setTimeout(() => typed.get(tabId) === offer && !offer.shown && offerToSave(tabId), 2500);
      return;
    }
    case "save": {
      const offer = typed.get(tabId);
      if (!offer?.shown || sender.frameId !== 0) return { error: "This offer has expired." };
      try {
        const { url, username, password } = offer;
        await ask("save", { url, username, password });
        typed.delete(tabId);
        refreshBadge(sender.tab);
        return { ok: true };
      } catch (error) {
        return { error: error.message };
      }
    }
    case "never": {
      const offer = typed.get(tabId);
      if (!offer?.shown) return;
      typed.delete(tabId);
      const { never = [] } = await chrome.storage.local.get("never");
      const host = new URL(offer.url).hostname;
      await chrome.storage.local.set({ never: [...new Set([...never, host])] });
      return;
    }
    case "dismiss":
      typed.delete(tabId);
      return;
  }
}

// ---- the popup ---------------------------------------------------------------

const POPUP_ASKS = new Set(["status", "unlock", "lock", "show", "open", "logins", "search", "copy", "generate"]);

async function fromPopup(message) {
  if (POPUP_ASKS.has(message.type)) {
    const { type, url, query, item, field } = message;
    return ask(type, { url, query, item, field });
  }
  const tab = await chrome.tabs.get(message.tabId);
  if (message.type === "fill") return fill(tab, message.item);
  if (message.type === "fill-new") {
    const frames = await inFrames(
      tab.id,
      { frameIds: [0] },
      (password) => globalThis.vordPage.fillNew(password),
      [message.password],
    );
    return { filled: Boolean(frames[0]?.result) };
  }
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id) return;
  const ours = sender.url?.startsWith(chrome.runtime.getURL(""));
  const answer = ours ? fromPopup(message) : sender.tab ? fromPage(message, sender) : null;
  if (!answer) return;
  answer.then(
    (result) => respond(result ?? {}),
    (error) => respond({ error: error.code ?? "failed", message: error.message }),
  );
  return true;
});

// Connect at once: the open port keeps this worker alive, so Vord's lock is
// heard the moment it happens.
ask("status").catch(() => {});
// Having a listener here makes the browser start this worker with itself.
chrome.runtime.onStartup.addListener(() => {});
