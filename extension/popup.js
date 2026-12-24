// The toolbar popup: unlock, this site's logins, search, copy. It asks the
// background, which asks Vord; it never sees a password, except one just
// generated.
"use strict";

const $ = (id) => document.getElementById(id);
let tab = null;

async function ask(type, fields = {}) {
  const answer = await chrome.runtime.sendMessage({ type, ...fields });
  if (answer?.error) throw Object.assign(new Error(answer.message), { code: answer.error });
  return answer;
}

function make(tag, className, text = "") {
  const element = document.createElement(tag);
  element.className = className;
  element.textContent = text;
  return element;
}

function note(text, error = false) {
  $("note").textContent = text;
  $("note").classList.toggle("error", error);
  $("note").hidden = !text;
}

const fail = (error) => (error.code === "locked" || error.code === "off" ? start() : note(error.message, error.code !== "cancelled"));

function message(title, text, action, run) {
  $("bar").hidden = $("foot").hidden = true;
  const box = make("div", "message");
  const button = make("button", "main", action);
  button.addEventListener("click", async () => {
    button.disabled = true;
    note("");
    try {
      await run();
    } catch (error) {
      button.disabled = false;
      note(error.message, error.code !== "cancelled");
    }
  });
  box.append(make("h1", "", title), make("p", "", text), button);
  $("main").replaceChildren(box);
  button.focus();
}

function row(item, here) {
  const line = make("div", "row");
  const pick = make("button", "pick");
  pick.title = here ? "Fill" : "Copy the password";
  const text = make("div", "text");
  text.append(make("div", "name", item.name), make("div", "user", item.username || item.site || "No username"));
  pick.append(make("div", "letter", (item.name.trim()[0] ?? "?").toUpperCase()), text);
  // A login of another site is only copied: filling it here would hand it
  // to the wrong page, and Vord would refuse.
  pick.addEventListener("click", () => (here ? fill(item) : copy(item, "password", "Password")));
  line.append(pick);
  const fields = [["username", "User", "Username", item.username], ["password", "Pass", "Password", true], ["totp", "Code", "Code", item.totp]];
  for (const [field, label, what, there] of fields) {
    if (!there) continue;
    const button = make("button", "copy", label);
    button.title = `Copy the ${what.toLowerCase()}`;
    button.addEventListener("click", () => copy(item, field, what));
    line.append(button);
  }
  return line;
}

async function fill(item) {
  try {
    const { filled, copied } = await ask("fill", { tabId: tab.id, item: item.id });
    if (!filled) return note("There's nothing to fill on this page. Copy it instead.");
    if (!copied) return window.close();
    note("Filled. The verification code is on the clipboard.");
    setTimeout(() => window.close(), 1500);
  } catch (error) {
    fail(error);
  }
}

async function copy(item, field, what) {
  try {
    const { clears } = await ask("copy", { item: item.id, field });
    note(clears ? `${what} copied. It's cleared in ${clears} seconds.` : `${what} copied.`);
  } catch (error) {
    fail(error);
  }
}

let shown = 0;

/** This site's logins, or a search's results. */
async function list() {
  const turn = ++shown;
  const query = $("search").value.trim();
  try {
    const site = await ask("logins", { url: tab?.url ?? "" });
    const here = new Set(site.items.map((i) => i.id));
    const items = query ? (await ask("search", { query })).items : site.items;
    if (turn !== shown) return;
    note("");
    if (items.length) $("main").replaceChildren(...items.map((item) => row(item, here.has(item.id))));
    else $("main").replaceChildren(Object.assign(make("div", "message"), { textContent: query ? "No logins found." : "No logins for this site. Search to find one." }));
  } catch (error) {
    fail(error);
  }
}

async function start() {
  note("");
  let status;
  try {
    status = await ask("status");
  } catch (error) {
    return message("Not Connected", error.message, "Open Vord", async () => {
      await ask("open");
      // Give it a moment to start listening.
      for (let i = 0; i < 20; i++) {
        await new Promise((done) => setTimeout(done, 250));
        if (await ask("status").catch(() => null)) return start();
      }
      throw new Error("Vord is open. Turn on the browser extension in its Preferences.");
    });
  }
  for (const [name, value] of Object.entries(status.colors ?? {})) {
    document.documentElement.style.setProperty(name, value);
  }
  if (status.state === "no-account") {
    return message("No Account", "Log in to Vord first.", "Open Vord", () => ask("show"));
  }
  if (status.state !== "unlocked") {
    return message("Vord Is Locked", status.account, "Unlock", async () => {
      // Unlocking for this page allows one of its logins too.
      await ask("unlock", { url: tab?.url ?? "" });
      await start();
    });
  }
  $("bar").hidden = $("foot").hidden = false;
  $("search").focus();
  await list();
}

$("search").addEventListener("input", list);
$("lock").addEventListener("click", () => ask("lock").then(start, fail));
$("show").addEventListener("click", () => ask("show").then(() => window.close(), fail));
$("generate").addEventListener("click", async () => {
  try {
    const { password } = await ask("generate");
    const { filled } = await ask("fill-new", { tabId: tab.id, password }).catch(() => ({ filled: false }));
    // Selectable, for a page Vord couldn't fill.
    note(`${filled ? "Filled in" : "Made"}: ${password}`);
  } catch (error) {
    fail(error);
  }
});
document.addEventListener("keydown", (event) => {
  const picks = [...document.querySelectorAll(".pick")];
  if (!picks.length) return;
  const at = picks.indexOf(document.activeElement);
  if (event.key === "Enter" && document.activeElement === $("search")) picks[0].click();
  else if (event.key === "ArrowDown") picks[Math.min(at + 1, picks.length - 1)].focus();
  else if (event.key === "ArrowUp") (at > 0 ? picks[at - 1] : $("search")).focus();
  else return;
  event.preventDefault();
});

chrome.tabs.query({ active: true, currentWindow: true }).then(([active]) => {
  tab = active;
  start();
});
