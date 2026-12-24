// Runs in every page's frames (in Chrome's isolated world, out of the page's
// reach): finds login fields, fills them when the background says so, and
// reports what was typed when a form is sent.
"use strict";

globalThis.vordPage ??= (() => {
  const TEXT = new Set(["text", "email", "tel", "url", "number", ""]);
  const USER = /user|e-?mail|login|account|identifier|phone|customer|member/i;
  const CODE = /otp|totp|2fa|mfa|two.?factor|one.?time|(verification|security|auth\w*).?code/i;

  // ---- finding fields ----

  /** Every input, those in shadow roots too, in document order. */
  function inputs(root = document, found = []) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    for (let node = walker.currentNode; node; node = walker.nextNode()) {
      if (node.localName === "input") found.push(node);
      if (node.nodeType !== Node.ELEMENT_NODE) continue;
      const shadow = node.localName.includes("-") || node.shadowRoot ? shadowOf(node) : null;
      if (shadow) inputs(shadow, found);
    }
    return found;
  }

  function shadowOf(element) {
    try {
      return chrome.dom.openOrClosedShadowRoot(element);
    } catch {
      return element.shadowRoot;
    }
  }

  function usable(input) {
    if (input.disabled || input.readOnly) return false;
    const box = input.getBoundingClientRect();
    if (box.width < 8 || box.height < 8) return false;
    return input.checkVisibility({ opacityProperty: true, visibilityProperty: true });
  }

  const hint = (input) => (input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  const naming = (input) =>
    [input.name, input.id, input.placeholder, input.getAttribute("aria-label")].filter(Boolean).join(" ");
  const isText = (input) => TEXT.has((input.getAttribute("type") ?? "").toLowerCase());
  const isCode = (input) =>
    hint(input).includes("one-time-code") ||
    ((isText(input) || input.type === "password") && !hint(input).includes("current-password") && CODE.test(naming(input)));

  /** The username beside a password: the last text field before it. */
  function usernameFor(password, all) {
    const before = all
      .slice(0, all.indexOf(password))
      .filter((i) => isText(i) && !isCode(i) && i.form === password.form && i.type !== "number");
    return before.findLast((i) => hint(i).includes("username")) ?? before.findLast((i) => USER.test(naming(i)) || i.type === "email") ?? before.at(-1);
  }

  /** This frame's login fields. */
  function fields() {
    const all = inputs().filter(usable);
    const codes = all.filter(isCode);
    const passwords = all.filter((i) => i.type === "password" && !isCode(i));
    // A sign-up or change-password form's new password isn't one to fill.
    const password =
      passwords.find((i) => hint(i).includes("current-password")) ??
      passwords.find((i) => !hint(i).includes("new-password")) ??
      null;
    const username = password
      ? usernameFor(password, all)
      : passwords.length
        ? null
        : all.find((i) => isText(i) && !isCode(i) && hint(i).some((h) => h === "username" || h === "webauthn")) ??
          all.find((i) => isText(i) && !isCode(i) && i.type !== "number" && (i.type === "email" || USER.test(`${i.name} ${i.id}`)) && !/search|newsletter|subscribe/i.test(naming(i) + (i.form?.action ?? "")));
    return { all, codes, passwords, password, username: username ?? null };
  }

  function survey() {
    const { password, username, codes } = fields();
    return { url: location.href, password: Boolean(password), username: Boolean(username), code: codes.length > 0 };
  }

  // ---- filling ----

  /** Put text in a field so that the page's own scripts notice. */
  function put(input, text) {
    input.focus();
    input.value = text;
    for (const type of ["input", "change"]) input.dispatchEvent(new Event(type, { bubbles: true, composed: true }));
  }

  function fill({ username, password, totp }) {
    const found = fields();
    let filled = false;
    if (found.username && username) {
      put(found.username, username);
      filled = true;
    }
    if (found.password && password) {
      put(found.password, password);
      filled = true;
    }
    let code = false;
    if (totp && found.codes.length) {
      const boxes = found.codes.filter((i) => i.maxLength === 1);
      if (boxes.length >= totp.length) [...totp].forEach((digit, i) => put(boxes[i], digit));
      else put(found.codes[0], totp);
      code = filled = true;
    }
    return { filled, code };
  }

  /** A generated password: into the new password and its confirmation. */
  function fillNew(password) {
    const { passwords } = fields();
    const fresh = passwords.filter((i) => hint(i).includes("new-password"));
    const rest = passwords.filter((i) => !hint(i).includes("current-password"));
    // Unlabelled: three are old, new, confirm; two or one are all new.
    const targets = fresh.length ? fresh : rest.length === 3 ? rest.slice(1) : rest;
    for (const input of targets) put(input, password);
    return targets.length > 0;
  }

  // ---- noticing what was typed ----

  let reported = "";

  function report() {
    const all = inputs();
    const passwords = all.filter((i) => i.type === "password" && i.value && !isCode(i));
    if (!passwords.length) {
      // The first page of a two-page login.
      const user = all.find((i) => usable(i) && isText(i) && i.value && (hint(i).includes("username") || i.type === "email" || USER.test(`${i.name} ${i.id}`)));
      if (user) send({ type: "username", username: user.value });
      return;
    }
    // With several, the last is the new one (or its confirmation).
    const password = passwords.find((i) => hint(i).includes("new-password")) ?? passwords.at(-1);
    const user = usernameFor(passwords[0], all);
    const login = { type: "typed", username: user?.value ?? "", password: password.value };
    const key = JSON.stringify(login);
    // A click and the submit it causes are one.
    if (key === reported) return;
    reported = key;
    setTimeout(() => (reported = ""), 1000);
    send(login);
  }

  function send(message) {
    // Throws once the extension was reloaded and this copy is orphaned.
    try {
      return chrome.runtime.sendMessage(message).catch(() => undefined);
    } catch {
      return Promise.resolve(undefined);
    }
  }

  // Only what the user does counts, not what a page's script pretends.
  addEventListener("submit", (event) => event.isTrusted && report(), true);
  addEventListener(
    "click",
    (event) => {
      const button = event.isTrusted && event.composedPath().find((n) => n.matches?.("button, input[type=submit], input[type=image], [role=button]"));
      if (button) report();
    },
    true,
  );
  addEventListener("keydown", (event) => event.isTrusted && event.key === "Enter" && event.composedPath()[0]?.localName === "input" && report(), true);

  // ---- the save bar ----

  let bar = null;

  function hideBar() {
    bar?.remove();
    bar = null;
  }

  function showBar({ action, name, site, username }) {
    hideBar();
    bar = document.createElement("div");
    // In a closed root, so the page can neither style nor read it.
    const root = bar.attachShadow({ mode: "closed" });
    const make = (tag, className, text = "") => {
      const element = document.createElement(tag);
      element.className = className;
      element.textContent = text;
      return element;
    };
    const style = make("style", "", `
      :host { all: initial !important; position: fixed !important; top: 12px !important; right: 12px !important; z-index: 2147483647 !important; }
      .bar { font: 14px/1.4 system-ui, sans-serif; color: #eee; background: #242428; border: 1px solid #ffffff26;
        border-radius: 12px; padding: 14px; width: 320px; box-shadow: 0 8px 32px #0008; }
      .title { font-weight: 600; } .detail { opacity: .75; margin: 2px 0 12px; overflow-wrap: anywhere; }
      .buttons { display: flex; gap: 8px; justify-content: flex-end; }
      button { font: inherit; color: inherit; background: #ffffff1a; border: 0; border-radius: 8px; padding: 6px 12px; cursor: pointer; }
      button:hover { background: #ffffff2e; } button:disabled { opacity: .5; }
      .save { background: #3584e4; color: #fff; } .save:hover { background: #4a92ea; }
      @media (prefers-color-scheme: light) { .bar { color: #222; background: #fff; border-color: #0002; }
        button:not(.save) { background: #0001; } button:not(.save):hover { background: #0002; } }
    `);
    const box = make("div", "bar");
    box.setAttribute("role", "dialog");
    const title = make("div", "title", action === "update" ? `Update the password for “${name}”?` : "Save this login in Vord?");
    const detail = make("div", "detail", [username, site].filter(Boolean).join(" on "));
    const buttons = make("div", "buttons");
    const never = make("button", "", "Never here");
    const dismiss = make("button", "", "Not now");
    const save = make("button", "save", action === "update" ? "Update" : "Save");
    const click = (button, run) => button.addEventListener("click", (event) => event.isTrusted && run());
    click(never, () => (send({ type: "never" }), hideBar()));
    click(dismiss, () => (send({ type: "dismiss" }), hideBar()));
    click(save, async () => {
      for (const button of [never, dismiss, save]) button.disabled = true;
      const answer = await send({ type: "save" });
      if (answer?.ok) {
        title.textContent = "Saved in Vord";
        buttons.remove();
        setTimeout(hideBar, 1500);
      } else {
        title.textContent = "Not saved";
        detail.textContent = answer?.error ?? "Vord didn't answer.";
        dismiss.disabled = save.disabled = false;
      }
    });
    buttons.append(never, dismiss, save);
    box.append(title, detail, buttons);
    root.append(style, box);
    document.documentElement.append(bar);
  }

  return { survey, fill, fillNew, showBar, hideBar };
})();
