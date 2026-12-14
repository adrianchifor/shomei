import {
  forgetKey, notEnrolled, post, prepareApproval, rememberKey, signApproval, supportsWebAuthn,
} from "/_shomei/webauthn.js";

const notice = document.querySelector("#status");
// The page asks who signs in only where the browser cannot be offered every
// key, so the form is built here and other browsers never see it.
const who = document.createElement("form");
const name = document.createElement("input");
const other = document.createElement("button");
const query = new URLSearchParams(location.search);
const app = query.get("app");
const next = query.get("next") || "/";
const state = query.get("state");
let busy = false;
// Closes the YubiKey prompt that is open, if one is.
let prompt;
// The user name the person gave, kept for when the prompt is opened again.
let user;

function destination() {
  if (!next.startsWith("/") || next.startsWith("//") || next.includes("\\")) return "/";
  const target = new URL(location.origin + next);
  return target.pathname.startsWith("/_shomei") ? "/" : target.href;
}

// Asks who is signing in, where the browser cannot be offered every key.
function ask(message) {
  who.hidden = false;
  other.hidden = true;
  notice.textContent = message;
  name.focus();
  name.select();
}

async function run() {
  if (busy) return;
  busy = true;
  try {
    if (who.hidden) notice.textContent = "Tap your YubiKey to continue.";
    prompt = new AbortController();
    const approval = await prepareApproval(app ? { browser_login: { app, next, state } } : {}, prompt.signal, user);
    who.hidden = true;
    other.hidden = !approval.narrowed;
    notice.textContent = "Tap your YubiKey to continue.";
    const signed = await signApproval(approval, prompt.signal);
    notice.textContent = "Verifying YubiKey approval…";
    const result = await post("/_shomei/api/auth/finish", signed);
    rememberKey(signed);
    location.assign(result.redirect || destination());
  } catch (error) {
    if (error.name === "NeedsUserError") {
      ask("This gateway has more keys than Firefox can ask for at once. Enter your user name to use your YubiKey.");
    } else if (user && notEnrolled(error)) {
      ask("No YubiKey is enrolled for that user name.");
    } else if (who.hidden || error.name !== "AbortError") {
      notice.textContent = ["NotAllowedError", "AbortError"].includes(error.name)
        ? "Click the page or press Enter to open the YubiKey prompt"
          + (other.hidden ? "." : ", or sign in as someone else.")
        : error.message;
    }
  } finally {
    busy = false;
  }
}

// A click or Enter anywhere opens the prompt again, except on a link or
// while the page is asking who signs in.
function retries(event) {
  return who.hidden && !event.target.closest("a, button");
}

function build() {
  const label = document.createElement("label");
  const submit = document.createElement("button");
  label.htmlFor = name.id = "user";
  label.textContent = "User name";
  Object.assign(name, { name: "username", type: "text", autocomplete: "username", maxLength: 64, required: true });
  name.setAttribute("autocapitalize", "none");
  name.setAttribute("aria-describedby", "status");
  name.spellcheck = false;
  submit.textContent = "Continue";
  who.append(label, name, submit);
  Object.assign(other, { type: "button", className: "quiet", textContent: "Sign in as someone else" });
  who.hidden = other.hidden = true;
  notice.after(who, other);
}

function start() {
  if (!supportsWebAuthn()) {
    notice.textContent = "Open this page over HTTPS in a browser with WebAuthn support.";
    return;
  }
  build();
  who.addEventListener("submit", (event) => {
    event.preventDefault();
    user = name.value.trim();
    if (user) run();
    else ask("Enter your user name.");
  });
  other.addEventListener("click", () => {
    forgetKey();
    user = undefined;
    prompt?.abort();
    ask("Enter your user name.");
  });
  document.addEventListener("click", (event) => {
    if (retries(event)) run();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && retries(event)) run();
  });
  if (document.visibilityState === "visible") {
    run();
  } else {
    document.addEventListener("visibilitychange", function visible() {
      if (document.visibilityState !== "visible") return;
      document.removeEventListener("visibilitychange", visible);
      run();
    });
  }
}

start();
