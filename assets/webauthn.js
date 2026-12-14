export function supportsWebAuthn() {
  return window.isSecureContext
    && typeof PublicKeyCredential !== "undefined"
    && !!navigator.credentials?.get;
}

export async function readJson(response) {
  const value = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(value.error || "Request failed (" + response.status + ").");
  return value;
}

export async function post(path, body, signal) {
  return readJson(await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    redirect: "error",
    referrerPolicy: "strict-origin",
    signal,
  }));
}

function decode(value) {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (byte) => byte.charCodeAt(0));
}

function encode(value) {
  if (value == null) return null;
  return btoa(String.fromCharCode(...new Uint8Array(value)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Firefox refuses a request that lists more than 20 credentials. Where the
// gateway lists more, the page says whose keys it wants: a user name the
// person types, or the key this browser last signed in with.
const firefox = /\bFirefox\//.test(navigator.userAgent);
const FIREFOX_KEYS = 20;
const REMEMBERED = "shomei.credential";
const NOT_ENROLLED = "No YubiKey is enrolled";

export class NeedsUser extends Error {
  name = "NeedsUserError";
  constructor() {
    super("This gateway has more keys than Firefox can ask for at once. Sign in once at "
      + location.origin + "/_shomei/login and this browser will remember your key.");
  }
}

export function notEnrolled(error) {
  return error.message === NOT_ENROLLED;
}

function rememberedKey() {
  try {
    return localStorage.getItem(REMEMBERED);
  } catch {
    return null;
  }
}

export function forgetKey() {
  try { localStorage.removeItem(REMEMBERED); } catch {}
}

// Call after the gateway has accepted `signed`.
export function rememberKey(signed) {
  if (!firefox) return;
  try { localStorage.setItem(REMEMBERED, signed.credential.rawId); } catch {}
}

// The challenge to sign. `narrowed` says it lists one person's keys because
// the browser could not be offered every key.
async function start(request, signal, user) {
  const path = "/_shomei/api/auth/start";
  const started = await post(path, request, signal);
  if (!firefox || started.publicKey.allowCredentials.length <= FIREFOX_KEYS) return started;
  if (user) return { ...await post(path, { ...request, user }, signal), narrowed: true };
  const credential = rememberedKey();
  if (credential) {
    try {
      return { ...await post(path, { ...request, credential }, signal), narrowed: true };
    } catch (error) {
      if (!notEnrolled(error)) throw error;
      forgetKey();
    }
  }
  throw new NeedsUser();
}

export async function prepareApproval(request = {}, signal, user) {
  const { challenge_id, publicKey, reuse, narrowed } = await start(request, signal, user);
  return {
    challenge_id,
    reuse,
    narrowed,
    loadedAt: Date.now(),
    publicKey: {
      ...publicKey,
      challenge: decode(publicKey.challenge),
      allowCredentials: publicKey.allowCredentials.map(({ id, ...descriptor }) => ({
        ...descriptor,
        id: decode(id),
        transports: descriptor.transports || ["usb", "nfc"],
      })),
      hints: ["security-key"],
    },
  };
}

export async function signApproval(approval, signal) {
  const credential = await navigator.credentials.get({
    publicKey: {
      ...approval.publicKey,
      timeout: Math.min(approval.publicKey.timeout ?? 90_000, 90_000, 115_000 - (Date.now() - approval.loadedAt)),
    },
    mediation: "required",
    signal,
  });
  if (!credential) throw new DOMException("Approval canceled", "NotAllowedError");

  const { authenticatorData, clientDataJSON, signature, userHandle } = credential.response;
  return {
    challenge_id: approval.challenge_id,
    credential: {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: {
        authenticatorData: encode(authenticatorData),
        clientDataJSON: encode(clientDataJSON),
        signature: encode(signature),
        userHandle: encode(userHandle),
      },
    },
  };
}

export function authorizationHeader(signed) {
  return "Shomei " + encode(new TextEncoder().encode(JSON.stringify(signed)));
}
