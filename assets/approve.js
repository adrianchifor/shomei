import { post, prepareApproval, signApproval, supportsWebAuthn } from "/_shomei/webauthn.js";

const approval = location.pathname.split("/").pop();
const notice = document.querySelector("#status");
const button = document.querySelector("#approve");

async function approve() {
  button.disabled = true;
  try {
    notice.textContent = "Tap your YubiKey to continue.";
    const challenge = await prepareApproval({ remote_approval: approval });
    const signed = await signApproval(challenge);
    notice.textContent = "Verifying YubiKey approval…";
    await post("/_shomei/api/auth/finish", signed);
    button.hidden = true;
    notice.textContent = "Approved. You can close this page.";
  } catch (error) {
    button.disabled = false;
    notice.textContent = ["NotAllowedError", "AbortError"].includes(error.name)
      ? "The YubiKey prompt was closed. Approve again when you are ready."
      : error.message;
  }
}

async function load() {
  if (!supportsWebAuthn()) {
    notice.textContent = "Open this page over HTTPS in a browser with WebAuthn support.";
    return;
  }
  try {
    const request = await post("/_shomei/api/auth/remote/check", { approval });
    document.querySelector("#site").textContent = request.site;
    document.querySelector("#approves").textContent = request.request
      ? "only " + request.request
      : "access to this site";
    document.querySelector("#from").textContent = request.requested_from;
    document.querySelector("#check").textContent = request.check;
    document.querySelector("#request").hidden = false;
    if (request.approved) {
      notice.textContent = "This was already approved.";
      return;
    }
    notice.textContent = "Approve only if you just asked for this yourself, and your command line shows this code.";
    button.hidden = false;
    button.addEventListener("click", approve);
  } catch (error) {
    notice.textContent = error.message;
  }
}

load();
