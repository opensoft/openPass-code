import { createHash, generateKeyPairSync, randomBytes, verify } from "node:crypto";
import type { AuthorizationInteraction } from "./oidc-issuer.ts";

export const providerPasskeyAcr = "urn:openpass:test:provider-passkey";

export function providerCredential(subject: string) {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    publicRecord: {
      subject, publicKey, signCount: 0,
      credentialId: randomBytes(32).toString("base64url"),
      userHandle: randomBytes(16).toString("base64url"),
    },
    privateKey: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
  };
}

const browserScript = `
const form = document.querySelector("form");
const base64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
function challengeBytes(value) {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), character => character.charCodeAt(0));
}
form.addEventListener("submit", async event => {
  event.preventDefault();
  form.querySelector("button").disabled = true;
  try {
    const assertion = await navigator.credentials.get({ publicKey: {
      challenge: challengeBytes(form.elements.challenge.value), rpId: location.hostname,
      userVerification: "required", timeout: 5000,
    } });
    for (const [name, bytes] of Object.entries({
      credentialId: assertion.rawId, userHandle: assertion.response.userHandle,
      clientData: assertion.response.clientDataJSON, authenticatorData: assertion.response.authenticatorData,
      signature: assertion.response.signature,
    })) {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = name;
      input.value = base64url(bytes);
      form.append(input);
    }
    form.submit();
  } catch {
    document.querySelector("output").textContent = "Passkey unavailable";
    form.querySelector("button").disabled = false;
  }
});`;

const sha256 = (input: string | Buffer) => createHash("sha256").update(input).digest();

function assertionField(form: URLSearchParams, name: string) {
  const [value, ...extra] = form.getAll(name);
  if (!value || extra.length || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid assertion");
  const bytes = Buffer.from(value, "base64url");
  if (bytes.toString("base64url") !== value) throw new Error("Invalid assertion encoding");
  return bytes;
}

// This fixture is a single local RP with pre-enrolled disposable P-256 credentials.
// Application code only sees the normal provider-issued OIDC response.
export function providerPasskeyInteraction(
  credentials: readonly ReturnType<typeof providerCredential>["publicRecord"][],
): AuthorizationInteraction {
  const publicRecords = new Map(credentials.map(record => [record.credentialId, record]));
  const pending = new Map<string, { url: URL; deadline: number }>();

  return {
    show(url, response) {
      const challenge = randomBytes(32).toString("base64url");
      const scriptNonce = randomBytes(18).toString("base64url");
      const redirectOrigin = new URL(url.searchParams.get("redirect_uri")!).origin;
      pending.set(challenge, { url, deadline: Date.now() + 30_000 });
      response.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${scriptNonce}'; form-action 'self' ${redirectOrigin}; base-uri 'none'; frame-ancestors 'none'`,
      });
      response.end(`<!doctype html><html lang="en"><title>Disposable passkey provider</title>
<h1>Disposable passkey provider</h1><form method="post" action="/authorize">
<input type="hidden" name="challenge" value="${challenge}">
<button type="submit">Sign in with provider passkey</button></form><output></output>
<script nonce="${scriptNonce}">${browserScript}</script></html>`);
    },
    complete(form) {
      if (!form) return null;
      try {
        const challenge = assertionField(form, "challenge").toString("base64url");
        const request = pending.get(challenge);
        pending.delete(challenge);
        if (!request || Date.now() >= request.deadline) return null;
        const record = publicRecords.get(assertionField(form, "credentialId").toString("base64url"));
        if (!record || assertionField(form, "userHandle").toString("base64url") !== record.userHandle) return null;

        const clientData = assertionField(form, "clientData");
        const client = JSON.parse(clientData.toString("utf8"));
        if (client.type !== "webauthn.get" || client.challenge !== challenge ||
            client.origin !== request.url.origin || client.crossOrigin === true) return null;
        const authData = assertionField(form, "authenticatorData");
        if (authData.length !== 37 || !authData.subarray(0, 32).equals(sha256(request.url.hostname)) ||
            (authData[32]! & 0x05) !== 0x05) return null; // User presence and verification.
        const signCount = authData.readUInt32BE(33);
        if (signCount <= record.signCount || !verify("sha256",
          Buffer.concat([authData, sha256(clientData)]), record.publicKey, assertionField(form, "signature"))) return null;
        record.signCount = signCount;
        return { url: request.url, claims: { sub: record.subject, acr: providerPasskeyAcr, auth_time: Math.floor(Date.now() / 1000) } };
      } catch {
        return null;
      }
    },
  };
}
