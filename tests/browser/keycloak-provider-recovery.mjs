import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { chromium } from "playwright";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { pilotOperatorRealm, verifyPhase3Operator } from "../fixtures/keycloak-pilot-operator.mjs";
import { closeHttpsServer, createOidcTls, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const run = promisify(execFile);
const { OPENPASS_TEST_KEYCLOAK_IMAGE: keycloakImage, OPENPASS_TEST_MAILPIT_IMAGE: mailImage } = process.env;
assert.ok(process.platform === "linux" && process.env.GITHUB_ACTIONS === "true" &&
  [keycloakImage, mailImage].every(image => image?.match(/@sha256:[a-f0-9]{64}$/)),
  "This integration test uses pinned images on a disposable Linux Actions runner");

function docker(args, timeout = 90_000) {
  return run("docker", args, { timeout, maxBuffer: 2 * 1024 * 1024 });
}

async function waitFor(label, read, timeout = 60_000) {
  const deadline = Date.now() + timeout;
  do {
    const value = await read();
    if (value) return value;
    await delay(300);
  } while (Date.now() < deadline);
  assert.fail("Timed out waiting for " + label);
}

const realm = "openpass-recovery";
const clientId = "openpass-disposable";
const username = "openpass-recovery-owner";
const email = username + "@example.test";
const subject = randomUUID();
const secret = () => randomBytes(24).toString("base64url");
const oldPassword = secret();
const newPassword = secret();
const vaultPassphrase = secret();
const savedPassword = secret();
const title = "Provider recovery fixture";

function realmConfig(origin) {
  return {
    realm, enabled: true, sslRequired: "all", resetPasswordAllowed: true,
    duplicateEmailsAllowed: false, loginWithEmailAllowed: true, internationalizationEnabled: false,
    smtpServer: { host: "fixture-mail", port: "1025", from: "account-recovery@example.test", auth: "false" },
    clients: [{
      clientId, enabled: true, protocol: "openid-connect", publicClient: true,
      standardFlowEnabled: true, directAccessGrantsEnabled: false,
      redirectUris: [origin + "/auth/callback"],
      attributes: { "pkce.code.challenge.method": "S256", "id.token.signed.response.alg": "ES256" },
    }],
    components: {
      "org.keycloak.keys.KeyProvider": [{
        name: "fixture-es256", providerId: "ecdsa-generated",
        config: { priority: ["200"], enabled: ["true"], active: ["true"], ecdsaEllipticCurveKey: ["P-256"] },
      }],
    },
    users: [{
      id: subject, username, firstName: "Vault", lastName: "Fixture", email, emailVerified: true, enabled: true,
      credentials: [{ type: "password", value: oldPassword, temporary: false }],
    }],
  };
}

async function waitForIssuer(fetchIssuer, issuer) {
  return waitFor("Keycloak discovery", async () => {
    try {
      const response = await fetchIssuer(issuer + "/.well-known/openid-configuration", { signal: AbortSignal.timeout(2000) });
      if (response.ok) return response.json();
    } catch {
      // Keycloak has not started listening yet.
    }
    return false;
  }, 110_000);
}

async function readResetLink(mailOrigin, keycloakOrigin) {
  const messageId = await waitFor("the reset message in the local mail catcher", async () => {
    const response = await fetch(mailOrigin + "/api/v1/messages", { signal: AbortSignal.timeout(2000) });
    assert.ok(response.ok, "Mailpit did not list messages");
    const { messages } = await response.json();
    return messages.find(message => message.To?.some(recipient => recipient.Address === email))?.ID;
  });
  const response = await fetch(mailOrigin + "/api/v1/message/" + encodeURIComponent(messageId), { signal: AbortSignal.timeout(2000) });
  assert.ok(response.ok, "Mailpit did not return the reset message");
  const { Text, HTML } = await response.json();
  const links = (Text + "\n" + HTML?.replace(/&amp;/g, "&")).match(/https:\/\/[^\s<>"'\]]+/g) ?? [];
  const link = links.map(value => new URL(value)).find(url =>
    url.origin === keycloakOrigin && url.pathname === "/realms/" + realm + "/login-actions/action-token" &&
    url.searchParams.has("key"));
  assert.ok(link, "The reset message did not contain a local Keycloak action link");
  return link;
}

const [vaultPort, keycloakPort, mailPort, brokerPort, cert] = await Promise.all([
  reservePort(), reservePort(), reservePort(), reservePort(), createOidcTls(),
]);
const origin = "https://127.0.0.1:" + vaultPort;
const brokerOrigin = "https://127.0.0.1:" + brokerPort;
const keycloakOrigin = "https://127.0.0.2:" + keycloakPort;
const issuer = keycloakOrigin + "/realms/" + realm;
const mailOrigin = "http://127.0.0.1:" + mailPort;
const temp = await mkdtemp(join(tmpdir(), "openpass-provider-recovery-"));
const seed = join(temp, "realm");
const tls = join(temp, "tls");
const prefix = "openpass-recovery-" + randomBytes(5).toString("hex");
const mail = prefix + "-mail";
const keycloak = prefix + "-kc";
let vault, browser;
const unexpected = new Set();

async function newPage() {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  await context.route("**/*", route => {
    const target = new URL(route.request().url());
    if (target.origin === origin || target.origin === keycloakOrigin) return route.continue();
    unexpected.add(target.origin);
    return route.abort();
  });
  return context.newPage();
}

async function startLogin(page) {
  await page.goto(origin);
  await page.getByRole("link", { name: "Sign in", exact: true }).click();
  await page.locator("#username").waitFor();
}

async function submitPassword(page, password) {
  await page.locator("#username").fill(username);
  await page.locator("#password").fill(password);
  await page.locator("#kc-login").click();
}

try {
  await Promise.all([mkdir(seed), mkdir(tls)]);
  await Promise.all([
    writeFile(join(seed, realm + "-realm.json"), JSON.stringify(realmConfig(origin)), { mode: 0o644 }),
    writeFile(join(seed, "openpass-pilot-operator-realm.json"), JSON.stringify(pilotOperatorRealm(brokerOrigin)), { mode: 0o644 }),
    writeFile(join(tls, "key.pem"), cert.key, { mode: 0o644 }),
    writeFile(join(tls, "cert.pem"), cert.cert, { mode: 0o644 }),
  ]);
  await docker(["network", "create", prefix]);
  await docker(["run", "--rm", "--detach", "--name", mail, "--network", prefix, "--network-alias", "fixture-mail",
    "--publish", "127.0.0.1:" + mailPort + ":8025", mailImage]);
  await docker(["run", "--rm", "--detach", "--name", keycloak, "--network", prefix,
    "--publish", "127.0.0.2:" + keycloakPort + ":8443",
    "--mount", "type=bind,source=" + seed + ",target=/opt/keycloak/data/import,readonly",
    "--mount", "type=bind,source=" + tls + ",target=/fixture-tls,readonly",
    keycloakImage, "start-dev", "--import-realm", "--hostname=" + keycloakOrigin,
    "--https-certificate-file=/fixture-tls/cert.pem", "--https-certificate-key-file=/fixture-tls/key.pem"]);
  const fetchIssuer = trustedLoopbackFetch(cert.cert, [keycloakOrigin]);
  const metadata = await waitForIssuer(fetchIssuer, issuer);
  assert.equal(metadata.issuer, issuer, "Keycloak must publish the exact loopback issuer");
  assert.ok(new URL(metadata.jwks_uri).origin === keycloakOrigin, "JWKS must remain within the fixture");
  const jwksResponse = await fetchIssuer(metadata.jwks_uri, { signal: AbortSignal.timeout(3000) });
  assert.ok(jwksResponse.ok, "Keycloak JWKS could not be read");
  const jwks = (await jwksResponse.json()).keys.filter(key => key.kty === "EC" && key.crv === "P-256" && key.use === "sig");
  assert.ok(jwks.length > 0, "The fixture must publish an ES256 signature key");
  vault = createVaultServer({
    origin, tls: cert, dbPath: ":memory:",
    oidc: { issuer, clientId, authorizationEndpoint: metadata.authorization_endpoint, tokenEndpoint: metadata.token_endpoint },
    jwks: { keys: jwks }, accounts: [{ tenant: realm, subject }], oidcFetch: fetchIssuer,
  });
  vault.listen(vaultPort, "127.0.0.1");
  await once(vault, "listening");
  browser = await chromium.launch({ channel: "chromium", headless: true });
  const owner = await newPage();
  await startLogin(owner);
  await submitPassword(owner, oldPassword);
  await owner.locator("#passphrase").fill(vaultPassphrase);
  await owner.locator("#confirmation").fill(vaultPassphrase);
  await owner.locator("#unlock").click();
  await owner.locator("#add").click();
  await owner.locator("#title").fill(title);
  await owner.locator("#item-field-password").fill(savedPassword);
  await owner.locator('#item-form button[type="submit"]').click();
  await owner.getByRole("heading", { name: title, exact: true }).waitFor();
  await owner.context().close();
  console.log("PASS actual Keycloak OIDC created the standalone vault and saved a synthetic item");

  const reset = await newPage();
  await startLogin(reset);
  await reset.getByRole("link", { name: /forgot password/i }).click();
  await reset.locator("#username").fill(email);
  await reset.locator('#kc-reset-password-form [type="submit"]').click();
  const link = await readResetLink(mailOrigin, keycloakOrigin);
  try {
    await reset.goto(link.href);
    await reset.locator("#password-new").fill(newPassword);
    await reset.locator("#password-confirm").fill(newPassword);
    await reset.locator('#kc-passwd-update-form [type="submit"]').first().click();
    await reset.locator("#kc-passwd-update-form").waitFor({ state: "hidden" });
  } catch {
    assert.fail("The local Keycloak reset link did not complete the password update");
  }
  await reset.context().close();
  console.log("PASS the disposable mailbox received and completed Keycloak's self-service password reset");

  const replacement = await newPage();
  await startLogin(replacement);
  await submitPassword(replacement, oldPassword);
  await replacement.getByText(/invalid username or password/i).waitFor();
  await submitPassword(replacement, newPassword);
  await replacement.locator("#passphrase").waitFor();
  assert.equal(await replacement.getByRole("button", { name: title, exact: true }).isVisible(), false);
  await replacement.locator("#passphrase").fill(newPassword);
  await replacement.locator("#unlock").click();
  await replacement.getByText("Could not unlock the vault. Check your vault passphrase and try again.", { exact: true }).waitFor();
  assert.equal(await replacement.getByRole("button", { name: title, exact: true }).isVisible(), false);
  await replacement.locator("#passphrase").fill(vaultPassphrase);
  await replacement.locator("#unlock").click();
  await replacement.getByRole("button", { name: title, exact: true }).click();
  await replacement.locator("#show").click();
  const protectedValue = replacement.locator("#protected-fields dd").last();
  await protectedValue.waitFor();
  assert.ok(await protectedValue.textContent() === savedPassword, "The exact original synthetic password did not survive");
  assert.deepEqual([...unexpected], [], "The browser must stay on the local vault and Keycloak fixture");
  console.log("PASS the old provider password was refused and the recovered account could only unlock with the vault passphrase");
  await replacement.context().close();
  await verifyPhase3Operator({ browser, origin: brokerOrigin, keycloakOrigin, cert: cert.cert, tls, temp });
} finally {
  try {
    await browser?.close();
    if (vault?.listening) await closeHttpsServer(vault);
  } finally {
    await Promise.allSettled([docker(["rm", "--force", keycloak], 15_000), docker(["rm", "--force", mail], 15_000)]);
    await docker(["network", "rm", prefix], 15_000).catch(() => {});
    await rm(temp, { recursive: true, force: true });
  }
}
