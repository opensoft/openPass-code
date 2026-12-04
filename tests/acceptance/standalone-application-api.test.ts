import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ApplicationReadError, createApplicationClient } from "../../src/developer/application-client.ts";
import { applicationPolicy } from "../../src/developer/application-policy.ts";
import { sealEnvironment } from "../../src/developer/environment.ts";
import { machineTokenDigest } from "../../src/human-vault/machine-credentials.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { createOidcTls, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

const launcher = fileURLToPath(new URL("../../src/developer/application-start.ts", import.meta.url));
const newToken = () => randomBytes(32).toString("base64url");
const digest = (token: string) => machineTokenDigest(token).toString("hex");

test("standalone HTTPS application clients read scoped secrets and cut over credentials without a restart", { timeout: 25_000 }, async t => {
  const [port, tls, directory] = await Promise.all([
    reservePort(), createOidcTls(), mkdtemp(join(tmpdir(), "openpass-application-api-")),
  ]);
  const origin = "https://127.0.0.1:" + port;
  const certificatePath = join(directory, "tls-cert.pem");
  const privateKeyPath = join(directory, "tls-key.pem");
  const environmentFile = join(directory, "fixture.opdev");
  const configuration = join(directory, "service.json");
  const policyFile = join(directory, "policy.json");
  const oldToken = newToken(), replacement = newToken(), other = newToken();
  const passphrase = newToken(), api = newToken(), otherValue = newToken();
  const entry = (id: string, aliases: string[], ...tokens: string[]) => ({ id, aliases, tokenSha256: tokens.map(digest) });
  const separate = entry("other-service", ["private"], other);
  const policy = (...tokens: string[]) => ({ applications: [entry("reader", ["api", "missing"], ...tokens), separate] });
  const https = trustedLoopbackFetch(tls.cert, [origin]);
  const makeClient = (token: string) => createApplicationClient({ origin, token, fetch: https });
  let child: ReturnType<typeof spawn> | undefined;
  t.after(async () => {
    try {
      if (child?.pid && child.exitCode === null && child.signalCode === null) {
        const stopped = once(child, "exit");
        child.kill();
        await stopped;
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
  const encrypted = sealEnvironment("fixture", { passphrase, secrets: { api, private: otherValue } });
  await Promise.all([
    writeFile(certificatePath, tls.cert), writeFile(privateKeyPath, tls.key, { mode: 0o600 }),
    writeFile(environmentFile, encrypted, { mode: 0o600 }),
    writeFile(configuration, JSON.stringify({ origin, certificatePath, privateKeyPath, environmentFile, policyFile })),
    writeFile(policyFile, JSON.stringify(policy(oldToken)), { mode: 0o600 }),
  ]);

  const service = spawn(process.execPath, [launcher, configuration], { stdio: ["pipe", "ignore", "pipe"], windowsHide: true });
  child = service;
  service.stdin.end(passphrase + "\n");
  let audit = "";
  service.stderr.setEncoding("utf8");
  service.stderr.on("data", chunk => { audit += chunk; });
  await new Promise<void>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("Application API did not start")), 6000);
    const finish = (error?: Error) => {
      clearTimeout(timeout);
      if (error) reject(error);
      else resolve();
    };
    service.once("error", finish);
    service.once("exit", () => finish(new Error("Application API exited during startup")));
    service.stderr.on("data", () => { if (audit.includes("Application API listening at " + origin)) finish(); });
  });

  async function replacePolicy(value: unknown) {
    const candidate = join(directory, "policy-next.json");
    await writeFile(candidate, JSON.stringify(value), { flag: "wx", mode: 0o600 });
    await rename(candidate, policyFile);
  }
  async function request(status: number, options: RequestInit = {}) {
    const response = await https(origin + "/v1/application-secrets/fixture/api", options);
    assert.equal(response.status, status);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.has("access-control-allow-origin"), false);
    assert.ok(response.headers.get("x-request-id"));
    const body = await response.json();
    if (status === 200) assert.deepEqual(body, { value: api });
    else assert.deepEqual(Object.keys(body as object).sort((a, b) => a.localeCompare(b)), ["code", "request_id"]);
  }

  const old = makeClient(oldToken), next = makeClient(replacement), separateClient = makeClient(other);
  const reference = "openpass://fixture/api";
  const authorization = { Authorization: "Bearer " + oldToken };
  const forbidden = (client: ReturnType<typeof makeClient>, ref: string) =>
    assert.rejects(client.readSecret(ref), { name: "Error", status: 403 });
  await request(200, { headers: authorization });
  assert.equal(await old.readSecret(reference), api);
  assert.equal(await separateClient.readSecret("openpass://fixture/private"), otherValue);
  await request(401);
  await request(401, { headers: { Authorization: "Bearer " + oldToken + ", Bearer " + oldToken } });
  await request(400, { method: "POST", headers: authorization });
  await request(400, { headers: { ...authorization, Origin: "https://untrusted.invalid" } });
  await forbidden(old, "openpass://fixture/private");
  await forbidden(old, "openpass://different/api");
  await forbidden(old, "openpass://fixture/missing");
  await forbidden(separateClient, reference);
  await assert.rejects(next.readSecret(reference), { status: 401 });

  await replacePolicy(policy(oldToken, replacement));
  const overlap = await Promise.all([old.readSecret(reference), next.readSecret(reference)]);
  assert.deepEqual(overlap, [api, api]);
  await forbidden(next, "openpass://fixture/private");
  await replacePolicy(policy(replacement));
  await assert.rejects(old.readSecret(reference), { status: 401 });
  assert.equal(await next.readSecret(reference), api);
  assert.equal(await separateClient.readSecret("openpass://fixture/private"), otherValue);
  await replacePolicy(policy(replacement, replacement));
  await assert.rejects(next.readSecret(reference), { status: 503 });
  await replacePolicy({ applications: [] });
  await assert.rejects(next.readSecret(reference), { status: 401 });
  assert.equal(service.exitCode, null);

  for (const value of [api, otherValue, passphrase, oldToken, replacement, other]) assert.ok(!audit.includes(value));
  const events = audit.split("\n").flatMap(line => line.startsWith("{") ? [JSON.parse(line)] : []);
  assert.ok(events.some(event => event.application === "reader" && event.status === 200));
  assert.ok(events.some(event => event.application === "reader" && event.status === 403));
  assert.ok(events.some(event => !event.application && event.status === 401));
  assert.ok(events.every(event => event.requestId && event.action === "application_secret_read" && !("value" in event)));
});

test("application SDK rejects insecure destinations, redirects and invalid secret payloads", async () => {
  const token = newToken();
  const origin = "https://127.0.0.1:8444";
  assert.throws(() => createApplicationClient({ origin: "http://127.0.0.1", token }));
  assert.throws(() => createApplicationClient({ origin: "https://example.invalid", token }));
  let requests = 0;
  let response = new Response(null, { status: 302, headers: { Location: "https://example.invalid/" } });
  const client = createApplicationClient({ origin, token, fetch: async (url, options) => {
    requests++;
    assert.equal(url, origin + "/v1/application-secrets/dev/key");
    assert.equal(options?.redirect, "error");
    assert.equal(options?.credentials, "omit");
    assert.equal(options?.cache, "no-store");
    assert.ok(options?.signal);
    return response;
  } });
  await assert.rejects(client.readSecret("openpass://dev/key?other"));
  assert.equal(requests, 0);
  await assert.rejects(client.readSecret("openpass://dev/key"), { status: 302 });
  response = Response.json({ value: "a".repeat(65_537) });
  await assert.rejects(client.readSecret("openpass://dev/key"), ApplicationReadError);
  response = Response.json({ value: "a", extra: "ignored" });
  await assert.rejects(client.readSecret("openpass://dev/key"), ApplicationReadError);
  assert.throws(() => applicationPolicy({ applications: [
    { id: "one", aliases: ["key"], tokenSha256: [digest(token)] },
    { id: "two", aliases: ["key"], tokenSha256: [digest(token)] },
  ] }));
});
