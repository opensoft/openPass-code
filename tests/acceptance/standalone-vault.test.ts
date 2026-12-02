import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import type { webcrypto } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { maxAttachmentCiphertext } from "../../src/human-vault/store.ts";
import type { Envelope, ItemEnvelope, Revision, VaultKey } from "../../src/human-vault/store.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

type LoginSummary = { title: string; username: string; website: string };
type Login = LoginSummary & { password: string };
type ItemSummary = { title: string; type: string; tags?: string[]; favorite?: boolean } & Record<string, unknown>;
type Collection = { name: string; query: string; tag: string; mode: string };
type SealedCollections = { version: number; sealed: Envelope };
type ItemSecret = Record<string, string>;
type VaultItem = { summary: ItemSummary; secret: ItemSecret };

const cryptoModule = new URL("../../src/human-vault/web/crypto.mjs", import.meta.url);
const { createKey, unlockKey, sealLogin, openSummary, openPassword,
  sealItem, openItemSummary, openItemSecret, attachmentFileLimit, sealAttachment, openAttachment,
  sealCollections, openCollections } =
  await import(cryptoModule.href) as {
  attachmentFileLimit: number;
  sealCollections: (key: webcrypto.CryptoKey, vault: string, version: number, saved: Collection[]) => Promise<Envelope>;
  openCollections: (key: webcrypto.CryptoKey, vault: string, stored: SealedCollections) => Promise<Collection[]>;
  sealAttachment: (key: webcrypto.CryptoKey, vault: string, item: string, version: number,
    file: { name: string; data: Uint8Array }) => Promise<Envelope>;
  openAttachment: (key: webcrypto.CryptoKey, vault: string, item: string, version: number,
    sealed: Envelope) => Promise<{ name: string; data: Uint8Array }>;
  createKey: (vault: string, passphrase: string) => Promise<VaultKey & { key: webcrypto.CryptoKey }>;
  unlockKey: (vault: string, wrapped: VaultKey, passphrase: string) => Promise<webcrypto.CryptoKey>;
  sealLogin: (key: webcrypto.CryptoKey, vault: string, item: string, version: number, login: Login) => Promise<ItemEnvelope>;
  openSummary: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision) => Promise<LoginSummary>;
  openPassword: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision) => Promise<string>;
  sealItem: (key: webcrypto.CryptoKey, vault: string, item: string, version: number,
    record: VaultItem) => Promise<ItemEnvelope>;
  openItemSummary: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision) => Promise<ItemSummary>;
  openItemSecret: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision,
    type: string) => Promise<ItemSecret>;
};

test("standalone personal vault works over HTTPS with no wallet and protects versioned item data", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-human-"));
  let closeIssuer: (() => Promise<void>) | undefined;
  let closeVault: (() => Promise<void>) | undefined;
  t.after(async () => {
    try {
      await closeVault?.();
    } finally {
      try {
        await closeIssuer?.();
      } finally {
        await rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
      }
    }
  });
  const path = join(directory, "vault.sqlite");
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  closeIssuer = issuer.close;
  const owner = identities.ids.operatorSubject;
  const server = createVaultServer({
    dbPath: path, tls, origin, oidc: issuer, jwks: identities.operatorJwks,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    accounts: [{ subject: owner, tenant: "tenant-a" }, { subject: "another-owner", tenant: "tenant-a" },
      { subject: "foreign-owner", tenant: "tenant-b" }],
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  // Close the writer before removing its WAL and database files.
  closeVault = () => closeHttpsServer(server);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  function send(target: string | URL, options: RequestInit = {}) {
    return https(new URL(target, origin), { redirect: "manual", signal: AbortSignal.timeout(5000), ...options });
  }

  async function authenticate(sub: string) {
    issuer.setClaims({ sub });
    const begin = await send("/auth/login");
    assert.equal(begin.status, 303);
    const transaction = begin.headers.getSetCookie()[0]!.split(";", 1)[0]!;
    const provider = await send(begin.headers.get("Location")!);
    const finish = await send(provider.headers.get("Location")!, { headers: { Cookie: transaction } });
    assert.equal((await send(provider.headers.get("Location")!, { headers: { Cookie: transaction } })).status, 401);
    return finish;
  }

  async function signIn(sub: string) {
    const finish = await authenticate(sub);
    assert.equal(finish.status, 303);
    assert.equal(finish.headers.get("Location"), "/auth/complete");
    const cookie = finish.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))!;
    assert.match(cookie, /Secure; HttpOnly; SameSite=Strict/);
    const credentials = cookie.split(";", 1)[0]!;
    const session = await send("/v1/session", { headers: { Cookie: credentials } });
    assert.equal(session.status, 200);
    const { csrf } = await session.json() as { csrf: string };
    return {
      get: (target: string) => send(target, { headers: { Cookie: credentials } }),
      write: (target: string, method: string, value?: object, requestOrigin = origin) =>
        send(target, { method, headers: {
          Cookie: credentials, "x-csrf-token": csrf, Origin: requestOrigin,
          ...(value && { "Content-Type": "application/json" }),
        }, body: value ? JSON.stringify(value) : undefined }),
    };
  }

  assert.equal((await send("/v1/vault")).status, 401);
  assert.equal((await authenticate("unenrolled-owner")).status, 401);
  const page = await send("/");
  assert.equal(page.headers.get("Cache-Control"), "no-store");
  assert.match(page.headers.get("Content-Security-Policy")!, /frame-ancestors 'none'/);
  assert.match(await page.text(), /src="\/assets\/vault.mjs"/);
  assert.equal((await send("/assets/crypto.mjs")).status, 200);
  assert.equal((await send("/assets/item-types.mjs")).status, 200);
  assert.equal((await send("/assets/totp.mjs")).status, 200);

  const signedIn = await signIn(owner);
  assert.equal(await (await signedIn.get("/v1/vault")).json(), null);
  const vault = randomUUID();
  const item = randomUUID();
  const passphrase = "test-unlock-" + randomUUID();
  const { key, ...wrapped } = await createKey(vault, passphrase);
  const { title, username, website, password } = {
    title: "title-" + randomUUID(), username: "user-" + randomUUID(),
    website: "https://site-" + randomUUID() + ".invalid", password: "password-" + randomUUID(),
  };
  const login = { title, username, website, password };
  assert.equal(key.extractable, false);
  assert.equal((await signedIn.write("/v1/vault", "PUT", { id: vault, ...wrapped }, "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write("/v1/vault", "PUT", { id: vault, ...wrapped })).status, 201);
  const { key: savedKey } = await (await signedIn.get("/v1/vault")).json() as { key: VaultKey };
  await assert.rejects(unlockKey(vault, savedKey, "wrong passphrase"));
  await assert.rejects(unlockKey(randomUUID(), savedKey, passphrase));
  const reopened = await unlockKey(vault, savedKey, passphrase);
  const itemPath = "/v1/vault/" + vault + "/items/" + item;
  const first = await sealLogin(key, vault, item, 1, login);
  assert.equal((await signedIn.write(itemPath, "PUT", {
    expectedVersion: 0, envelope: { ...first, plaintext: password },
  })).status, 400);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 0, envelope: first })).status, 201);
  const secondLogin = { ...login, password: "replacement-" + randomUUID() };
  const second = await sealItem(key, vault, item, 2, {
    summary: { type: "login", title, username, website }, secret: { password: secondLogin.password },
  });
  const writers = await Promise.all([
    signedIn.write(itemPath, "PUT", { expectedVersion: 1, envelope: second }),
    signedIn.write(itemPath, "PUT", { expectedVersion: 1, envelope: second }),
  ]);
  assert.deepEqual(writers.map(response => response.status).sort(), [201, 409]);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 2, envelope: null })).status, 201);
  const history = await (await signedIn.get(itemPath)).json() as Revision[];
  assert.deepEqual(history.map(row => row.version), [3, 2, 1]);
  assert.equal(history[0]!.envelope, null);
  assert.equal(await openPassword(reopened, vault, item, history[1]!), secondLogin.password);
  await assert.rejects(openPassword(reopened, vault, item, { version: 1, envelope: second }));
  await assert.rejects(openSummary(reopened, vault, randomUUID(), history[2]!));
  await assert.rejects(openSummary(reopened, vault, item, { version: 1,
    envelope: { summary: first.secret, secret: first.summary } }));
  const prior = { ...await openSummary(reopened, vault, item, history[2]!),
    password: await openPassword(reopened, vault, item, history[2]!) };
  assert.deepEqual(prior, login);
  assert.deepEqual(await openItemSummary(reopened, vault, item, history[2]!),
    { type: "login", title, username, website });
  assert.deepEqual(await openItemSecret(reopened, vault, item, history[2]!, "login"), { password });
  const fourth = await sealLogin(reopened, vault, item, 4, prior);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 3, envelope: fourth })).status, 201);
  const restored = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string }>;
  assert.equal(restored.length, 1);
  assert.equal(restored[0]!.id, item);
  assert.equal(restored[0]!.version, 4);
  assert.equal(await openPassword(reopened, vault, item, restored[0]!), password);

  const typedItems: VaultItem[] = [
    {
      summary: { type: "secure-note", title: "note-title-" + randomUUID() },
      secret: { note: "Multiline private note " + randomUUID() + "\n" + "漢".repeat(3900) },
    },
    {
      summary: { type: "identity", title: "profile-" + randomUUID() },
      secret: { firstName: "Test " + randomUUID(), lastName: "Example", birthDate: "2000-02-29",
        email: "profile-" + randomUUID() + "@example.invalid", phone: "" },
    },
    {
      summary: { type: "software-license", title: "software-title-" + randomUUID() },
      secret: { licenseKey: "license-" + randomUUID(), productVersion: "01.02.0",
        registeredEmail: "", downloadPage: "https://example.invalid/" + randomUUID() },
    },
    {
      summary: { type: "shipping-address", title: "address-" + randomUUID() },
      secret: { recipient: "Shipping Recipient " + randomUUID(), organization: "", line1: "Address " + randomUUID(),
        line2: "Suite 120", city: "Example City", region: "Example Region",
        postalCode: "00123", country: "US", phone: "+1 555 0100" },
    },
    {
      summary: { type: "payment-card", title: "card-" + randomUUID() },
      secret: { cardholder: "Synthetic Cardholder " + randomUUID(),
        number: "0000 0000 0000 0000", expiryMonth: "03", expiryYear: "2035" },
    },
    {
      summary: { type: "one-time-code", title: "one-time-code-" + randomUUID() },
      secret: { setupKey: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algorithm: "SHA-1", digits: "6", period: "30" },
    },
    {
      summary: { type: "recovery-codes", title: "recovery-" + randomUUID() },
      secret: { codes: "backup-" + randomUUID() + "\nbackup-" + randomUUID() },
    },
  ];
  const privateValues = [passphrase, title, username, website, password, secondLogin.password];
  for (const record of typedItems) {
    const id = randomUUID();
    const path = "/v1/vault/" + vault + "/items/" + id;
    const version1 = await sealItem(reopened, vault, id, 1, record);
    assert.equal((await signedIn.write(path, "PUT", { expectedVersion: 0, envelope: version1 })).status, 201);

    const edited = { ...record, summary: { ...record.summary, title: record.summary.title + " edited" } };
    const version2 = await sealItem(reopened, vault, id, 2, edited);
    assert.equal((await signedIn.write(path, "PUT", { expectedVersion: 1, envelope: version2 })).status, 201);
    assert.equal((await signedIn.write(path, "PUT", { expectedVersion: 2, envelope: null })).status, 201);

    const rows = await (await signedIn.get(path)).json() as Revision[];
    assert.deepEqual(rows.map(row => row.version), [3, 2, 1]);
    assert.equal(rows[0]!.envelope, null);
    assert.deepEqual(await openItemSummary(reopened, vault, id, rows[1]!), edited.summary);
    const summary = await openItemSummary(reopened, vault, id, rows[2]!);
    assert.deepEqual(summary, record.summary);
    const secret = await openItemSecret(reopened, vault, id, rows[2]!, summary.type);
    assert.deepEqual(secret, record.secret);
    await assert.rejects(openItemSecret(reopened, vault, id, rows[2]!, "login"));
    await assert.rejects(openItemSecret(reopened, vault, id, { ...rows[2]!, version: 2 }, summary.type));

    const version4 = await sealItem(reopened, vault, id, 4, { summary, secret });
    assert.equal((await signedIn.write(path, "PUT", { expectedVersion: 3, envelope: version4 })).status, 201);
    const listed = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string }>;
    const current = listed.find(row => row.id === id)!;
    assert.equal(current.version, 4);
    assert.deepEqual(await openItemSummary(reopened, vault, id, current), record.summary);
    assert.deepEqual(await openItemSecret(reopened, vault, id, current, summary.type), record.secret);
    const markers = Object.values(secret).flatMap(value => value.split(/\r?\n/)).filter(line => line.length >= 8);
    privateValues.push(summary.type, summary.title, edited.summary.title, ...markers);
  }
  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Unsupported", type: "passkey" }, secret: {},
  }), /Unknown item type/);
  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Unsupported", type: "secure-note" }, secret: { note: "Test", passkey: "extra field" },
  }), /Invalid item fields/);

  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Invalid month", type: "payment-card" },
    secret: { cardholder: "", number: "0000 0000 0000 0000", expiryMonth: "13", expiryYear: "2035" },
  }), /Invalid item field/);

  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Invalid TOTP setup", type: "one-time-code" },
    secret: { setupKey: "bad0", algorithm: "SHA-1", digits: "6", period: "30" },
  }), /Invalid one-time code setup/);
  await assert.rejects(sealItem(reopened, vault, randomUUID(), 1, {
    summary: { title: "Empty recovery list", type: "recovery-codes" },
    secret: { codes: "   " },
  }), /Invalid item field/);

  const documentId = randomUUID();
  const documentPath = "/v1/vault/" + vault + "/items/" + documentId;
  const filePath = (revision: number) => documentPath + "/attachment/" + revision;
  const filename = "private-" + randomUUID() + ".bin";
  const fileMarker = "file-bytes-" + randomUUID();
  const fileData = new Uint8Array(attachmentFileLimit);
  fileData.set(Buffer.from(fileMarker));
  fileData[fileData.length - 1] = 255;
  const document = { summary: { type: "document", title: "file-title-" + randomUUID() },
    secret: { notes: "file-notes-" + randomUUID() } };
  privateValues.push(filename, fileMarker, document.summary.title, document.secret.notes);
  const encrypted = await sealAttachment(reopened, vault, documentId, 1, { name: filename, data: fileData });
  const documentEnvelope = await sealItem(reopened, vault, documentId, 1, document);
  await assert.rejects(sealAttachment(reopened, vault, documentId, 1, {
    name: filename, data: new Uint8Array(attachmentFileLimit + 1),
  }), /up to 1 MiB/);
  await assert.rejects(sealAttachment(reopened, vault, documentId, 1, {
    name: "../hidden.bin", data: fileData,
  }), /valid filename/);
  const oversized = { ...encrypted, data: Buffer.alloc(maxAttachmentCiphertext + 1).toString("base64url") };
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 0, envelope: { ...documentEnvelope, attachment: oversized },
  })).status, 400);
  const smallFile = await sealAttachment(reopened, vault, documentId, 1, { name: filename, data: fileData.subarray(0, 64) });
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 0, envelope: { ...documentEnvelope, attachment: smallFile },
  }, "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 0, envelope: { ...documentEnvelope, attachment: encrypted },
  })).status, 201);
  assert.equal((await send(filePath(1))).status, 401);

  const download = await signedIn.get(filePath(1));
  assert.equal(download.status, 200);
  assert.equal(download.headers.get("cache-control"), "no-store");
  const sealedFile = await download.json() as Envelope;
  const file = await openAttachment(reopened, vault, documentId, 1, sealedFile);
  assert.equal(file.name, filename);
  assert.deepEqual(file.data, fileData);
  const wrongKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  await assert.rejects(openAttachment(wrongKey, vault, documentId, 1, sealedFile));
  const changedBytes = Buffer.from(sealedFile.data, "base64url");
  changedBytes[0]! ^= 1;
  await assert.rejects(openAttachment(reopened, vault, documentId, 1,
    { ...sealedFile, data: changedBytes.toString("base64url") }));
  await assert.rejects(openAttachment(reopened, vault, documentId, 2, sealedFile));
  await assert.rejects(openAttachment(reopened, vault, randomUUID(), 1, sealedFile));
  await assert.rejects(openAttachment(reopened, randomUUID(), documentId, 1, sealedFile));

  const updatedFile = { ...file, data: file.data.slice(0, 64) };
  const updatedDocument = { ...document, summary: { ...document.summary, title: document.summary.title + " edited" } };
  const secondFile = await sealAttachment(reopened, vault, documentId, 2, updatedFile);
  const secondDocument = await sealItem(reopened, vault, documentId, 2, updatedDocument);
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 1, envelope: { ...secondDocument, attachment: secondFile },
  })).status, 201);
  assert.equal((await signedIn.write(documentPath, "PUT", { expectedVersion: 2, envelope: null })).status, 201);
  assert.equal((await signedIn.get(filePath(3))).status, 403);
  assert.equal((await signedIn.get(filePath(1))).status, 200);
  const fourthFile = await sealAttachment(reopened, vault, documentId, 4, file);
  const fourthDocument = await sealItem(reopened, vault, documentId, 4, document);
  assert.equal((await signedIn.write(documentPath, "PUT", {
    expectedVersion: 3, envelope: { ...fourthDocument, attachment: fourthFile },
  })).status, 201);
  const fileHistory = await (await signedIn.get(documentPath)).json() as Revision[];
  assert.deepEqual(fileHistory.map(row => [row.version, row.hasAttachment ?? false]),
    [[4, true], [3, false], [2, true], [1, true]]);
  const latestWithFile = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string }>;
  assert.deepEqual(latestWithFile.find(row => row.id === documentId),
    { id: documentId, version: 4, envelope: fourthDocument, hasAttachment: true });
  assert.equal(JSON.stringify(fileHistory).includes(encrypted.data), false);
  const restoredFile = await (await signedIn.get(filePath(4))).json() as Envelope;
  assert.deepEqual(await openAttachment(reopened, vault, documentId, 4, restoredFile), file);

  const tag = "private-tag-" + randomUUID().slice(0, 12);
  const name = "private-collection-" + randomUUID();
  const query = "private-search-" + randomUUID();
  const organized = { summary: { type: "login", title, username, website, tags: [tag], favorite: true },
    secret: { password } };
  const fifth = await sealItem(reopened, vault, item, 5, organized);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 4, envelope: fifth })).status, 201);
  const organizationHistory = await (await signedIn.get(itemPath)).json() as Revision[];
  assert.deepEqual(await openItemSummary(reopened, vault, item, organizationHistory[0]!), organized.summary);
  assert.deepEqual(await openItemSummary(reopened, vault, item, organizationHistory[1]!),
    { type: "login", title, username, website });
  assert.equal(await openPassword(reopened, vault, item, organizationHistory[0]!), password);
  privateValues.push(tag, name, query);

  const collectionsPath = "/v1/vault/" + vault + "/collections";
  const saved = [{ name, query, tag, mode: "favorites" }];
  assert.equal((await send(collectionsPath)).status, 401);
  assert.equal(await (await signedIn.get(collectionsPath)).json(), null);
  const sealed = await sealCollections(reopened, vault, 1, saved);
  assert.equal((await signedIn.write(collectionsPath, "PUT", { expectedVersion: 0, sealed }, "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write(collectionsPath, "PUT", { expectedVersion: 0, sealed: saved })).status, 400);
  const collectionWrites = await Promise.all([
    signedIn.write(collectionsPath, "PUT", { expectedVersion: 0, sealed }),
    signedIn.write(collectionsPath, "PUT", { expectedVersion: 0, sealed }),
  ]);
  assert.deepEqual(collectionWrites.map(response => response.status).sort(), [200, 409]);
  const collectionRead = await signedIn.get(collectionsPath);
  assert.equal(collectionRead.headers.get("Cache-Control"), "no-store");
  const stored = await collectionRead.json() as SealedCollections;
  assert.equal(stored.version, 1);
  assert.deepEqual(await openCollections(reopened, vault, stored), saved);
  await assert.rejects(openCollections(reopened, randomUUID(), stored));
  await assert.rejects(openCollections(reopened, vault, { ...stored, version: 2 }));
  const changedCollection = Buffer.from(stored.sealed.data, "base64url");
  changedCollection[0]! ^= 1;
  await assert.rejects(openCollections(reopened, vault, {
    ...stored, sealed: { ...stored.sealed, data: changedCollection.toString("base64url") },
  }));

  const archivePath = itemPath + "/archive";
  assert.equal((await send(archivePath, { method: "PUT" })).status, 401);
  assert.equal((await signedIn.write(archivePath, "PUT", { expectedVersion: 5, archived: true },
    "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write(archivePath, "PUT", { expectedVersion: 4, archived: true })).status, 409);
  assert.equal((await signedIn.write(archivePath, "PUT", { expectedVersion: 5, archived: true })).status, 200);
  const archived = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string; archived?: true }>;
  assert.deepEqual(archived.find(row => row.id === item), { id: item, version: 5, envelope: fifth, archived: true });
  assert.equal((await signedIn.write(archivePath, "PUT", { expectedVersion: 5, archived: false })).status, 200);
  const restoredArchive = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as typeof archived;
  assert.deepEqual(restoredArchive.find(row => row.id === item), { id: item, version: 5, envelope: fifth });

  for (const subject of ["another-owner", "foreign-owner"]) {
    const other = await signIn(subject);
    assert.equal(await (await other.get("/v1/vault")).json(), null);
    assert.equal((await other.get(itemPath)).status, 403);
    assert.equal((await other.get(filePath(1))).status, 403);
    assert.equal((await other.write(archivePath, "PUT", { expectedVersion: 5, archived: true })).status, 403);
    assert.equal((await other.get(collectionsPath)).status, 403);
    assert.equal((await other.write(collectionsPath, "PUT", { expectedVersion: 1, sealed })).status, 403);
    assert.equal((await other.get("/v1/vault/" + vault + "/items")).status, 403);
    assert.equal((await other.write(itemPath, "PUT", { expectedVersion: 4, envelope: first })).status, 403);
  }
  assert.ok(issuer.tokenAttempts.every(attempt => attempt.validPkce));
  assert.equal((await signedIn.write("/v1/sign-out", "POST")).status, 200);
  assert.equal((await signedIn.get("/v1/vault")).status, 401);

  const storage = new DatabaseSync(path, { readOnly: true });
  try {
    const audit = storage.prepare("SELECT tenant, subject, action, status FROM vault_audit").all();
    assert.equal(audit.filter(row => row.action === "read_history" && row.status === 403).length, 2);
    assert.equal(audit.filter(row => row.action === "write_version" && row.status === 201).length, 4 * (2 + typedItems.length) + 1);
    assert.equal(audit.filter(row => row.action === "read_attachment" && row.status === 403).length, 3);
    const storedFiles = storage.prepare("SELECT data FROM attachments ORDER BY version").all();
    assert.equal(storedFiles.length, 3);
    for (const row of storedFiles) {
      const bytes = Buffer.from(row.data as Uint8Array);
      assert.equal(bytes.includes(filename), false);
      assert.equal(bytes.includes(fileMarker), false);
    }
    const storedCollections = storage.prepare("SELECT version, sealed FROM collections").all();
    assert.equal(storedCollections.length, 1);
    assert.equal(storedCollections[0]?.version, 1);
    const rows = storage.prepare("SELECT * FROM revisions").all();
    assert.equal(rows.length, 4 * (2 + typedItems.length) + 1);
    for (const copy of [JSON.stringify(audit), JSON.stringify(rows), JSON.stringify(storedCollections), await readFile(path), await readFile(path + "-wal")]) {
      for (const secret of privateValues) {
        assert.equal(copy.includes(secret), false);
      }
    }
  } finally {
    storage.close();
  }
});
