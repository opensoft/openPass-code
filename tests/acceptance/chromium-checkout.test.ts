
import assert from "node:assert/strict";
import { test } from "node:test";

interface Sender {
  tab: { id: number };
  frameId: number;
  origin: string;
  url: string;
}

interface Injection {
  target: { tabId: number; documentIds?: string[] };
  args: unknown[];
}

type External = (message: unknown, sender: Sender, reply: (result: unknown) => void) => boolean;

test("checkout approval binds the vault tab and consumes one request for the selected document", async t => {
  let external: External;
  let earlyDescription: Promise<unknown> | undefined;
  let refuseCheckoutStorage = false;
  const closedTabs: number[] = [];

  let currentDocument = "selected-document";
  let loginMode = false;
  const login = { kind: "login", fields: ["username", "password"], rules: { min: 1, max: 400 } };
  const pageLogin = { username: "synthetic-account", password: "synthetic-password" };
  const checkoutOrigin = "https://shop.example";
  const vaultOrigin = "https://127.0.0.1:8443";
  const operations: Injection[] = [];
  const state = new Map<string, unknown>();
  const stub = {
    action: {
      async setBadgeText() {},
      async setBadgeBackgroundColor() {},
      async setTitle() {},
    },
    permissions: { onAdded: { addListener() {} }, onRemoved: { addListener() {} } },
    runtime: {
      onMessage: { addListener() {} },
      onConnect: { addListener() {} },
      onMessageExternal: { addListener(listener: External) { external = listener; } },
    },
    storage: {
      local: { async get() { return {}; } },
      session: {
        async set(record: Record<string, unknown>) {
          if (refuseCheckoutStorage && "pendingCheckout" in record) throw new Error("Fixture checkout storage unavailable");
          for (const [key, value] of Object.entries(record)) state.set(key, value);
        },
        async get(key: string) { return { [key]: state.get(key) }; },
        async remove(key: string) { state.delete(key); },
      },
    },
    tabs: {
      onRemoved: { addListener() {} },
      onUpdated: { addListener() {} },
      onActivated: { addListener() {} },
      async create({ url, windowId }: { url: string; windowId: number }) {
        assert.equal(windowId, 1);
        const target = new URL(url);
        assert.equal(target.origin, vaultOrigin);
        assert.equal(target.pathname, "/");
        const nonce = /^#checkout=([0-9a-f-]{36})$/.exec(target.hash)?.[1];
        assert.ok(nonce);
        earlyDescription = new Promise(resolve => external({ type: "describe", nonce },
          { tab: { id: 8 }, frameId: 0, origin: vaultOrigin, url }, resolve));
        return { id: 8 };
      },
      async update(tabId: number, options: { active?: boolean }) {
        assert.equal(tabId, 7);
        assert.deepEqual(options, { active: true });
      },
      async remove(tabId: number) { closedTabs.push(tabId); },
    },
    scripting: {
      async getRegisteredContentScripts() { return []; },
      async executeScript(options: Injection) {
        operations.push(options);
        if (!options.target.documentIds) {
          return [{ documentId: currentDocument, result: { fields: { "shipping-address": ["line1"], "payment-card": ["number"] } } }];
        }
        if (options.target.documentIds[0] !== currentDocument) throw new Error("Selected document no longer exists");


        if (options.args.length === 1) return [{ documentId: currentDocument, result: loginMode ? login : null }];
        const request = options.args[1] as { type?: string };
        if (request.type === "capture") return [{ documentId: currentDocument, result: pageLogin }];
        return [{ documentId: currentDocument, result: { filled: 1 } }];
      },
    },
  };
  Object.defineProperty(globalThis, "chrome", { configurable: true, value: stub });
  t.after(() => Reflect.deleteProperty(globalThis, "chrome"));
  const { beginCheckout } = await import(new URL("../../extensions/chromium/worker.mjs", import.meta.url).href);
  const tab = { id: 7, url: checkoutOrigin + "/checkout", windowId: 1 };
  const sender = { tab: { id: 8 }, frameId: 0, origin: vaultOrigin, url: vaultOrigin + "/" };
  const request = (message: unknown, from = sender) => new Promise(resolve => external(message, from, resolve));
  async function start() {
    assert.equal(await beginCheckout(tab), true);
    assert.ok(await earlyDescription, "The approval page can ask for its description during tab creation");
    return (state.get("pendingCheckout") as { nonce: string }).nonce;
  }
  const nonce = await start();
  assert.equal(await request({ type: "describe", nonce }, { ...sender, tab: { id: 9 } }), null);
  assert.equal(await request({ type: "describe", nonce }, { ...sender, frameId: 1 }), null);
  assert.equal(await request({ type: "describe", nonce }, { ...sender, origin: checkoutOrigin }), null);
  assert.equal(await request({ type: "describe", nonce }, { ...sender, url: vaultOrigin + "/unrelated" }), null);
  assert.deepEqual(await request({ type: "describe", nonce }), {
    origin: checkoutOrigin, fields: { "shipping-address": ["line1"], "payment-card": ["number"] },
  });
  assert.equal(await request({ type: "fill", nonce, kind: "payment-card", values: { securityCode: "synthetic" } }), null);
  assert.equal(operations.length, 2);
  const fill = { type: "fill", nonce, kind: "shipping-address", values: { line1: "100 Example St" } };
  assert.deepEqual(await Promise.all([request(fill), request(fill)]), [{ filled: 1 }, null]);
  assert.deepEqual(operations[2]!.target, { tabId: 7, documentIds: ["selected-document"] });
  assert.equal(operations[2]!.args[0], checkoutOrigin);

  const retry = await start();
  currentDocument = "different-document";
  assert.equal(await request({ ...fill, nonce: retry }), null);

  assert.equal(await request({ type: "describe", nonce: retry }), null);

  loginMode = true;
  const captureNonce = await start();
  assert.deepEqual(await request({ type: "describe", nonce: captureNonce }), {
    origin: checkoutOrigin,
    fields: { "shipping-address": ["line1"], "payment-card": ["number"], login: login.fields },
    login: { kind: "login", rules: login.rules },
  });
  const capture = { type: "capture", nonce: captureNonce, kind: "login" };
  assert.equal(await request({ ...capture, kind: "new-password" }), null);
  assert.equal(await request(capture, { ...sender, frameId: 1 }), null);
  assert.equal(await request({ ...capture, type: "fill", values: { username: "fixture" } }), null);
  assert.deepEqual(await Promise.all([request(capture), request(capture)]), [pageLogin, null]);
  assert.deepEqual(operations.at(-1)?.target, { tabId: 7, documentIds: ["different-document"] });
  assert.deepEqual(operations.at(-1)?.args, [checkoutOrigin, { type: "capture", kind: "login", values: undefined }]);

  const staleCapture = await start();
  const pending = state.get("pendingCheckout") as { expires: number };
  pending.expires = 0;
  assert.equal(await request({ ...capture, nonce: staleCapture }), null);

  refuseCheckoutStorage = true;
  await assert.rejects(beginCheckout(tab), /Fixture checkout storage unavailable/);
  assert.deepEqual(closedTabs, [8]);
  assert.equal(await earlyDescription, null);
  assert.equal(state.get("pendingCheckout"), pending);
});

test("Chrome site access commits the exact site approval after the popup closes", async t => {
  const site = "https://127.0.0.2:51101";
  const otherPort = "https://127.0.0.2:51102";
  const host = "https://127.0.0.2/*";
  const popup = "chrome-extension://fixture/popup.html";
  const session = new Map<string, unknown>();
  const installed: string[] = [];
  let activeUrl = site + "/";
  let allowed = false;
  let receive: (message: object, sender: { url: string }, reply: (result: unknown) => void) => boolean | undefined;
  let grant!: () => void;
  let record: (origins: string[]) => void;
  const recorded = new Promise<string[]>(resolve => { record = resolve; });
  const stub = {
    action: { async setBadgeText() {}, async setBadgeBackgroundColor() {}, async setTitle() {} },
    runtime: {
      getURL() { return popup; },
      onMessage: { addListener(listener: typeof receive) { receive = listener; } },
      onConnect: { addListener() {} },
    },
    tabs: {
      async query({ active, windowId }: { active: boolean; windowId: number }) {
        return active && windowId === 5 ? [{ id: 7, url: activeUrl }] : [];
      },
      async get() { return { id: 7, url: activeUrl, active: true }; },
      onRemoved: { addListener() {} },
      onUpdated: { addListener() {} },
      onActivated: { addListener() {} },
    },
    permissions: {
      async contains({ origins }: { origins: string[] }) { return allowed && origins[0] === host; },
      onAdded: { addListener(listener: typeof grant) { grant = listener; } },
      onRemoved: { addListener() {} },
    },
    storage: {
      local: {
        async get() { return {}; },
        async set({ loginPromptOrigins }: { loginPromptOrigins: string[] }) { record(loginPromptOrigins); },
      },
      session: {
        async get(key: string) { return { [key]: session.get(key) }; },
        async set(value: Record<string, unknown>) {
          for (const [key, entry] of Object.entries(value)) session.set(key, entry);
        },
        async remove(key: string) { session.delete(key); },
      },
    },
    scripting: {
      async getRegisteredContentScripts() { return []; },
      async registerContentScripts() {},
      async executeScript({ files }: { files: string[] }) { installed.push(...files); },
    },
  };
  Object.defineProperty(globalThis, "chrome", { configurable: true, value: stub });
  t.after(() => Reflect.deleteProperty(globalThis, "chrome"));
  const module = new URL("../../extensions/chromium/vault-popup-worker.mjs?site-approval", import.meta.url);
  const { installVaultPopup } = await import(module.href);
  installVaultPopup("https://127.0.0.1:8443");

  const begin = (origin: string, id: string, windowId = 5) => new Promise(resolve =>
    receive({ type: "begin-site-approval", origin, id, windowId }, { url: popup }, resolve));
  assert.deepEqual(await begin(site, "wrong-window", 8), { error: "Return to the original site and try again." });
  assert.deepEqual(await begin(site, "first"), {});
  assert.equal(installed.length, 0);
  activeUrl = otherPort + "/";
  allowed = true;
  grant();
  assert.deepEqual(await begin(site, "stale"), { error: "Return to the original site and try again." });
  assert.equal(installed.length, 0);
  assert.equal(session.size, 0);

  activeUrl = site + "/";
  allowed = false;
  assert.deepEqual(await begin(site, "second"), {});
  assert.equal(installed.length, 0);
  // No popup port or callback remains when Chrome grants the optional host permission.
  allowed = true;
  grant();
  assert.deepEqual(await recorded, [site]);
  await begin(otherPort, "flush");
  assert.deepEqual(installed, ["site-offer.js"]);
  assert.equal(session.size, 0);
});
