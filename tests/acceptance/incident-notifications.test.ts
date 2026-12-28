import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { URL } from "node:url";
import { runInNewContext } from "node:vm";

const notices = await import(new URL("../../src/human-vault/web/incident-notifications.mjs", import.meta.url).href);
const token = "11111111-1111-4111-8111-111111111111";
const target = "22222222-2222-4222-8222-222222222222";

test("browser target stays stable in origin-local transactional storage", async () => {
  let stored: string | undefined;
  let writes = 0;
  const connection = {
    createObjectStore(name: string) { assert.equal(name, "installation"); },
    close() {},
    transaction(name: string, mode: string) {
      assert.equal(name, "installation");
      assert.equal(mode, "readwrite");
      const transaction: {
        oncomplete?: () => void; onabort?: () => void; error?: Error;
        abort: () => void; objectStore: (name: string) => unknown;
      } = {
        abort() { transaction.onabort?.(); },
        objectStore(storeName: string) {
          assert.equal(storeName, "installation");
          return {
            get(key: string) {
              assert.equal(key, "browser");
              const request: { result: string | undefined; onsuccess?: () => void } = { result: stored };
              queueMicrotask(() => {
                request.onsuccess?.();
                queueMicrotask(() => transaction.oncomplete?.());
              });
              return request;
            },
            put(value: string, key: string) {
              assert.equal(key, "browser");
              stored = value;
              writes++;
            },
          };
        },
      };
      return transaction;
    },
  };
  const database = { open(name: string, version: number) {
    assert.equal(name, "openpass-incident-target-v1");
    assert.equal(version, 1);
    const request: { result: typeof connection; onupgradeneeded?: () => void;
      onsuccess?: () => void } = { result: connection };
    queueMicrotask(() => {
      request.onupgradeneeded?.();
      request.onsuccess?.();
    });
    return request;
  } };
  assert.equal(await notices.browserIncidentTargetId({ database, newId: () => target }), target);
  assert.equal(await notices.browserIncidentTargetId({ database, newId: () => {
    throw new Error("Stable target was regenerated");
  } }), target);
  assert.equal(writes, 1);
  stored = "corrupt";
  assert.equal(await notices.browserIncidentTargetId({ database, newId: () => target }), target);
  assert.equal(writes, 2);
  stored = undefined;
  await assert.rejects(notices.browserIncidentTargetId({ database, newId: () => "bad" }),
    /Invalid browser notification target/);
  assert.equal(await notices.browserIncidentTargetId({ database: null }), null);
});

test("browser notices require permission and contain only generic text and an opaque tag", async () => {
  let permission = "default";
  let prompts = 0;
  const notification = {
    get permission() { return permission; },
    async requestPermission() { prompts++; permission = "granted"; return permission; },
  };
  let shown: unknown;
  const registration = { async showNotification(title: string, options: unknown) {
    shown = { title, options };
  } };
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, { registration, notification }),
    { state: "inactive" });
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, {
    registration, notification, allowed: () => true,
  }),
    { state: "permission" });
  assert.equal(shown, undefined);
  assert.equal(prompts, 0, "an audit cannot request permission implicitly");
  assert.equal(await notices.requestBrowserIncidentPermission(notification), "granted");
  assert.equal(prompts, 1);
  assert.equal(await notices.browserIncidentRegistration({
    async getRegistration(scope: string) {
      assert.equal(scope, "/");
      return { ...registration, scope: "https://vault.example.test/",
        active: { scriptURL: "https://vault.example.test/incident-worker.js" } };
    },
  }, "https://vault.example.test").then((value: unknown) => Boolean(value)), true);
  const installed = await notices.installBrowserIncidentWorker({
    async register(script: string, options: unknown) {
      assert.equal(script, "/incident-worker.js");
      assert.deepEqual(options, { scope: "/", updateViaCache: "none" });
      return { ...registration, scope: "https://vault.example.test/",
        active: { scriptURL: "https://vault.example.test/incident-worker.js" } };
    },
  }, "https://vault.example.test");
  assert.ok(installed);
  assert.equal(await notices.browserIncidentRegistration({
    async getRegistration() { return { ...installed,
      active: { scriptURL: "https://vault.example.test/other-worker.js" } }; },
  }, "https://vault.example.test"), null);
  const result = await notices.showBrowserIncidentNotice(token, { registration, notification,
    allowed: () => true, newReceipt: () => "receipt_123" });
  assert.deepEqual(result, { state: "accepted", receipt: "receipt_123" });
  assert.deepEqual(shown, { title: "openPass", options: {
    body: "openPass has a security notice to review.",
    tag: "openpass-security-" + token, renotify: false,
  } });
  assert.equal(JSON.stringify(shown).includes("example.test"), false);
  assert.equal(await notices.requestBrowserIncidentPermission(notification), "granted");
  assert.equal(prompts, 1);
  assert.throws(() => notices.incidentNoticeTag("https://example.test"), /token/);
});

test("browser denial, unavailable worker and lost unlock refuse a send", async () => {
  let sends = 0;
  const registration = { async showNotification() { sends++; } };
  assert.equal(await notices.requestBrowserIncidentPermission({ permission: "denied" }), "denied");
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, {
    registration, notification: { permission: "denied" }, allowed: () => true,
  }), { state: "permission" });
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, {
    notification: { permission: "granted" }, allowed: () => true,
  }), { state: "unsupported" });
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, {
    registration, notification: { permission: "granted" }, active: () => false,
    allowed: () => true,
  }), { state: "inactive" });
  assert.equal(sends, 0);
  let active = true;
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, {
    registration: { async showNotification() { sends++; active = false; } },
    notification: { permission: "granted" }, active: () => active, allowed: () => true,
  }), { state: "unconfirmed" });
  assert.equal(sends, 1, "a lost response is not recorded as delivered");
});

test("Android bridge accepts only an opaque token and refuses denied permission", async () => {
  const sent: Array<Record<string, string>> = [];
  const bridge: { onmessage?: (event: { data: string }) => void; postMessage: (data: string) => void } = {
    postMessage(data) {
      const request = JSON.parse(data);
      sent.push(request);
      queueMicrotask(() => bridge.onmessage?.({ data: JSON.stringify({ request: request.request,
        value: request.action === "permission" ? { permission: "granted" } :
          request.action === "target" ? { target } :
          { receipt: "receipt_123" } }) }));
    },
  };
  assert.equal(await notices.androidIncidentTargetId({ bridge }), target);
  assert.equal(await notices.requestAndroidIncidentPermission({ bridge }), "granted");
  assert.deepEqual(await notices.showAndroidIncidentNotice(token, { bridge }),
    { state: "inactive" });
  assert.deepEqual(await notices.showAndroidIncidentNotice(token, { bridge, allowed: () => true }),
    { state: "accepted", receipt: "receipt_123" });
  const targetMessage = sent.at(0);
  const permissionMessage = sent.at(1);
  const noticeMessage = sent.at(2);
  assert.ok(targetMessage);
  assert.ok(permissionMessage && noticeMessage);
  assert.deepEqual(Object.keys(targetMessage).sort(), ["action", "request"]);
  assert.equal(targetMessage.action, "target");
  assert.deepEqual(Object.keys(permissionMessage).sort(), ["action", "request"]);
  assert.deepEqual(Object.keys(noticeMessage).sort(), ["action", "request", "token"]);
  assert.equal(noticeMessage.token, token);
  assert.equal(JSON.stringify(sent).includes("example.test"), false);
  await assert.rejects(notices.showAndroidIncidentNotice("example.test", {
    bridge, allowed: () => true,
  }), /token/);
  assert.equal(sent.length, 3);
  const denied = { postMessage(data: string) {
    const request = JSON.parse(data);
    queueMicrotask(() => denied.onmessage?.({ data: JSON.stringify({ request: request.request,
      value: { permission: "denied" } }) }));
  }, onmessage: undefined as undefined | ((event: { data: string }) => void) };
  assert.equal(await notices.requestAndroidIncidentPermission({ bridge: denied }), "denied");
  assert.deepEqual(await notices.showAndroidIncidentNotice(token, {
    bridge, active: () => false, allowed: () => true,
  }),
    { state: "inactive" });
  assert.deepEqual(await notices.showAndroidIncidentNotice(token, {
    bridge: null, allowed: () => true,
  }),
    { state: "unsupported" });
  assert.equal(sent.length, 3);
});

test("Android review reads notification status without requesting permission", async () => {
  const actions: string[] = [];
  const bridge: { onmessage?: (event: { data: string }) => void; postMessage: (data: string) => void } = {
    postMessage(data) {
      const request = JSON.parse(data);
      actions.push(request.action);
      queueMicrotask(() => bridge.onmessage?.({ data: JSON.stringify({ request: request.request,
        value: { permission: "granted" } }) }));
    },
  };
  assert.equal(await notices.androidIncidentPermissionStatus({ bridge }), "granted");
  assert.deepEqual(actions, ["status"]);
  assert.equal(await notices.androidIncidentPermissionStatus({ bridge: null }), "unsupported");
});

test("a notification click opens only the sign-in entry point", async () => {
  const source = await readFile(new URL("../../src/human-vault/web/incident-worker.js", import.meta.url), "utf8");
  const handlers = new Map<string, (event: unknown) => void>();
  let opened = "";
  let focused = 0;
  let navigated = "";
  const route = "https://vault.example.test/?security=review";
  const home = { url: "https://vault.example.test/", async focus() { focused++; },
    async navigate(url: string) { navigated = url; return home; } };
  const self = { location: { origin: "https://vault.example.test" },
    addEventListener(name: string, handler: (event: unknown) => void) { handlers.set(name, handler); },
    clients: { async matchAll() { return [home]; }, async openWindow(path: string) { opened = path; } },
  };
  runInNewContext(source, { self, URL });
  assert.equal(handlers.has("fetch"), false);
  let waited: Promise<unknown> | undefined;
  let closed = 0;
  const click = { notification: { close() { closed++; } },
    waitUntil(task: Promise<unknown>) { waited = task; } };
  handlers.get("notificationclick")?.(click);
  await waited;
  assert.equal(closed, 1);
  assert.equal(focused, 1);
  assert.equal(opened, "");
  assert.equal(navigated, route);
  self.clients.matchAll = async () => [];
  handlers.get("notificationclick")?.(click);
  await waited;
  assert.equal(opened, route);
});
