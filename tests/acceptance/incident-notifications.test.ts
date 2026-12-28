import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { URL } from "node:url";
import { runInNewContext } from "node:vm";

const notices = await import(new URL("../../src/human-vault/web/incident-notifications.mjs", import.meta.url).href);
const token = "11111111-1111-4111-8111-111111111111";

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
    { state: "permission" });
  assert.equal(shown, undefined);
  assert.equal(prompts, 0, "an audit cannot request permission implicitly");
  assert.equal(await notices.requestBrowserIncidentPermission(notification), "granted");
  assert.equal(prompts, 1);
  assert.equal(await notices.browserIncidentRegistration({
    async getRegistration(scope: string) {
      assert.equal(scope, "/offline/");
      return { ...registration, active: {} };
    },
  }).then((value: unknown) => Boolean(value)), true);
  const result = await notices.showBrowserIncidentNotice(token, { registration, notification,
    newReceipt: () => "receipt_123" });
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
    registration, notification: { permission: "denied" },
  }), { state: "permission" });
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, {
    notification: { permission: "granted" },
  }), { state: "unsupported" });
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, {
    registration, notification: { permission: "granted" }, active: () => false,
  }), { state: "inactive" });
  assert.equal(sends, 0);
  let active = true;
  assert.deepEqual(await notices.showBrowserIncidentNotice(token, {
    registration: { async showNotification() { sends++; active = false; } },
    notification: { permission: "granted" }, active: () => active,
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
          { receipt: "receipt_123" } }) }));
    },
  };
  assert.equal(await notices.requestAndroidIncidentPermission({ bridge }), "granted");
  assert.deepEqual(await notices.showAndroidIncidentNotice(token, { bridge }),
    { state: "accepted", receipt: "receipt_123" });
  const permissionMessage = sent.at(0);
  const noticeMessage = sent.at(1);
  assert.ok(permissionMessage && noticeMessage);
  assert.deepEqual(Object.keys(permissionMessage).sort(), ["action", "request"]);
  assert.deepEqual(Object.keys(noticeMessage).sort(), ["action", "request", "token"]);
  assert.equal(noticeMessage.token, token);
  assert.equal(JSON.stringify(sent).includes("example.test"), false);
  await assert.rejects(notices.showAndroidIncidentNotice("example.test", { bridge }), /token/);
  assert.equal(sent.length, 2);
  const denied = { postMessage(data: string) {
    const request = JSON.parse(data);
    queueMicrotask(() => denied.onmessage?.({ data: JSON.stringify({ request: request.request,
      value: { permission: "denied" } }) }));
  }, onmessage: undefined as undefined | ((event: { data: string }) => void) };
  assert.equal(await notices.requestAndroidIncidentPermission({ bridge: denied }), "denied");
  assert.deepEqual(await notices.showAndroidIncidentNotice(token, { bridge, active: () => false }),
    { state: "inactive" });
  assert.deepEqual(await notices.showAndroidIncidentNotice(token, { bridge: null }),
    { state: "unsupported" });
  assert.equal(sent.length, 2);
});

test("a notification click opens only the sign-in entry point", async () => {
  const source = await readFile(new URL("../../src/human-vault/web/offline-worker.js", import.meta.url), "utf8");
  const handlers = new Map<string, (event: unknown) => void>();
  let opened = "";
  let focused = 0;
  const home = { url: "https://vault.example.test/", async focus() { focused++; } };
  const self = { location: { origin: "https://vault.example.test" },
    addEventListener(name: string, handler: (event: unknown) => void) { handlers.set(name, handler); },
    clients: { async matchAll() { return [home]; }, async openWindow(path: string) { opened = path; } },
  };
  runInNewContext(source, { self, URL });
  let waited: Promise<unknown> | undefined;
  let closed = 0;
  const click = { notification: { close() { closed++; } },
    waitUntil(task: Promise<unknown>) { waited = task; } };
  handlers.get("notificationclick")?.(click);
  await waited;
  assert.equal(closed, 1);
  assert.equal(focused, 1);
  assert.equal(opened, "");
  self.clients.matchAll = async () => [];
  handlers.get("notificationclick")?.(click);
  await waited;
  assert.equal(opened, "/");
});
