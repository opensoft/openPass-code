import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium } from "playwright";

const origin = "https://127.0.0.1:8443";
const code = "A".repeat(43);
const offer = "60be53c1-29ac-487d-bf8a-c65db3b337b4";

test("family benefit page separates pairing, offer, acceptance and removal", { timeout: 30_000 }, async t => {
  const html = await readFile(new URL("../../src/human-vault/web/family-benefit.html", import.meta.url), "utf8");
  const script = await readFile(new URL("../../src/human-vault/web/family-benefit.mjs", import.meta.url), "utf8");
  const browser = await chromium.launch({
    ...(process.env.OPENPASS_TEST_BRAVE_PATH ? { executablePath: process.env.OPENPASS_TEST_BRAVE_PATH } : { channel: "chromium" }),
    headless: true, args: ["--ignore-certificate-errors"],
  });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const state = { side: "work", phase: "unpaired" };
  const writes = [];
  await page.route(origin + "/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const json = (status, body) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
    if (path === "/family/benefit/") return route.fulfill({ status: 200, contentType: "text/html", body: html });
    if (path === "/assets/family-benefit.mjs") {
      return route.fulfill({ status: 200, contentType: "text/javascript", body: script });
    }
    if (path === "/assets/vault.css") return route.fulfill({ status: 200, contentType: "text/css", body: "" });
    if (path === "/v1/session") return json(200, { csrf: "fixture-csrf" });
    if (path === "/v1/family-benefit" && request.method() === "GET") return json(200, state);
    if (request.method() !== "POST" || request.headers()["x-csrf-token"] !== "fixture-csrf") return json(403, {});
    const body = request.postDataJSON();
    writes.push({ path, body });
    if (path === "/v1/family-benefit/pair") {
      assert.deepEqual(body, {});
      return json(201, { code, expiresAt: Date.now() + 600_000 });
    }
    if (path === "/v1/family-benefit/pair/redeem") {
      assert.deepEqual(body, { code });
      Object.assign(state, { phase: "available", pairing: "self-service" });
      return json(201, {});
    }
    if (path === "/v1/family-benefit/offer") {
      assert.deepEqual(body, {});
      Object.assign(state, { phase: "pending", id: offer, expiresAt: Date.now() + 48 * 60 * 60_000 });
      return json(201, {});
    }
    if (path === "/v1/family-benefit/accept") {
      assert.deepEqual(body, { id: offer });
      state.phase = "active";
      delete state.expiresAt;
      return json(200, {});
    }
    if (path === "/v1/family-benefit/pair/unlink") {
      assert.deepEqual(body, {});
      Object.assign(state, { phase: "unpaired" });
      delete state.pairing;
      delete state.id;
      return json(200, {});
    }
    return json(400, {});
  });

  const open = async () => page.goto(origin + "/family/benefit/");
  await open();
  await page.getByRole("button", { name: "Create pairing code" }).click();
  await page.getByText("Pairing code: " + code, { exact: false }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Offer family benefit" }).isVisible(), false);

  state.side = "personal";
  await open();
  await page.getByRole("textbox", { name: "Pairing code from your work account" }).fill(code);
  await page.getByRole("button", { name: "Link accounts" }).click();
  await page.getByRole("button", { name: "Remove account link" }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Accept family benefit" }).isVisible(), false);

  state.side = "work";
  await open();
  await page.getByRole("button", { name: "Offer family benefit" }).click();
  await page.getByText("Family benefit offered.", { exact: false }).waitFor();
  state.side = "personal";
  await open();
  await page.getByRole("button", { name: "Accept family benefit" }).click();
  await page.getByText("Family benefit active.", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Remove account link" }).click();
  await page.getByText("No work and personal accounts are linked.", { exact: true }).waitFor();
  assert.deepEqual(writes.map(entry => entry.path), [
    "/v1/family-benefit/pair", "/v1/family-benefit/pair/redeem", "/v1/family-benefit/offer",
    "/v1/family-benefit/accept", "/v1/family-benefit/pair/unlink",
  ]);
});
