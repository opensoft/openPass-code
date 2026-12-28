import assert from "node:assert/strict";
import { fetchHibpCatalog, hibpCatalogUrl } from "../src/human-vault/web/hibp-catalog.mjs";
import { planHibpAudit } from "../src/human-vault/web/hibp-audit.mjs";

// Explicit, one-shot source qualification. No vault, account or password is read.
// The Origin header checks the response offered to the hosted QA browser.
const qaOrigin = "https://openpass-vault.opensoft.dev";
let requests = 0;
let responseBytes = null;
const catalog = await fetchHibpCatalog(async (url, options) => {
  assert.equal(url, hibpCatalogUrl);
  assert.equal(options.method, "GET");
  assert.equal(options.credentials, "omit");
  assert.equal(new URL(url).search, "");
  requests += 1;
  const response = await fetch(url, {
    ...options,
    headers: { ...options.headers, Origin: qaOrigin },
  });
  const allowedOrigin = response.headers.get("access-control-allow-origin");
  assert.ok(allowedOrigin === "*" || allowedOrigin === qaOrigin,
    "HIBP did not authorize the QA browser origin");
  const length = response.headers.get("content-length");
  responseBytes = length === null ? null : Number(length);
  return response;
});

const eligible = catalog.notices.find(notice => notice.held === null);
assert.ok(eligible, "The catalog has no eligible site notice");
const synthetic = [{ id: "synthetic-login", version: 1,
  summary: { type: "login", website: `https://${eligible.host}/login` } }];
const plan = planHibpAudit(catalog, synthetic, [], "synthetic-vault",
  Date.parse(catalog.fetchedAt));
assert.equal(plan.changes.length, 1);
assert.equal(plan.changes[0].record.matches.length, 1);
assert.equal(plan.held.length, 0);
assert.equal(requests, 1);

console.log(JSON.stringify({ fetchedAt: catalog.fetchedAt, requests, responseBytes,
  notices: catalog.notices.length,
  held: catalog.notices.filter(notice => notice.held !== null).length,
  syntheticMatches: plan.changes[0].record.matches.length }));
