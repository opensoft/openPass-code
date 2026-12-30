import assert from "node:assert/strict";
import { test } from "node:test";

const { checkHibpSnapshot, currentHibpSnapshot, fetchHibpCatalog, hibpCatalogUrl,
  hibpIncidentReport, parseHibpCatalog, readHibpSnapshot, removeHibpSnapshot,
  replaceHibpSnapshot } = await import(
  new URL("../../src/human-vault/web/hibp-catalog.mjs", import.meta.url).href);
const fetchedAt = Date.parse("2026-12-28T00:00:00Z");
const breach = (changes: Record<string, unknown> = {}) => ({
  Name: "Example", Title: "Example Service", Domain: "Example.test", BreachDate: "2024-01-02",
  AddedDate: "2024-02-03T10:20:30Z", ModifiedDate: "2025-03-04T11:22:33Z",
  DataClasses: ["Email addresses", "Passwords"], Description: "<script>untrusted()</script>",
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false, ...changes,
});
const parse = (rows: unknown[]) => parseHibpCatalog(JSON.stringify(rows), fetchedAt);

test("HIBP full catalog keeps stable identities, corrections and controlled text only", () => {
  const catalog = parse([breach({ Name: "Later", ModifiedDate: "2025-03-05T11:22:33Z" }), breach()]);
  assert.deepEqual(catalog.notices.map((notice: { name: string }) => notice.name), ["Example", "Later"]);
  assert.equal(catalog.notices[0].host, "example.test");
  assert.equal(catalog.notices[0].revision, Date.parse("2025-03-04T11:22:33Z") / 1000);
  assert.equal(JSON.stringify(catalog).includes("<script>"), false);
  assert.deepEqual(hibpIncidentReport(catalog.notices[0]), {
    source: "Have I Been Pwned", notice: "Example",
    revision: Date.parse("2025-03-04T11:22:33Z") / 1000,
    reportedOn: "2024-02-03", host: "example.test", state: "active", types: ["credentials"],
  });
  assert.equal(parse([breach({ DataClasses: ["Email addresses"] })]).notices[0].types[0], "identity");
  assert.throws(() => hibpIncidentReport({ ...catalog.notices[0], revision: 2 }));
});

test("HIBP uncertain and non-site records cannot create actionable reports", () => {
  for (const [field, value] of [["IsVerified", false], ["IsFabricated", true],
    ["IsSensitive", true], ["IsRetired", true], ["IsSpamList", true],
    ["IsMalware", true], ["IsStealerLog", true], ["Domain", ""]] as const) {
    const notice = parse([breach({ [field]: value })]).notices[0];
    assert.notEqual(notice.held, null, field);
    assert.equal(hibpIncidentReport(notice), null);
  }
});

test("HIBP catalog rejects incomplete, duplicate, malformed and future-dated responses", () => {
  assert.throws(() => parse([]));
  assert.throws(() => parse([breach(), breach({ Title: "Another title" })]));
  assert.throws(() => parse([breach({ IsVerified: "yes" })]));
  assert.throws(() => parse([breach({ ModifiedDate: "2023-01-01T00:00:00Z" })]));
  assert.throws(() => parse([breach({ AddedDate: "2024-02-30T10:20:30Z" })]));
  assert.throws(() => parse([breach({ ModifiedDate: "2027-01-01T00:00:00Z" })]));
});

test("HIBP fetch sends one credential-free, unfiltered full-catalog request", async () => {
  const calls: { url: string; options: RequestInit }[] = [];
  const fetcher = async (url: string, options: RequestInit) => {
    calls.push({ url, options });
    return new Response(JSON.stringify([breach()]), { headers: { "content-type": "application/json" } });
  };
  const catalog = await fetchHibpCatalog(fetcher, fetchedAt);
  assert.equal(catalog.notices.length, 1);
  assert.equal(calls.length, 1);
  const first = calls[0];
  if (!first) throw new Error("Expected one catalog request");
  assert.equal(first.url, hibpCatalogUrl);
  assert.equal(new URL(first.url).search, "");
  assert.ok(first.options.signal instanceof AbortSignal);
  const { signal, ...request } = first.options;
  assert.deepEqual(request, { method: "GET", credentials: "omit", redirect: "error",
    referrerPolicy: "no-referrer", cache: "no-store", headers: { accept: "application/json" } });
  assert.equal(JSON.stringify(calls).includes("example.test"), false);
  await assert.rejects(fetchHibpCatalog(async () => new Response("[]", {
    headers: { "content-type": "text/plain" },
  }), fetchedAt));
  await assert.rejects(fetchHibpCatalog(async () => new Response("[]", {
    headers: { "content-type": "application/json", "content-length": "10485761" },
  }), fetchedAt));
  await assert.rejects(fetchHibpCatalog(async () => new Response(new Uint8Array(10 * 1024 * 1024 + 1), {
    headers: { "content-type": "application/json" },
  }), fetchedAt));
});

test("HIBP fetch aborts when the unlocked audit is cancelled", async () => {
  const external = new AbortController();
  let requestSignal: AbortSignal | undefined;
  const pending = fetchHibpCatalog(async (_url: string, options: RequestInit) => {
    requestSignal = options.signal ?? undefined;
    return new Promise<Response>((_resolve, reject) => {
      requestSignal?.addEventListener("abort", () => reject(new Error("catalog fetch aborted")),
        { once: true });
    });
  }, fetchedAt, external.signal);
  external.abort();
  await assert.rejects(pending, /catalog fetch aborted/);
  assert.equal(requestSignal?.aborted, true);
});

test("HIBP keeps one local public snapshot and refuses stale or corrupted cache data", async () => {
  const responses = new Map<string, Response>();
  const storage = { open: async (name: string) => {
    assert.equal(name, "openpass-hibp-catalog-v1");
    return {
      match: async (url: string) => responses.get(url)?.clone(),
      put: async (url: string, response: Response) => { responses.set(url, response.clone()); },
      delete: async (url: string) => responses.delete(url),
    };
  } };
  const origin = "https://openpass.example.test";
  assert.equal(await readHibpSnapshot(storage, origin), null);
  const first = parse([breach()]);
  await replaceHibpSnapshot(first, storage, origin);
  assert.deepEqual(await readHibpSnapshot(storage, origin), first);
  assert.equal(currentHibpSnapshot(first, fetchedAt + 48 * 60 * 60 * 1000 - 1), first);
  assert.equal(currentHibpSnapshot(first, fetchedAt + 48 * 60 * 60 * 1000), null);
  const second = parse([breach({ Name: "Corrected", ModifiedDate: "2025-03-05T11:22:33Z" })]);
  await replaceHibpSnapshot(second, storage, origin);
  assert.equal(responses.size, 1);
  assert.deepEqual(await readHibpSnapshot(storage, origin), second);
  assert.equal(JSON.stringify(await readHibpSnapshot(storage, origin)).includes("<script>"), false);
  await assert.rejects(replaceHibpSnapshot({ ...second, source: "untrusted" }, storage, origin));
  assert.deepEqual(await readHibpSnapshot(storage, origin), second);
  const address = [...responses.keys()][0]!;
  responses.set(address, new Response("{malformed"));
  assert.equal(await readHibpSnapshot(storage, origin), null);
  responses.set(address, new Response(JSON.stringify({ ...second, source: "untrusted" })));
  assert.equal(await readHibpSnapshot(storage, origin), null);
  responses.set(address, new Response(JSON.stringify({ ...second,
    fetchedAt: "2026-99-99T00:00:00.000Z" })));
  assert.equal(await readHibpSnapshot(storage, origin), null,
    "an invalid cached date must allow a fresh authorized catalog fetch");
  await replaceHibpSnapshot(second, storage, origin);
  assert.deepEqual(await readHibpSnapshot(storage, origin), second);
  await removeHibpSnapshot(storage, origin);
  assert.equal(await readHibpSnapshot(storage, origin), null);
  assert.throws(() => checkHibpSnapshot({ ...first, notices: [first.notices[0], first.notices[0]] }));
});
