import { isCalendarDate } from "./item-types.mjs";

export const hibpCatalogUrl = "https://haveibeenpwned.com/api/v3/breaches";
export const hibpAttributionUrl = "https://haveibeenpwned.com/";
const source = "Have I Been Pwned";
const maxCatalogBytes = 10 * 1024 * 1024;
const maxNotices = 10_000;
const maxSnapshotAgeMs = 48 * 60 * 60 * 1000;
const snapshotCache = "openpass-hibp-catalog-v1";
const snapshotPath = "/.openpass/hibp-current";
const hostPattern = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const flagNames = ["IsVerified", "IsFabricated", "IsSensitive", "IsRetired", "IsSpamList",
  "IsMalware", "IsStealerLog"];
const holdReasons = new Set([null, "unmatched-domain", "unverified", "fabricated", "sensitive",
  "retired", "spam-list", "malware", "stealer-log"]);

function label(value, limit) {
  return typeof value === "string" && value.length > 0 && value.length <= limit &&
    !/[\u0000-\u001f\u007f]/u.test(value);
}

function utcSecond(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) return;
  const parsed = Date.parse(value);
  if (Number.isFinite(parsed) && new Date(parsed).toISOString() === value.replace(/Z$/, ".000Z")) {
    return parsed;
  }
}

function holdReason(raw, host) {
  if (!hostPattern.test(host)) return "unmatched-domain";
  if (!raw.IsVerified) return "unverified";
  if (raw.IsFabricated) return "fabricated";
  if (raw.IsSensitive) return "sensitive";
  if (raw.IsRetired) return "retired";
  if (raw.IsSpamList) return "spam-list";
  if (raw.IsMalware) return "malware";
  if (raw.IsStealerLog) return "stealer-log";
  return null;
}

function normalizeNotice(raw, fetchedAt) {
  if (!raw || !label(raw.Name, 128) || !label(raw.Title, 512) ||
      typeof raw.Domain !== "string" || raw.Domain.length > 253 ||
      flagNames.some(flag => typeof raw[flag] !== "boolean") ||
      !Array.isArray(raw.DataClasses) || raw.DataClasses.length > 64 ||
      raw.DataClasses.some(value => !label(value, 128))) {
    throw new TypeError("Invalid HIBP breach model");
  }
  const added = utcSecond(raw.AddedDate);
  const modified = utcSecond(raw.ModifiedDate);
  if (added === undefined || modified === undefined || modified < added ||
      modified > fetchedAt + 86_400_000 || !isCalendarDate(raw.BreachDate)) {
    throw new TypeError("Invalid HIBP breach dates");
  }
  const host = raw.Domain.toLowerCase().replace(/\.$/, "");
  const held = holdReason(raw, host);
  const types = raw.DataClasses.includes("Passwords") ? ["credentials"] : ["identity"];
  return { name: raw.Name, title: raw.Title, host, addedOn: raw.AddedDate.slice(0, 10),
    modifiedAt: raw.ModifiedDate, revision: modified / 1000, types, held };
}

// Parsing never renders HIBP's supplied HTML or turns a domain match into
// proof that a particular account was in the breach.
export function parseHibpCatalog(json, fetchedAt = Date.now()) {
  if (typeof json !== "string" || new TextEncoder().encode(json).length > maxCatalogBytes ||
      !Number.isSafeInteger(fetchedAt) || fetchedAt <= 0) {
    throw new TypeError("Invalid HIBP catalog body");
  }
  let rows;
  try { rows = JSON.parse(json); } catch { throw new TypeError("Invalid HIBP catalog JSON"); }
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > maxNotices) {
    throw new TypeError("Incomplete HIBP catalog");
  }
  const seen = new Set();
  const notices = rows.map(row => {
    const notice = normalizeNotice(row, fetchedAt);
    if (seen.has(notice.name)) throw new TypeError("Duplicate HIBP breach identity");
    seen.add(notice.name);
    return notice;
  }).sort((a, b) => a.name.localeCompare(b.name));
  return { source, fetchedAt: new Date(fetchedAt).toISOString(), notices };
}

async function boundedBody(response) {
  const length = Number(response.headers.get("content-length"));
  if (Number.isFinite(length) && length > maxCatalogBytes) throw new TypeError("HIBP catalog too large");
  const reader = response.body?.getReader();
  if (!reader) throw new TypeError("Incomplete HIBP response");
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxCatalogBytes) {
      await reader.cancel();
      throw new TypeError("HIBP catalog too large");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

// The only network request is the public full catalog. The caller must opt in
// and schedule refreshes; no saved sites, accounts or passwords enter this API.
export async function fetchHibpCatalog(fetcher = fetch, fetchedAt = Date.now(), externalSignal) {
  const controller = new AbortController();
  const abort = () => controller.abort();
  const timeout = setTimeout(abort, 30_000);
  externalSignal?.addEventListener("abort", abort, { once: true });
  if (externalSignal?.aborted) abort();
  try {
    const response = await fetcher(hibpCatalogUrl, { method: "GET", credentials: "omit",
      redirect: "error", referrerPolicy: "no-referrer", cache: "no-store",
      headers: { accept: "application/json" }, signal: controller.signal });
    if (!response.ok || !/^application\/json(?:;|$)/i.test(response.headers.get("content-type") ?? "")) {
      throw new TypeError("HIBP catalog unavailable");
    }
    return parseHibpCatalog(await boundedBody(response), fetchedAt);
  } finally {
    clearTimeout(timeout);
    externalSignal?.removeEventListener("abort", abort);
  }
}

export function hibpIncidentReport(notice) {
  if (!notice || notice.held !== null) return null;
  validNormalizedNotice(notice);
  return { source, notice: notice.name, revision: notice.revision,
    reportedOn: notice.addedOn, host: notice.host, state: "active", types: notice.types };
}

function validNormalizedNotice(notice) {
  if (!notice || Object.keys(notice).some(field => !["name", "title", "host", "addedOn",
    "modifiedAt", "revision", "types", "held"].includes(field)) ||
      !label(notice.name, 128) || !label(notice.title, 512) ||
      typeof notice.host !== "string" || notice.host.length > 253 ||
      (notice.held !== "unmatched-domain" && !hostPattern.test(notice.host)) ||
      !isCalendarDate(notice.addedOn) ||
      utcSecond(notice.modifiedAt) / 1000 !== notice.revision ||
      !Array.isArray(notice.types) || notice.types.length !== 1 ||
      !["credentials", "identity"].includes(notice.types[0]) || !holdReasons.has(notice.held)) {
    throw new TypeError("Invalid normalized HIBP notice");
  }
  return notice;
}

export function checkHibpSnapshot(snapshot) {
  const fetchedAt = typeof snapshot?.fetchedAt === "string" ? Date.parse(snapshot.fetchedAt) : NaN;
  if (!snapshot || Object.keys(snapshot).some(field => !["source", "fetchedAt", "notices"].includes(field)) ||
      snapshot.source !== source || !Array.isArray(snapshot.notices) ||
      snapshot.notices.length === 0 || snapshot.notices.length > maxNotices ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(snapshot.fetchedAt) ||
      !Number.isFinite(fetchedAt) || new Date(fetchedAt).toISOString() !== snapshot.fetchedAt) {
    throw new TypeError("Invalid HIBP snapshot");
  }
  const seen = new Set();
  for (const notice of snapshot.notices) {
    validNormalizedNotice(notice);
    if (seen.has(notice.name)) throw new TypeError("Duplicate HIBP snapshot identity");
    seen.add(notice.name);
  }
  return snapshot;
}

export function currentHibpSnapshot(snapshot, now = Date.now()) {
  checkHibpSnapshot(snapshot);
  const age = now - Date.parse(snapshot.fetchedAt);
  return Number.isSafeInteger(now) && age >= 0 && age < maxSnapshotAgeMs ? snapshot : null;
}

function snapshotAddress(origin) {
  const site = new URL(origin);
  if (site.protocol !== "https:" || site.origin !== origin) throw new TypeError("Invalid catalog origin");
  return new URL(snapshotPath, site).href;
}

// CacheStorage holds one public metadata snapshot per browser origin. It never
// contains saved sites, accounts or passwords; owner incident state stays encrypted.
export async function readHibpSnapshot(storage = caches, origin = location.origin) {
  const cache = await storage.open(snapshotCache);
  const response = await cache.match(snapshotAddress(origin));
  if (!response) return null;
  try {
    return checkHibpSnapshot(await response.json());
  } catch (error) {
    // A malformed public cache entry is never used for findings. Treat it as
    // absent so a subsequent authorized audit can fetch a complete catalog.
    if (error instanceof SyntaxError || error instanceof TypeError) return null;
    throw error;
  }
}

export async function replaceHibpSnapshot(snapshot, storage = caches, origin = location.origin) {
  checkHibpSnapshot(snapshot);
  const cache = await storage.open(snapshotCache);
  await cache.put(snapshotAddress(origin), new Response(JSON.stringify(snapshot), {
    headers: { "content-type": "application/json" },
  }));
}

export async function removeHibpSnapshot(storage = caches, origin = location.origin) {
  const cache = await storage.open(snapshotCache);
  await cache.delete(snapshotAddress(origin));
}
