import { isCalendarDate } from "./item-types.mjs";

const dayMilliseconds = 86_400_000;
const expiringDays = 30;
const maxCatalogSize = 1024 * 1024;
const hostPattern = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export const healthMessages = {
  weak: "Weak password. Replace it with a longer, unique password.",
  reused: "Reused password. Choose a different password for each login.",
  expired: "Password expiry date has passed. Check the account and update the date.",
  expiring: "Password expires within 30 days. Check the account and plan the change.",
  breach: "Site breach reported in the catalog. Check the site's notice and change credentials if affected.",
  mfa: "Catalog lists MFA support. Check the account's sign-in settings.",
  passkey: "Catalog lists passkey support. Check the account's sign-in settings and manage passkeys in openWallet.",
};

const reviewCategories = [
  ["compromised", "Compromised passwords", "compromised"],
  ["reused", "Reused passwords", "reused"],
  ["weak", "Weak passwords", "weak"],
  ["missingTwoFactor", "Missing two-factor protection", "missing2fa"],
  ["recoveryReadiness", "Recovery readiness", "recovery"],
];

function reviewText(tag, value) {
  const element = document.createElement(tag);
  element.textContent = value;
  return element;
}

function reviewAction(label, action) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.onclick = action;
  return button;
}

const protectedReviewStates = {
  "all-locked": "Unlock a permitted vault to review security findings.",
  "no-authorized-vaults": "No permitted vault is available for this review.",
  "selected-locked": "The selected vault is locked. Unlock it to review findings.",
  "selected-unavailable": "The selected vault is no longer available. Choose a permitted vault.",
};

function reviewSummary(overview, incomplete) {
  if (incomplete) return "Check incomplete. Earlier findings may be outdated; no all-clear is available.";
  if (overview.state === "empty") return "No eligible logins in this scope.";
  if (overview.state === "checked-categories-clear") {
    return overview.unavailableVaults
      ? "No findings in available vaults. Other vaults are unavailable, so this is not an all-clear."
      : "No findings in completed categories. Other categories may not have been checked.";
  }
  return `${overview.affected} affected of ${overview.eligible} eligible logins in completed categories.`;
}

// Render only a current, authorized overview supplied by the caller. The
// renderer never broadens scope, turns unchecked categories into zero or keeps
// protected rows after the caller supplies a locked or withdrawn state.
export function renderSecurityReview(root, overview, { onReview, onCategory, onRetry,
  incompleteReason = "" } = {}) {
  root.replaceChildren();
  root.hidden = false;
  if (!overview || protectedReviewStates[overview.state]) {
    root.append(reviewText("p", protectedReviewStates[overview?.state] ?? "No security review is available."));
    return;
  }

  root.append(reviewText("h3", "Security review"));
  root.append(reviewText("p", "Scope: " + (overview.scope?.join(", ") || "No permitted vault")));
  if (overview.unavailableVaults) {
    const plural = overview.unavailableVaults !== 1;
    root.append(reviewText("p", `${overview.unavailableVaults} ${plural ? "vaults are" : "vault is"} unavailable. ${plural ? "Their" : "Its"} logins are excluded from this review. Changing access does not count as a fix.`));
  }
  const time = overview.checkedAt instanceof Date ? overview.checkedAt : new Date(overview.checkedAt ?? NaN);
  const checked = Number.isFinite(time.getTime())
    ? new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(time)
    : "none";
  root.append(reviewText("p", (overview.unavailableVaults
    ? "Last completed check before the scope changed: " : "Last completed check: ") + checked + "."));

  const incomplete = Boolean(incompleteReason) || overview.state === "unknown";
  root.append(reviewText("p", reviewSummary(overview, incomplete)));
  if (incompleteReason) root.append(reviewText("p", "Reason: " + incompleteReason + "."));

  const categories = document.createElement("ul");
  categories.setAttribute("aria-label", "Security reason groups");
  for (const [category, label, flag] of reviewCategories) {
    const item = document.createElement("li");
    const count = overview.counts?.[category];
    item.append(reviewText("span", label + ": " + (count === null || count === undefined
      ? "Not checked" : incomplete ? "Earlier " + count : String(count))));
    if (count > 0 && !incomplete && onCategory) {
      item.append(reviewAction("Review " + label.toLowerCase(), () => onCategory(category, flag)));
    }
    categories.append(item);
  }
  root.append(categories);

  const priority = ["compromised", "reused", "weak", "missing2fa", "recovery"]
    .map(flag => overview.rows?.find(row => row.flags?.includes(flag))).find(Boolean);
  if (priority && !incomplete && onReview) {
    const service = priority.service && priority.service !== priority.title
      ? " at " + priority.service : "";
    root.append(reviewAction("Review " + priority.title + service + " in " + priority.vaultLabel +
      " for " + (priority.username || "account not supplied"), () => onReview(priority)));
  }
  if (incomplete && onRetry) root.append(reviewAction("Retry security check", onRetry));
}

function canonicalHost(host) {
  return host.toLowerCase().replace(/\.$/, "");
}

function websiteHost(website) {
  try {
    const url = new URL(website);
    if (["https:", "http:"].includes(url.protocol) && !url.username && !url.password) {
      return canonicalHost(url.hostname);
    }
  } catch {
    // Older items can contain free-form website labels.
  }
}

function catalogSite(site, asOf) {
  if (!site || typeof site.host !== "string" ||
      Object.keys(site).some(field => !["host", "breachedOn", "mfa", "passkeys"].includes(field))) {
    throw new TypeError("Invalid site catalog entry");
  }
  const host = canonicalHost(site.host);
  if (host.length > 253 || !hostPattern.test(host) ||
      (site.breachedOn !== undefined && (!isCalendarDate(site.breachedOn) || site.breachedOn > asOf)) ||
      ["mfa", "passkeys"].some(field => site[field] !== undefined && typeof site[field] !== "boolean")) {
    throw new TypeError("Invalid site catalog entry");
  }
  return host;
}

export async function readSiteCatalog(file) {
  if (file.size > maxCatalogSize) throw new TypeError("Site catalog exceeds 1 MiB");
  const catalog = JSON.parse(await file.text());
  if (!catalog || catalog.version !== 1 || !isCalendarDate(catalog.asOf) || !Array.isArray(catalog.sites) ||
      Object.keys(catalog).length !== 3) {
    throw new TypeError("Invalid site catalog");
  }
  const sites = new Map();
  for (const site of catalog.sites) {
    const host = catalogSite(site, catalog.asOf);
    if (sites.has(host)) throw new TypeError("Duplicate site catalog entry");
    sites.set(host, site);
  }
  return { asOf: catalog.asOf, sites };
}

function weakPasswordReason(password) {
  if ([...password].length < 15) return "Too short (fewer than 15 characters).";
  if (/^(.{1,4})\1+$/su.test(password)) return "Repeated pattern.";
  if (/^(?:password|qwerty|letmein|welcome|admin|1234567890)[0-9!@#$._-]*$/i.test(password)) {
    return "Common password pattern.";
  }
}

function localCalendarDay(now) {
  return new Date(now.getTime() - now.getTimezoneOffset() * 60_000).toISOString().slice(0, 10);
}

function expiryFinding(expiresOn, today) {
  if (!expiresOn) return;
  const days = (Date.parse(expiresOn) - today) / dayMilliseconds;
  if (days < 0) return "expired";
  if (days <= expiringDays) return "expiring";
}

async function passwordFingerprint(key, password) {
  // JSON preserves distinct lone surrogate code units when encoding strings as UTF-8.
  const encoded = new TextEncoder().encode(JSON.stringify(password));
  try {
    const digest = await crypto.subtle.sign("HMAC", key, encoded);
    return btoa(String.fromCharCode(...new Uint8Array(digest)));
  } finally {
    encoded.fill(0);
  }
}

export async function inspectCredentialHealth(entries, catalog, openSecret, active, now = new Date()) {
  const today = localCalendarDay(now);
  const localDate = Date.parse(today);
  const byPassword = new Map();
  const findings = [];
  const comparisonKey = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

  for (const entry of entries) {
    if (!active()) return;
    if (entry.archived || entry.trashed || entry.restricted || entry.summary?.type !== "login") continue;
    const { password } = await openSecret(entry);
    if (!active()) return;
    const fingerprint = await passwordFingerprint(comparisonKey, password);
    const flags = [];
    const weakReason = weakPasswordReason(password);
    if (weakReason) flags.push("weak");
    const expiry = expiryFinding(entry.summary.passwordExpiresOn, localDate);
    if (expiry) flags.push(expiry);
    const site = catalog?.sites.get(websiteHost(entry.summary.website));
    if (site?.breachedOn && site.breachedOn <= today) flags.push("breach");
    if (site?.mfa) flags.push("mfa");
    if (site?.passkeys) flags.push("passkey");

    const finding = { id: entry.id, vaultId: entry.vaultId ?? "personal", title: entry.summary.title,
      service: websiteHost(entry.summary.website) ?? entry.summary.title,
      username: entry.summary.username ?? "", flags, weakReason };
    const group = byPassword.get(fingerprint) ?? [];
    group.push(finding);
    byPassword.set(fingerprint, group);
    findings.push(finding);
  }
  for (const group of byPassword.values()) {
    const distinct = new Map(group.map(finding =>
      [JSON.stringify([finding.vaultId, finding.id]), finding]));
    if (distinct.size < 2) continue;
    const reuseMembers = [...distinct.values()].map(({ vaultId, id }) => ({ vaultId, id }));
    for (const finding of group) {
      finding.flags.push("reused");
      finding.reuseMembers = reuseMembers;
    }
  }
  if (active()) return findings.filter(finding => finding.flags.length);
}
