import { matchesLoginOrigin } from "./checkout-client.mjs";
import { openAttachment, openItemSecret, openItemSummary, openPassword, openUpgradePending,
  sealAttachment, sealItem, sealUpgradePending } from "./crypto.mjs";
import { generatePasswordForSite } from "./password-generator.mjs";
import { createTotp } from "./totp.mjs";

function exactOrigin(value) {
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && url.origin === value && !url.username && !url.password) return value;
  } catch {
    // Unsupported or malformed site rules cannot authorize a change.
  }
  throw new TypeError("Upgrade adapter needs an exact HTTPS origin");
}

function target(entry, adapter) {
  if (!entry || typeof entry.id !== "string" || !entry.id ||
      !Number.isSafeInteger(entry.version) || entry.version < 1 ||
      !entry.envelope || entry.archived || entry.summary?.type !== "login" ||
      typeof entry.summary.username !== "string" || !entry.summary.username.trim() ||
      typeof entry.summary.website !== "string" || !adapter ||
      typeof adapter.id !== "string" || !adapter.id ||
      typeof adapter.version !== "string" || !adapter.version ||
      typeof adapter.origin !== "string") {
    throw new TypeError("Login is not eligible for an automatic upgrade");
  }
  const origin = exactOrigin(adapter.origin);
  if (!matchesLoginOrigin(entry.summary.website, origin)) {
    throw new TypeError("Login and adapter origins differ");
  }
  return Object.freeze({ id: entry.id, version: entry.version,
    account: entry.summary.username, origin, adapterId: adapter.id, adapterVersion: adapter.version });
}

// Call only after the owner has reviewed and explicitly approved the selected
// accounts. This binds the decision, but does not generate or submit a password.
export function bindApprovedUpgradeBatch(vaultId, entries, selectedIds, adapters) {
  if (typeof vaultId !== "string" || !vaultId || !Array.isArray(entries) ||
      !Array.isArray(selectedIds) || !selectedIds.length || !(adapters instanceof Map)) {
    throw new TypeError("Invalid upgrade selection");
  }
  const byId = new Map();
  for (const entry of entries) {
    if (!entry || typeof entry.id !== "string" || byId.has(entry.id)) {
      throw new TypeError("Ambiguous upgrade item");
    }
    byId.set(entry.id, entry);
  }
  const selected = new Set();
  const accounts = new Set();
  const targets = [];
  for (const id of selectedIds) {
    if (typeof id !== "string" || selected.has(id)) throw new TypeError("Duplicate upgrade selection");
    selected.add(id);
    const entry = byId.get(id);
    if (!entry || typeof entry.summary?.website !== "string") throw new TypeError("Unknown upgrade item");
    let origin;
    try { origin = new URL(entry.summary.website).origin; }
    catch { throw new TypeError("Invalid login website"); }
    const bound = target(entry, adapters.get(origin));
    const account = JSON.stringify([bound.origin, bound.account]);
    if (accounts.has(account)) throw new TypeError("Account already selected for upgrade");
    accounts.add(account);
    targets.push(bound);
  }
  return Object.freeze({ vaultId, targets: Object.freeze(targets) });
}

// Recheck this immediately before the approved adapter sends anything to the
// site. A changed item, account, origin, adapter or vault needs new approval.
export function revalidateUpgradeTarget(batch, id, entry, vaultId, adapter, currentOrigin) {
  const approved = batch?.targets?.find(candidate => candidate.id === id);
  if (!approved || batch.vaultId !== vaultId || currentOrigin !== approved.origin) {
    throw new TypeError("Upgrade approval is outside its scope");
  }
  const current = target(entry, adapter);
  if (current.id !== approved.id || current.version !== approved.version ||
      current.account !== approved.account || current.origin !== approved.origin ||
      current.adapterId !== approved.adapterId || current.adapterVersion !== approved.adapterVersion) {
    throw new TypeError("Upgrade target changed since approval");
  }
  return approved;
}

// Persist the encrypted old and candidate passwords before a versioned site adapter
// receives either value. A failed or uncertain begin leaves the site untouched;
// a later lock leaves the pending record for explicit recovery.
export async function prepareApprovedUpgradeAttempt({ batch, id, entry, vaultId, adapter,
  currentOrigin, key, active, begin, proceed }) {
  if (typeof active !== "function" || typeof begin !== "function" ||
      typeof proceed !== "function" || !key ||
      !adapter?.passwordRules || typeof adapter.passwordRules !== "object" ||
      Array.isArray(adapter.passwordRules) ||
      !Number.isInteger(adapter.passwordRules.minimumLength) ||
      typeof adapter.passwordRules.allowedCharacters !== "string" ||
      !Array.isArray(adapter.passwordRules.requiredGroups)) {
    throw new TypeError("Upgrade preparation needs site rules and a live vault");
  }
  const requireActive = () => {
    if (!active()) throw new DOMException("Upgrade no longer active", "AbortError");
  };
  requireActive();
  const target = revalidateUpgradeTarget(batch, id, entry, vaultId, adapter, currentOrigin);
  const previousPassword = await openPassword(key, vaultId, id, entry);
  if (typeof previousPassword !== "string" || !previousPassword) {
    throw new TypeError("Saved login has no usable password");
  }
  requireActive();
  revalidateUpgradeTarget(batch, id, entry, vaultId, adapter, currentOrigin);
  let candidatePassword;
  for (let attempt = 0; attempt < 5; attempt++) {
    candidatePassword = generatePasswordForSite(adapter.passwordRules);
    if (candidatePassword !== previousPassword) break;
  }
  if (candidatePassword === previousPassword) {
    throw new TypeError("Could not generate a distinct password");
  }
  const sealed = await sealUpgradePending(key, vaultId, target,
    { previousPassword, candidatePassword });
  requireActive();
  const pending = await begin({ item: id, expectedVersion: target.version, sealed });
  if (typeof pending?.attempt !== "string" || !pending.attempt ||
      !Number.isSafeInteger(pending.stateVersion) || pending.stateVersion < 1) {
    throw new TypeError("Upgrade pending write was not confirmed");
  }
  requireActive();
  await proceed({ target, attempt: pending.attempt, stateVersion: pending.stateVersion,
    previousPassword, candidatePassword });
  return Object.freeze({ item: id, attempt: pending.attempt,
    stateVersion: pending.stateVersion });
}

// Resolve an owner-selected code item only from this vault. The encrypted link
// records the exact login ID, account and HTTPS origin at the owner's choice.
// Re-read both items after generating so an edit, archive or removal cannot
// silently redirect a code to another account.
export async function linkedUpgradeCode({ key, vaultId, target, codeItemId, readEntry, active }) {
  if (!key || typeof vaultId !== "string" || !vaultId ||
      typeof codeItemId !== "string" || !codeItemId ||
      typeof readEntry !== "function" || typeof active !== "function" ||
      typeof target?.id !== "string" || typeof target.account !== "string" ||
      !target.account.trim() || typeof target.origin !== "string") {
    throw new TypeError("Invalid linked-code request");
  }
  exactOrigin(target.origin);
  const requireActive = () => {
    if (!active()) throw new DOMException("Upgrade no longer active", "AbortError");
  };
  requireActive();
  const [login, codeItem] = await Promise.all([readEntry(target.id), readEntry(codeItemId)]);
  requireActive();
  if (!login?.envelope || login.archived || login.version !== target.version ||
      !codeItem?.envelope || codeItem.archived ||
      !Number.isSafeInteger(codeItem.version) || codeItem.version < 1) {
    throw new TypeError("Linked login or code item changed");
  }
  const [loginSummary, codeSummary] = await Promise.all([
    openItemSummary(key, vaultId, target.id, login),
    openItemSummary(key, vaultId, codeItemId, codeItem),
  ]);
  requireActive();
  if (loginSummary.type !== "login" || loginSummary.username !== target.account ||
      !matchesLoginOrigin(loginSummary.website, target.origin) ||
      codeSummary.type !== "one-time-code") {
    throw new TypeError("Linked login or code account changed");
  }
  const secret = await openItemSecret(key, vaultId, codeItemId, codeItem, "one-time-code");
  requireActive();
  if (secret.linkedLoginId !== target.id || secret.linkedAccount !== target.account ||
      secret.linkedOrigin !== target.origin) {
    throw new TypeError("One-time code is not linked to this exact account");
  }
  const generate = await createTotp(secret);
  let result = await generate(Date.now());
  const validityMargin = Math.min(5000, Math.floor((result.expiresAt - result.startsAt) / 3));
  if (result.expiresAt <= Date.now() + validityMargin) {
    // Do not hand a code to the adapter as it is about to roll over.
    await new Promise(resolve => setTimeout(resolve, Math.max(0, result.expiresAt - Date.now() + 20)));
    requireActive();
    result = await generate(Date.now());
  }
  requireActive();
  const [freshLogin, freshCode] = await Promise.all([readEntry(target.id), readEntry(codeItemId)]);
  requireActive();
  if (!freshLogin?.envelope || freshLogin.archived || freshLogin.version !== login.version ||
      !freshCode?.envelope || freshCode.archived || freshCode.version !== codeItem.version) {
    throw new TypeError("Linked login or code item changed during generation");
  }
  return result.expiresAt > Date.now() + validityMargin
    ? Object.freeze({ code: result.code, expiresAt: result.expiresAt,
      codeItemVersion: codeItem.version }) : null;
}

// A qualified adapter supplies observations from the current site document and
// performs three separate operations. The client owns the pending and commit
// protocol; an adapter's submit reply is never sufficient to change the vault.
// No production adapter is registered yet.
export async function executeApprovedUpgradeAttempt({ batch, id, entry, vaultId, adapter,
  currentOrigin, key, active, readEntry, readPending, readAttachment, begin, replace, promote,
  provideCode, linkedCodeItemId, site }) {
  if (typeof readEntry !== "function" || typeof readPending !== "function" ||
      typeof replace !== "function" ||
      typeof promote !== "function" || !site ||
      typeof site.observe !== "function" || typeof site.checkAccount !== "function" ||
      typeof site.submitChange !== "function" || typeof site.verifyOutcome !== "function" ||
      (entry?.hasAttachment && typeof readAttachment !== "function")) {
    throw new TypeError("Upgrade execution needs a qualified site and protected vault operations");
  }
  let outcome;
  await prepareApprovedUpgradeAttempt({ batch, id, entry, vaultId, adapter,
    currentOrigin, key, active, begin, proceed: async ({ target, attempt, stateVersion,
      previousPassword, candidatePassword }) => {
      let currentStateVersion = stateVersion;
      const consumedChallenges = new Set();
      const checkedStep = async (kind, challenge) => {
        if (!active()) throw new DOMException("Upgrade no longer active", "AbortError");
        const pending = await readPending();
        if (pending?.attempt !== attempt || pending.item !== id ||
            pending.expectedVersion !== target.version ||
            pending.stateVersion !== currentStateVersion || pending.requiresVerification) {
          throw new TypeError("Upgrade pending attempt changed");
        }
        const current = await readEntry(id);
        const observed = await site.observe();
        checkUpgradeSiteScope(batch, id, current, vaultId, adapter,
          { kind, documentUrl: observed?.documentUrl, account: observed?.account,
            ...(challenge ? { challengeId: challenge.id, activeChallenge: challenge } : {}) });
        return current;
      };
      const replaceStage = async stage => {
        if (!active()) throw new DOMException("Upgrade no longer active", "AbortError");
        const sealed = await sealUpgradePending(key, vaultId, target,
          { previousPassword, candidatePassword, stage });
        const updated = await replace({ attempt, expectedStateVersion: currentStateVersion, sealed });
        if (!Number.isSafeInteger(updated?.stateVersion) ||
            updated.stateVersion <= currentStateVersion) {
          throw new TypeError("Upgrade pending state was not confirmed");
        }
        currentStateVersion = updated.stateVersion;
      };
      const continueChallenge = async (reply, phase, resumeStage) => {
        if (!reply?.challenge || reply.account !== target.account) return false;
        const offered = reply.challenge;
        if (offered.method !== "code" || typeof offered.id !== "string" || !offered.id ||
            consumedChallenges.has(offered.id) ||
            typeof offered.documentUrl !== "string" || !Number.isSafeInteger(offered.expiresAt)) {
          return false;
        }
        const challenge = { id: offered.id, origin: target.origin, account: target.account,
          vaultId, itemId: id, itemVersion: target.version, adapterId: target.adapterId,
          adapterVersion: target.adapterVersion, documentUrl: offered.documentUrl,
          consumed: false, expiresAt: offered.expiresAt };
        await replaceStage("challenge-pending");
        await checkedStep("mfa-response", challenge);
        if ((typeof provideCode !== "function" && !linkedCodeItemId) ||
            (provideCode && linkedCodeItemId) || typeof site.respondToMfa !== "function") return false;
        const supplied = linkedCodeItemId
          ? await linkedUpgradeCode({ key, vaultId, target, codeItemId: linkedCodeItemId,
            readEntry, active })
          : await provideCode({ account: target.account, origin: target.origin,
            challengeId: challenge.id, expiresAt: challenge.expiresAt, phase });
        const code = typeof supplied === "string" ? supplied : supplied?.code;
        if (typeof code !== "string" || !/^[A-Za-z0-9-]{4,64}$/.test(code)) return false;
        await checkedStep("mfa-response", challenge);
        if (linkedCodeItemId) {
          const currentCode = await readEntry(linkedCodeItemId);
          if (!active()) throw new DOMException("Upgrade no longer active", "AbortError");
          if (!currentCode?.envelope || currentCode.archived ||
              currentCode.version !== supplied.codeItemVersion) {
            throw new TypeError("Linked code item changed before site response");
          }
          await checkedStep("mfa-response", challenge);
        }
        const sendBy = typeof supplied === "string" ? challenge.expiresAt :
          Number.isSafeInteger(supplied?.expiresAt)
            ? Math.min(supplied.expiresAt, challenge.expiresAt) : 0;
        if (sendBy <= Date.now() + 2000) return false;
        challenge.consumed = true;
        consumedChallenges.add(challenge.id);
        const response = await site.respondToMfa({ account: target.account,
          challengeId: challenge.id, code, phase });
        if (response?.accepted !== true || response.account !== target.account ||
            response.challengeId !== challenge.id) return false;
        await replaceStage(resumeStage);
        return true;
      };
      // Prepare the complete replacement before touching the site. A missing
      // attachment or an unreadable item cannot strand a changed site password.
      const current = await checkedStep("account-check");
      const summary = await openItemSummary(key, vaultId, id, current);
      const secret = await openItemSecret(key, vaultId, id, current, "login");
      if (summary.username !== target.account ||
          !matchesLoginOrigin(summary.website, target.origin) ||
          secret.password !== previousPassword) {
        throw new TypeError("Upgrade item ciphertext differs from approval");
      }
      const envelope = await sealItem(key, vaultId, id, target.version + 1,
        { summary, secret: { ...secret, password: candidatePassword } });
      let attachment;
      if (current.hasAttachment) {
        const oldFile = await readAttachment(id, target.version);
        const file = await openAttachment(key, vaultId, id, target.version, oldFile);
        attachment = await sealAttachment(key, vaultId, id, target.version + 1, file);
      }
      await checkedStep("account-check");
      const account = await site.checkAccount({ account: target.account, password: previousPassword });
      if (!(account?.verified === true && account.account === target.account) &&
          !await continueChallenge(account, "account-check", "prepared")) {
        outcome = Object.freeze({ status: "needs-attention", item: id, attempt });
        return;
      }
      await checkedStep("submit-change");
      await replaceStage("submitted-unverified");
      await checkedStep("submit-change");
      const submitted = await site.submitChange({ account: target.account,
        previousPassword, candidatePassword });
      if (!(submitted?.accepted === true && submitted.account === target.account) &&
          !await continueChallenge(submitted, "submit-change", "submitted-unverified")) {
        outcome = Object.freeze({ status: "pending-verification", item: id, attempt });
        return;
      }
      await checkedStep("verify-outcome");
      let verified = await site.verifyOutcome({ account: target.account,
        candidatePassword });
      if (verified?.challenge) {
        if (!await continueChallenge(verified, "verify-outcome", "submitted-unverified")) {
          outcome = Object.freeze({ status: "pending-verification", item: id, attempt });
          return;
        }
        await checkedStep("verify-outcome");
        verified = await site.verifyOutcome({ account: target.account, candidatePassword });
      }
      if (verified?.accepted !== true || verified.account !== target.account) {
        outcome = Object.freeze({ status: "pending-verification", item: id, attempt });
        return;
      }
      await checkedStep("verify-outcome");
      await replaceStage("verified");
      if (!active()) throw new DOMException("Upgrade no longer active", "AbortError");
      const result = await promote({ attempt, expectedStateVersion: currentStateVersion,
        item: id, expectedVersion: target.version,
        envelope, ...(attachment ? { attachment } : {}) });
      if (result?.version !== target.version + 1) {
        throw new TypeError("Upgrade promotion was not confirmed");
      }
      outcome = Object.freeze({ status: "updated", item: id, version: result.version, previousVersion: target.version, vaultId, origin: target.origin, account: target.account });
    } });
  return outcome;
}

// A site adapter must recheck this boundary before *each* site operation.
// This is a scope check, not authority to send a password: the caller must
// still have a persisted pending attempt and verify the site's outcome.
export function checkUpgradeSiteScope(batch, id, entry, vaultId, adapter, step) {
  if (!step || !["account-check", "submit-change", "verify-outcome", "mfa-response"].includes(step.kind) ||
      typeof step.documentUrl !== "string" || typeof step.account !== "string") {
    throw new TypeError("Invalid upgrade site step");
  }
  let document;
  try { document = new URL(step.documentUrl); }
  catch { throw new TypeError("Invalid upgrade site document"); }
  const approved = revalidateUpgradeTarget(batch, id, entry, vaultId, adapter, document.origin);
  if (!matchesLoginOrigin(step.documentUrl, approved.origin) || step.account !== approved.account) {
    throw new TypeError("Upgrade site document or account changed");
  }
  if (step.kind === "mfa-response") {
    const challenge = step.activeChallenge;
    if (!challenge || typeof step.challengeId !== "string" || !step.challengeId ||
        challenge.id !== step.challengeId || challenge.origin !== approved.origin ||
        challenge.account !== approved.account || challenge.vaultId !== vaultId ||
        challenge.itemId !== approved.id ||
        challenge.itemVersion !== approved.version || challenge.adapterId !== approved.adapterId ||
        challenge.adapterVersion !== approved.adapterVersion ||
        challenge.documentUrl !== step.documentUrl || challenge.consumed !== false ||
        !Number.isSafeInteger(challenge.expiresAt) || challenge.expiresAt <= Date.now()) {
      throw new TypeError("MFA challenge is not active for this upgrade");
    }
  }
  return approved;
}

// A breach catalog reports a site advisory, not that this account was exposed.
// Keep unsupported and ambiguous accounts in the guided group. No password or
// candidate is read while building the owner-facing selection.
export function reviewUpgradeLogins(entries, findings, adapters) {
  if (!Array.isArray(entries) || !Array.isArray(findings) || !(adapters instanceof Map)) {
    throw new TypeError("Invalid upgrade review inputs");
  }
  const flags = new Map(findings.map(finding => [finding.id, finding.flags]));
  const active = entries.filter(entry => !entry?.archived && entry?.envelope && entry?.summary?.type === "login");
  const accounts = new Map();
  for (const entry of active) {
    const account = entry.summary.username;
    let origin;
    try {
      origin = new URL(entry.summary.website).origin;
      if (!matchesLoginOrigin(entry.summary.website, origin) ||
          typeof account !== "string" || !account.trim()) continue;
    } catch { continue; }
    const identity = JSON.stringify([origin, account]);
    accounts.set(identity, (accounts.get(identity) ?? 0) + 1);
  }
  const rows = active.map(entry => {
    const summary = entry.summary;
    const siteFlags = flags.get(entry.id) ?? [];
    const priority = siteFlags.includes("exposed") ? 0 :
      siteFlags.some(flag => flag === "weak" || flag === "reused") ? 1 :
        siteFlags.includes("breach") ? 2 : 3;
    let origin = "";
    let handoffOrigin = "";
    let reason = "No qualified automatic site flow.";
    try {
      origin = new URL(summary.website).origin;
      if (!matchesLoginOrigin(summary.website, origin) ||
          typeof summary.username !== "string" || !summary.username.trim()) {
        throw new TypeError("Invalid saved login site or account");
      }
      handoffOrigin = origin;
      if (accounts.get(JSON.stringify([origin, summary.username])) > 1) {
        reason = "Multiple saved logins for this account need review.";
      } else if (adapters.has(origin)) {
        target(entry, adapters.get(origin));
        reason = "";
      }
    } catch {
      reason = "The saved site needs an exact HTTPS address.";
    }
    return Object.freeze({ id: entry.id, title: summary.title, account: summary.username,
      origin, handoffOrigin, priority, flags: Object.freeze([...siteFlags]), eligible: !reason, reason });
  });
  rows.sort((a, b) => a.priority - b.priority || a.title.localeCompare(b.title) || a.id.localeCompare(b.id));
  return Object.freeze(rows);
}

// The unlocked client may show a pending change without exposing either
// password or treating a stored stage label as proof that the site accepted it.
export async function reviewPendingUpgrade(key, vaultId, record, entries) {
  if (record === null) return null;
  if (!record || typeof record.item !== "string" || !record.item ||
      !Number.isSafeInteger(record.expectedVersion) || record.expectedVersion < 1 ||
      !Number.isSafeInteger(record.stateVersion) || record.stateVersion < 1 ||
      typeof record.requiresVerification !== "boolean" || !Array.isArray(entries)) {
    throw new TypeError("Invalid pending upgrade record");
  }
  const pending = await openUpgradePending(key, vaultId, record.item, record.sealed);
  if (pending.target.version !== record.expectedVersion) throw new TypeError("Pending upgrade revision differs");
  const entry = entries.find(value => value.id === record.item);
  const itemChanged = !entry?.envelope || Boolean(entry.archived) ||
    entry.version !== pending.target.version || entry.summary?.type !== "login" ||
    entry.summary.username !== pending.target.account ||
    !matchesLoginOrigin(entry.summary.website, pending.target.origin);
  return Object.freeze({
    itemId: record.item,
    title: entry?.summary?.title ?? "Saved login",
    itemChanged,
    needsSiteCheck: record.requiresVerification || pending.stage !== "prepared",
    stage: pending.stage,
  });
}
