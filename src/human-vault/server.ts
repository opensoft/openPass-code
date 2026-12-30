import { boundAccount } from "./account-devices.ts";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import type { ServerOptions } from "node:https";
import type { JSONWebKeySet } from "jose";
import { baseHeaders, readObject, sendJson, sendProblem, UUID_PATTERN } from "../api/http.ts";
import { Problem } from "../api/problems.ts";
import { isPartnerOperation, partnerPolicy } from "./partner-integrations.ts";
import type { PartnerIntegration } from "./partner-integrations.ts";
import { referenceBinding, walletPreview, walletReference } from "./wallet-passkeys.ts";
import type { WalletPreview } from "./wallet-passkeys.ts";
import { accountBinding, createWalletLookup, lookupOrigin, lookupReferenceBinding, opaque } from "./wallet-lookup.ts";
import type { WalletLookup } from "./wallet-lookup.ts";
import { browserHandoffs } from "./browser-handoff.ts";
import type { BrowserHandoffGrant } from "./browser-handoff.ts";
import { eventSubscribers } from "./reporting-config.ts";
import type { EventSubscriber } from "./reporting-config.ts";
import { directoryPolicy, directoryState } from "./directory.ts";
import type { DirectoryConnector } from "./directory.ts";
import { boundDevice, clearDeviceBinding, deviceFields } from "./trusted-devices.ts";
import { createVaultSignIn } from "./sign-in.ts";
import type { QaProfile } from "./qa-profile.ts";
import type { AdditionalVaultProvider, Renewal, VaultOidc } from "./sign-in.ts";
import { maxAttachmentCiphertext, maxItemVersion, maxVaultItems, openHumanVault } from "./store.ts";
import type { Actor, Envelope, ItemEnvelope, VaultRotation } from "./store.ts";
import type { RecoveryKit } from "./recovery.ts";
import { companyVaults } from "./company-keys.ts";
import type { OrganizationScope } from "./organizations.ts";
import { isOrganizationId, organizationScope } from "./organizations.ts";
import { familyBenefitPolicy } from "./family-benefits.ts";
import { familyScope } from "./families.ts";
import { recoveryScope } from "./recovery-scope.ts";
import type { VaultAccount } from "./recovery-scope.ts";
import { managedTravelMembership } from "./travel.ts";
import { rotationPublicKey } from "./rotation.ts";
import { isMemberRole, maxSharedItems } from "./shared-vaults.ts";
import { rotationPageLimit } from "./staged-shared-rotation.ts";
import type { MemberRole } from "./shared-vaults.ts";
import { itemLinkDurations, maxItemLinkCiphertext } from "./item-links.ts";

export interface VaultServerOptions {
  dbPath: string;
  tls: ServerOptions;
  origin: string;
  oidc: VaultOidc;
  providers?: readonly AdditionalVaultProvider[];
  directories?: readonly DirectoryConnector[];
  eventSubscribers?: readonly EventSubscriber[];
  browserHandoffGrants?: readonly BrowserHandoffGrant[];
  iphoneAutoFill?: boolean;
  androidAutoFill?: boolean;
  trustedAndroidCertificate?: string;
  browserOfflineAccess?: boolean;
  personalRegistration?: boolean;
  partnerIntegrations?: readonly PartnerIntegration[];
  jwks: JSONWebKeySet;
  accounts: VaultAccount[];
  companyVaults?: unknown;
  clock?: () => number;
  oidcFetch?: typeof fetch;
  walletPreview?: WalletPreview;
  walletLookup?: WalletLookup;
  qa?: QaProfile;
}

interface Session {
  username?: string;
  binding: string;
  providerId: string;
  assuranceUntil: number;
  employee?: { company: string; handle: string };
  device?: string;
  actor: Actor;
  renewal?: Renewal;
  epoch: string | null;
  expires: number;
  csrf: string;
}

interface RequestAudit {
  requestId: string;
  actor?: Actor;
  action: string;
  item: string | null;
  sharedVault?: string | null;
  target?: string;
  sharedRole?: MemberRole | "manager";
  household?: boolean;
}

interface AuthorizedSession {
  id: string;
  session: Session;
}

class TravelRestriction extends Problem {
  readonly vaultId: string | null;
  readonly generation: number;

  constructor(vaultId: string | null, generation: number) {
    super(423);
    this.vaultId = vaultId;
    this.generation = generation;
  }
}

const cookieName = "__Host-openpass-vault";
const cookieAttributes = "Path=/; Secure; HttpOnly; SameSite=Strict";
const codePattern = /^[A-Za-z0-9_-]+$/;
const assetTypes = {

  "/": ["index.html", "text/html"],
  "/vault.webmanifest": ["vault.webmanifest", "application/manifest+json"],
  "/assets/vault-icon-180.png": ["vault-icon-180.png", "image/png"],
  "/assets/vault-icon-192.png": ["vault-icon-192.png", "image/png"],
  "/assets/vault-icon-512.png": ["vault-icon-512.png", "image/png"],
  "/offline/": ["offline.html", "text/html"],
  "/employee/": ["employee.html", "text/html"],
  "/assets/employee-extension.mjs": ["employee-extension.mjs", "text/javascript"],
  "/assets/employee-crypto.mjs": ["employee-crypto.mjs", "text/javascript"],
  "/assets/employee-hibp-audit.mjs": ["employee-hibp-audit.mjs", "text/javascript"],
  "/assets/employee-breach-coverage.mjs": ["employee-breach-coverage.mjs", "text/javascript"],
  "/assets/employee-notice-choice.mjs": ["employee-notice-choice.mjs", "text/javascript"],
  "/assets/employee-notice-delivery.mjs": ["employee-notice-delivery.mjs", "text/javascript"],
  "/assets/employee-incident-delivery.mjs": ["employee-incident-delivery.mjs", "text/javascript"],
  "/assets/shared-hibp-audit.mjs": ["shared-hibp-audit.mjs", "text/javascript"],
  "/assets/shared-incident-delivery.mjs": ["shared-incident-delivery.mjs", "text/javascript"],
  "/assets/employee-page.mjs": ["employee-page.mjs", "text/javascript"],
  "/shared/": ["shared.html", "text/html"],
  "/organization/": ["organization.html", "text/html"],
  "/organization/partners/": ["organization-partners.html", "text/html"],
  "/assets/organization-partners.mjs": ["organization-partners.mjs", "text/javascript"],
  "/organization/reports/": ["organization-reports.html", "text/html"],
  "/assets/organization-reports.mjs": ["organization-reports.mjs", "text/javascript"],
  "/assets/organization-page.mjs": ["organization-page.mjs", "text/javascript"],
  "/browser-handoff/": ["browser-handoff.html", "text/html"],
  "/assets/browser-handoff.mjs": ["browser-handoff.mjs", "text/javascript"],
  "/family/": ["family.html", "text/html"],
  "/family/benefit/": ["family-benefit.html", "text/html"],
  "/assets/family-benefit.mjs": ["family-benefit.mjs", "text/javascript"],
  "/assets/family-page.mjs": ["family-page.mjs", "text/javascript"],
  "/share/": ["item-link.html", "text/html"],
  "/assets/item-link-page.mjs": ["item-link-page.mjs", "text/javascript"],
  "/assets/wallet-reference.mjs": ["wallet-reference.mjs", "text/javascript"],
  "/assets/wallet-passkey-controls.mjs": ["wallet-passkey-controls.mjs", "text/javascript"],
  "/assets/item-link-controls.mjs": ["item-link-controls.mjs", "text/javascript"],
  "/assets/vault-picker.mjs": ["vault-picker.mjs", "text/javascript"],
  "/assets/shared-page.mjs": ["shared-page.mjs", "text/javascript"],
  "/offline-worker.js": ["offline-worker.js", "text/javascript"],
  "/incident-worker.js": ["incident-worker.js", "text/javascript"],
  "/assets/offline-page.mjs": ["offline-page.mjs", "text/javascript"],
  "/assets/offline-cache.mjs": ["offline-cache.mjs", "text/javascript"],
  "/assets/offline-sync.mjs": ["offline-sync.mjs", "text/javascript"],
  "/assets/android-return.mjs": ["android-return.mjs", "text/javascript"],
  "/assets/account-devices.mjs": ["account-devices.mjs", "text/javascript"],
  "/assets/device-status.mjs": ["device-status.mjs", "text/javascript"],
  "/assets/device-controls.mjs": ["device-controls.mjs", "text/javascript"],
  "/assets/device-crypto.mjs": ["device-crypto.mjs", "text/javascript"],
  "/assets/vault.mjs": ["vault.mjs", "text/javascript"],
  "/assets/travel-controls.mjs": ["travel-controls.mjs", "text/javascript"],
  "/assets/managed-recovery.mjs": ["managed-recovery.mjs", "text/javascript"],
  "/assets/vault-lock.mjs": ["vault-lock.mjs", "text/javascript"],
  "/assets/vault-sign-out.mjs": ["vault-sign-out.mjs", "text/javascript"],
  "/assets/crypto.mjs": ["crypto.mjs", "text/javascript"],
  "/assets/incident-response.mjs": ["incident-response.mjs", "text/javascript"],
  "/assets/breach-monitoring.mjs": ["breach-monitoring.mjs", "text/javascript"],
  "/assets/breach-monitoring-client.mjs": ["breach-monitoring-client.mjs", "text/javascript"],
  "/assets/breach-monitoring-cycle.mjs": ["breach-monitoring-cycle.mjs", "text/javascript"],
  "/assets/incident-history-client.mjs": ["incident-history-client.mjs", "text/javascript"],
  "/assets/scoped-incident-history.mjs": ["scoped-incident-history.mjs", "text/javascript"],
  "/assets/shared-incident-rotation.mjs": ["shared-incident-rotation.mjs", "text/javascript"],
  "/assets/incident-notifications.mjs": ["incident-notifications.mjs", "text/javascript"],
  "/assets/incident-review-route.mjs": ["incident-review-route.mjs", "text/javascript"],
  "/assets/incident-delivery.mjs": ["incident-delivery.mjs", "text/javascript"],
  "/assets/hibp-catalog.mjs": ["hibp-catalog.mjs", "text/javascript"],
  "/assets/hibp-audit.mjs": ["hibp-audit.mjs", "text/javascript"],
  "/assets/account-hibp-audit.mjs": ["account-hibp-audit.mjs", "text/javascript"],
  "/assets/account-hibp-progress.mjs": ["account-hibp-progress.mjs", "text/javascript"],
  "/assets/hibp-audit-client.mjs": ["hibp-audit-client.mjs", "text/javascript"],
  "/assets/migration.mjs": ["migration.mjs", "text/javascript"],
  "/assets/migration-controls.mjs": ["migration-controls.mjs", "text/javascript"],
  "/assets/credential-health.mjs": ["credential-health.mjs", "text/javascript"],
  "/assets/item-types.mjs": ["item-types.mjs", "text/javascript"],
  "/assets/item-controls.mjs": ["item-controls.mjs", "text/javascript"],
  "/assets/organization.mjs": ["organization.mjs", "text/javascript"],
  "/assets/totp.mjs": ["totp.mjs", "text/javascript"],
  "/assets/checkout-client.mjs": ["checkout-client.mjs", "text/javascript"],
  "/assets/password-generator.mjs": ["password-generator.mjs", "text/javascript"],
  "/assets/vault.css": ["vault.css", "text/css"],
  "/help/": ["help.html", "text/html"],
} as const;
const assets = new Map(Object.entries(assetTypes).map(([path, [file, type]]) => [
  path, { type, body: readFileSync(new URL("./web/" + file, import.meta.url)) },
]));

function eventPage(path: string, target: string) {
  const params = new URLSearchParams(target.slice(path.length + 1));
  if ([...params.keys()].some(key => key !== "after" && key !== "limit") ||
      params.getAll("after").length > 1 || params.getAll("limit").length > 1) throw new Problem(400);
  const after = params.get("after");
  const limit = params.get("limit") ?? "50";
  if ((after !== null && (after.length !== 32 || /[^a-f0-9]/.test(after))) || !/^[1-9][0-9]{0,2}$/.test(limit) ||
      /[^0-9]/.test(limit) || Number(limit) > 100) throw new Problem(400);
  return [after, Number(limit)] as const;
}

function uuid(value: unknown): string {
  if (typeof value !== "string" || !UUID_PATTERN.test(value) || value !== value.toLowerCase()) throw new Problem(400);
  return value;
}

function encoded(value: unknown, min: number, max = min): string {
  if (typeof value !== "string" || value.length > Math.ceil(max * 4 / 3) || !codePattern.test(value)) {
    throw new Problem(400);
  }
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length < min || bytes.length > max || bytes.toString("base64url") !== value) throw new Problem(400);
  return value;
}

function offlineDeviceProof(request: IncomingMessage) {
  const proof = request.headers["x-openpass-device"];
  if (typeof proof !== "string" || proof.length !== 43 || !codePattern.test(proof) ||
      Buffer.from(proof, "base64url").toString("base64url") !== proof) throw new Problem(403);
  return proof;
}

function envelope(value: unknown, min: number, max = min): Envelope {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, "iv") || !Object.hasOwn(value, "data")) throw new Problem(400);
  const { iv, data } = value as Record<string, unknown>;
  return { iv: encoded(iv, 12), data: encoded(data, min, max) };
}


function keyGeneration(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value === Number.MAX_SAFE_INTEGER) {
    throw new Problem(400);
  }
  return value;
}

function scheduledMonitoringVersion(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value >= 1_000_000) {
    throw new Problem(400);
  }
  return value;
}

function rotationEpoch(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 ||
      value === Number.MAX_SAFE_INTEGER) throw new Problem(400);
  return value;
}

function recoveryKit(value: unknown): RecoveryKit | null {
  if (value === null) return null;
  if (!value || typeof value !== "object" || Object.keys(value).length !== 3) throw new Problem(400);
  const { x, y, capsule } = value as Record<string, unknown>;
  const kit = { x: encoded(x, 32), y: encoded(y, 32), capsule: envelope(capsule, 128, 320) };
  try {
    rotationPublicKey(kit);
  } catch {
    throw new Problem(400);
  }
  return kit;
}

function rotationEnrollment(value: unknown): VaultRotation {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 3) throw new Problem(400);
  const { x, y, signer } = value as Record<string, unknown>;
  const rotation = { generation: 1, x: encoded(x, 32), y: encoded(y, 32), signer: envelope(signer, 100, 256) };
  try {
    rotationPublicKey(rotation);
  } catch {
    throw new Problem(400);
  }
  return rotation;
}

const maxItemWrite = 49_152 + Math.ceil(maxAttachmentCiphertext * 4 / 3) + 128;

function itemContent(value: unknown): { sealed: ItemEnvelope | null; attachment?: Envelope } {
  if (value === null) return { sealed: null };
  if (!value || typeof value !== "object" || !Object.hasOwn(value, "summary") ||
      !Object.hasOwn(value, "secret")) throw new Problem(400);
  const hasAttachment = Object.hasOwn(value, "attachment");
  if (Object.keys(value).length !== (hasAttachment ? 3 : 2)) throw new Problem(400);
  const { summary, secret, attachment } = value as Record<string, unknown>;
  const sealed = { summary: envelope(summary, 17, 7000), secret: envelope(secret, 17, 25000) };
  return hasAttachment ? { sealed, attachment: envelope(attachment, 19, maxAttachmentCiphertext) } : { sealed };
}

export function createVaultServer(options: VaultServerOptions) {
  const url = new URL(options.origin);
  if (url.protocol !== "https:" || url.origin !== options.origin) throw new TypeError("Vault requires an HTTPS origin");
  const clock = options.clock ?? Date.now;
  const browserOfflineAccess = options.browserOfflineAccess !== false;
  const passkeyLookup = createWalletLookup(options.walletLookup, clock);
  const extensionOrigin = options.qa ? options.origin : "https://127.0.0.1:8443";
  const extensionId = options.qa?.extensionId ?? "dagajpdnnddepkfecedkledlmihefcpa";
  if (!/^[a-p]{32}$/.test(extensionId)) throw new TypeError("Invalid extension identity");
  const binding = "export const extensionId = " + JSON.stringify(extensionId) + ";\n"
    + "export const vaultOrigin = " + JSON.stringify(extensionOrigin) + ";\n";
  const registrationHome = options.personalRegistration
    ? Buffer.from(assets.get("/")!.body.toString("utf8").replace('id="register-link" href="/auth/register" hidden',
      'id="register-link" href="/auth/register"'))
    : undefined;
  const companies = companyVaults(options.companyVaults);
  const sessions = new Map<string, Session>();
  const certificate = options.trustedAndroidCertificate;
  if (certificate !== undefined && !/^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(certificate)) {
    throw new TypeError("Expected the Android signing certificate SHA-256 fingerprint");
  }
  const bySubject = new Map<string, VaultAccount>(options.accounts.map(({ subject, tenant, recoveryScope: scope, managedTravel, sharedGuest, family, organization }) =>
    [subject, { subject, tenant, recoveryScope: recoveryScope(scope), managedTravel: managedTravelMembership(managedTravel),
      sharedGuest, family: familyScope(family), organization: organizationScope(organization) }]));
  if (options.accounts.some(account => (account.sharedGuest !== undefined && typeof account.sharedGuest !== "boolean") ||
      (account.sharedGuest && (account.recoveryScope || account.managedTravel?.role === "administrator" || account.family || account.organization)))) {
    throw new TypeError("Invalid shared guest account");
  }
  if (bySubject.size !== options.accounts.length ||
      (options.personalRegistration !== undefined && typeof options.personalRegistration !== "boolean")) {
    throw new TypeError("Invalid vault account mapping");
  }
  const directories = options.directories ?? [];
  const directory = directoryPolicy(directories, options.accounts, options.oidc.issuer);
  const authenticateSubscriber = eventSubscribers(options.eventSubscribers ?? [], options.oidc.issuer, directories.map(({ token }) => token));
  const partners = partnerPolicy(options.partnerIntegrations ?? [], options.accounts, options.oidc.issuer,
    [...directories, ...(options.eventSubscribers ?? []), ...(options.browserHandoffGrants ?? [])].map(({ token }) => token));
  function accountEpoch(actor: Actor): string | null | undefined {
    const account = bySubject.get(actor.subject);
    if (actor.issuer !== options.oidc.issuer || account?.tenant !== actor.tenant) return;
    const managed = directory.targetFor(actor);
    return managed ? db.directory.epoch(managed) ?? undefined : null;
  }

  function activeAccount(actor: Actor) {
    if (accountEpoch(actor) !== undefined) return bySubject.get(actor.subject);
  }

  function sharedGuest(actor: Actor) {
    return activeAccount(actor)?.sharedGuest === true;
  }

  function regularAccount(actor: Actor) {
    const account = activeAccount(actor);
    return !!account && account.sharedGuest !== true;
  }

  function configuredOrganization(actor: Actor): OrganizationScope | undefined {
    const original = activeAccount(actor)?.organization;
    if (!original) return;
    // Departures remain in force when Employee support is switched off.
    const remains = (id: string) => !db.employees.departed(actor, id);
    const additional = original.memberOf?.filter(remains) ?? [];
    if (remains(original.id)) return { ...original, memberOf: additional };
    // A secondary membership can never inherit the primary administrator role.
    if (additional[0]) return { id: additional[0], role: "member", memberOf: additional.slice(1) };
  }

  const handoffs = browserHandoffs({
    entries: options.browserHandoffGrants ?? [], accounts: options.accounts, issuer: options.oidc.issuer, clock,
    reservedTokens: [...directories, ...(options.eventSubscribers ?? [])].map(({ token }) => token),
    eligibleEpoch(actor) {
      const epoch = accountEpoch(actor);
      return epoch === undefined || db.travelRestricted(actor) ? undefined : epoch;
    },
    audit: (...entry) => db.browserHandoffAudit(...entry),
  });

  const db = openHumanVault(options.dbPath, clock, actor => activeAccount(actor)?.recoveryScope,
    actor => activeAccount(actor)?.managedTravel, sharedGuest, regularAccount,
    actor => activeAccount(actor)?.family, configuredOrganization);
  const { familyBenefit, signIn } = (() => {
    try {
      const registered = db.personalRegistrations.list(options.oidc.issuer);
      for (const account of registered) {
        if (bySubject.has(account.subject)) throw new TypeError("Conflicting personal account binding");
        bySubject.set(account.subject, account);
      }
      if (bySubject.size === 0 && !options.personalRegistration) throw new TypeError("Invalid vault account mapping");
      const familyBenefit = familyBenefitPolicy([...options.accounts, ...registered], options.oidc.issuer);
      const configuredSubjects = new Set(options.accounts.map(account => account.subject));
      function resolvePrimary(subject: string, register: boolean): Actor | undefined {
        if (!subject || subject.length > 512 || (register && configuredSubjects.has(subject))) throw new Problem(401);
        const found = db.personalRegistrations.find(options.oidc.issuer, subject);
        if (!found && !register) return;
        const account = found ?? db.personalRegistrations.create(options.oidc.issuer, subject);
        const previous = bySubject.get(subject);
        if (previous && previous.tenant !== account.tenant) throw new Problem(401);
        bySubject.set(subject, account);
        familyBenefit.register(account);
        return { issuer: options.oidc.issuer, tenant: account.tenant, subject };
      }
      const signIn = createVaultSignIn({
        origin: options.origin, primary: options.oidc, jwks: options.jwks, providers: options.providers,
        accounts: [...options.accounts, ...registered], clock, fetch: options.oidcFetch,
        resolvePrimary, registrationEnabled: options.personalRegistration === true,
        renewPrimarySession: options.qa?.renew, android: Boolean(certificate),
        beginAdmission() {
          const active = directories.length ? db.directory.activeEpochs() : undefined;
          return actor => {
            const epoch = accountEpoch(actor);
            if (epoch === undefined || (epoch !== null && !active?.has(epoch))) throw new Problem(401);
            return epoch;
          };
        },
        openSession({ actor, epoch, tokenExpires, binding, providerId, assuranceUntil, renewal, username }, now) {
          const expires = renewal ? now + 86_400_000 : Math.min(tokenExpires, now + 900_000);
          // Android can redeem a previously approved return after the directory changes.
          if (tokenExpires <= now || expires <= now || epoch !== accountEpoch(actor)) throw new Problem(401);
          for (const [key, session] of sessions) {
            if (session.expires <= now) sessions.delete(key);
          }
          if (sessions.size >= 128) throw new Problem(503);
          const id = randomBytes(32).toString("base64url");
          sessions.set(id, { actor, expires, epoch, binding, providerId, assuranceUntil, renewal, username,
            csrf: randomBytes(32).toString("base64url") });
          return { setCookie: `${cookieName}=${id}; ${cookieAttributes}; Max-Age=${Math.floor((expires - now) / 1000)}` };
        },
      });
      return { familyBenefit, signIn };
    } catch (error) {
      db.close();
      throw error;
    }
  })();

  function familyParticipant(actor: Actor) {
    const pair = db.familyBenefits.pairFor(actor);
    if (!pair) return familyBenefit(actor);
    if (pair.work.issuer === actor.issuer && pair.work.tenant === actor.tenant && pair.work.subject === actor.subject) {
      return { pair, side: "work" as const };
    }
    return { pair, side: "personal" as const };
  }

  function familyPairEligible(participant: NonNullable<ReturnType<typeof familyParticipant>>) {
    return !db.familyBenefits.pairFor(participant.pair[participant.side]) ||
      familyBenefit.eligible(participant.pair.work, participant.pair.personal);
  }

  try {
    db.household.reconcile();
    db.partners.retireUnconfigured(partners.versions);
    if (!browserOfflineAccess) db.retireOfflineDevices();
  } catch (error) {
    db.close();
    throw error;
  }

  function requireTravelAccess(actor: Actor) {
    if (!db.travelRestricted(actor)) return;
    const { vaultId, generation } = db.travelStatus(actor);
    throw new TravelRestriction(vaultId, generation);
  }

  function presentVault(actor: Actor, vault: ReturnType<typeof db.getVault>) {
    if (!vault) return vault;
    const { recovery, ...key } = vault.key;
    const visible = activeAccount(actor)?.recoveryScope
      ? { id: vault.id, key, recoveryKitActive: Boolean(recovery) } : vault;
    if (!recovery) return visible;
    // Match the saved copy without returning the managed recovery capsule or verifier.
    const hex = createHash("sha256").update("openpass-kit-id-v1:" + recovery.x + ":" + recovery.y)
      .digest("hex").slice(0, 16).toUpperCase();
    return { ...visible, recoveryKitId: hex.match(/.{4}/g)?.join("-") };
  }

  async function servePublic(request: IncomingMessage, response: ServerResponse, path: string, target: string) {
    if (await signIn.serve(request, response, path, target)) return true;
    switch (path) {
      case "/assets/extension-binding.mjs":
        baseHeaders(response);
        response.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8" });
        response.end(binding);
        return true;
      case "/.well-known/assetlinks.json":
        if (!certificate) return false;
        sendJson(response, 200, [{ relation: ["delegate_permission/common.handle_all_urls"], target: {
          namespace: "android_app", package_name: "one.opensoft.openpass.vault", sha256_cert_fingerprints: [certificate],
        } }]);
        return true;
      case "/auth/android/finish":
      case "/auth/android/return":
        if (!certificate) return false;
        baseHeaders(response);
        response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        response.end('<!doctype html><html lang="en"><meta name="viewport" content="width=device-width, initial-scale=1">'
          + '<title>Return to openPass</title><link rel="stylesheet" href="/assets/vault.css">'
          + '<main><h1>Return to openPass</h1><a id="return" class="primary" hidden>Continue in openPass</a>'
          + '<p>If the app does not open, check its verified links and restart sign-in in the app.</p></main>'
          + '<script type="module" src="/assets/android-return.mjs"></script></html>');
        return true;
      case "/healthz":
        sendJson(response, 200, { status: "ready" });
        return true;
      case "/auth/complete":
        baseHeaders(response);
        response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        response.end('<!doctype html><html lang="en"><meta charset="utf-8"><title>Continue to openPass</title>'
          + '<meta http-equiv="refresh" content="0;url=/"><main><a href="/">Continue to the vault</a></main></html>');
        return true;
      default: {
        const asset = assets.get(path);
        if (!asset) return false;
        baseHeaders(response, path === "/", ["/", "/employee/", "/shared/"].includes(path));
        const contentType = asset.type.startsWith("image/") ? asset.type : asset.type + "; charset=utf-8";
        response.writeHead(200, { "Content-Type": contentType });
        response.end(path === "/" && registrationHome ? registrationHome : asset.body);
        return true;
      }
    }
  }

  function validSession(session: Session) {
    return session.expires > clock() && session.epoch === accountEpoch(session.actor);
  }

  function currentSession(request: IncomingMessage): AuthorizedSession {
    const prefix = cookieName + "=";
    const cookies = request.headers.cookie?.split(";").map(value => value.trim())
      .filter(value => value.startsWith(prefix)) ?? [];
    const id = cookies.length === 1 ? cookies[0]!.slice(prefix.length) : "";
    const session = sessions.get(id);
    if (!session || !validSession(session)) {
      sessions.delete(id);
      throw new Problem(401);
    }
    return { id, session };
  }

  function checkSessionProof(request: IncomingMessage, session: Session) {
    const proof = request.headers["x-csrf-token"];
    // A loaded tab can still hold the previous session after another tab signs in.
    // Initial reads have only the cookie. Bound reads must match both.
    const read = request.method === "GET";
    if (read && proof === undefined) return;
    if ((!read && request.headers.origin !== options.origin) || typeof proof !== "string" || proof.length !== 43 ||
        !codePattern.test(proof) || !timingSafeEqual(Buffer.from(proof), Buffer.from(session.csrf))) {
      throw new Problem(read ? 401 : 403);
    }
  }


  function requireCurrentAccess(access: AuthorizedSession) {
    const { session } = access;
    if (sessions.get(access.id) !== session || !validSession(session) ||
        (session.renewal && session.renewal.expires <= clock())) throw new Problem(401);
  }

  async function renewIfNeeded(access: AuthorizedSession, renewal: Renewal) {
    renewal.pending ??= renewal.refresh()
      .then(expires => { renewal.expires = expires; })
      .catch(error => {
        if (error instanceof Problem && error.status === 401) sessions.delete(access.id);
        throw error;
      })
      .finally(() => { renewal.pending = undefined; });
    await renewal.pending;
  }

  async function readAuthenticatedBody(request: IncomingMessage, access: AuthorizedSession,
    keys: readonly string[], limit: number, optionalKeys: readonly string[] = []) {
    const body = await readObject(request, keys, limit, optionalKeys);
    requireCurrentAccess(access);
    return body;
  }

  async function readWrite(request: IncomingMessage, access: AuthorizedSession, keys: readonly string[], limit: number,
    optionalKeys: readonly string[] = []) {
    const body = await readAuthenticatedBody(request, access, keys, limit, optionalKeys);
    requireTravelAccess(access.session.actor);
    return body;
  }

  async function serveWalletPasskey(request: IncomingMessage, response: ServerResponse, access: AuthorizedSession,
    audit: RequestAudit, vault: string, item: string) {
    const { actor } = access.session;
    audit.item = item;
    if (request.method === "GET") {
      const { itemVersion, revision, sealed } = db.walletPasskeys.get(actor, vault, item);
      return sendJson(response, 200, { itemVersion, revision, sealed, available: Boolean(options.walletPreview),
        lookup: passkeyLookup.enabled(actor) });
    }
    const operation = request.method === "PUT" ? "link" : "use";
    const unlink = request.method === "DELETE";
    if (!unlink && request.method !== "PUT" && request.method !== "POST") throw new Problem(400);
    audit.action = unlink ? "wallet_passkey_unlink" : "wallet_passkey_" + operation;
    const keys = ["itemVersion", "revision", ...(unlink ? [] : ["reference"])];
    if (operation === "link") keys.push("sealed");
    const body = await readWrite(request, access, keys, 2500);
    const itemVersion = keyGeneration(body.itemVersion);
    const revision = body.revision === null ? null : uuid(body.revision);
    const state = db.walletPasskeys.match(actor, vault, item, itemVersion, revision);
    if (unlink) {
      db.walletPasskeys.set(actor, vault, item, itemVersion, revision, null);
      db.audit(actor, audit.requestId, audit.action, 200, item);
      return sendJson(response, 200, {});
    }
    const reference = walletReference(body.reference);
    const binding = referenceBinding(reference);
    const sealed = operation === "link" ? envelope(body.sealed, 17, 1024) : null;
    const linkedThroughLookup = operation === "use" && state.binding === lookupReferenceBinding(binding, itemVersion);
    if (operation === "use" && state.binding !== binding && !linkedThroughLookup) throw new Problem(403);
    const provider = linkedThroughLookup
      ? passkeyLookup.enabled(actor) ? options.walletLookup?.use : undefined
      : options.walletPreview;
    const status = await walletPreview(provider, operation, actor, reference);
    requireCurrentAccess(access);
    requireTravelAccess(actor);
    db.walletPasskeys.match(actor, vault, item, itemVersion, revision);
    if (status === "denied") throw new Problem(403);
    if (status === "approved" && sealed) db.walletPasskeys.set(actor, vault, item, itemVersion, revision, { binding, sealed });
    db.audit(actor, audit.requestId, audit.action, status === "unavailable" ? 503 : 200, item);
    return sendJson(response, 200, { status });
  }

  async function servePasskeyLookup(request: IncomingMessage, response: ServerResponse, access: AuthorizedSession,
    audit: RequestAudit, vault: string, item: string) {
    const { actor } = access.session;
    if (request.method !== "POST") throw new Problem(400);
    const body = await readWrite(request, access, ["operation", "itemVersion", "revision", "origin"], 3500,
      ["binding", "reference", "sealed", "until", "proof"]);
    const { operation, origin } = body;
    if (!lookupOrigin(origin)) throw new Problem(400);
    const itemVersion = keyGeneration(body.itemVersion);
    const revision = body.revision === null ? null : uuid(body.revision);
    const current = db.walletPasskeys.match(actor, vault, item, itemVersion, revision);
    const context = [access.id, vault, item, itemVersion, revision, origin];
    const binding = body.binding === undefined ? undefined : body.binding;
    const reference = body.reference === undefined ? undefined : walletReference(body.reference);
    if ((binding !== undefined && !opaque(binding)) || (reference && reference.origin !== origin)) throw new Problem(400);
    const account = typeof binding === "string" ? accountBinding(origin, binding, itemVersion) : null;
    const linked = reference ? lookupReferenceBinding(referenceBinding(reference), itemVersion) : null;
    if (operation === "save") {
      const digest = linked ?? account;
      if ((binding && reference) || !digest || !passkeyLookup.enabled(actor) ||
          !passkeyLookup.permitted(context, digest, body.until, body.proof)) throw new Problem(403);
      const sealed = envelope(body.sealed, 17, 1024);
      const action = linked ? "wallet_passkey_link" : "wallet_passkey_confirm_account";
      db.walletPasskeys.set(actor, vault, item, itemVersion, revision, { binding: digest, sealed },
        () => db.audit(actor, audit.requestId, action, 200, item));
      return sendJson(response, 200, {});
    }
    if (operation !== "lookup" && operation !== "confirm" && operation !== "link") throw new Problem(400);
    if (body.sealed !== undefined || body.until !== undefined || body.proof !== undefined) throw new Problem(400);
    if ((account && account !== current.binding) ||
        (linked && linked !== current.binding && (!reference || referenceBinding(reference) !== current.binding)) ||
        (operation === "confirm" && (account || linked || current.sealed)) ||
        (operation === "link" && (!account || linked))) throw new Problem(403);
    const result = await passkeyLookup.request(access.session, actor, { operation, origin,
      ...(typeof binding === "string" && { binding }), ...(reference && { reference: reference.credentialRef }) });
    requireCurrentAccess(access);
    requireTravelAccess(actor);
    db.walletPasskeys.match(actor, vault, item, itemVersion, revision);
    if (!passkeyLookup.enabled(actor)) return sendJson(response, 200, { status: "unavailable" });
    const digest = result.binding ? accountBinding(origin, result.binding, itemVersion) : result.reference
      ? lookupReferenceBinding(referenceBinding(walletReference({ provider: "openWallet", version: "openpass-wallet-preview-1",
        credentialRef: result.reference, origin })), itemVersion) : null;
    const { expiresAt, ...answer } = result;
    if (expiresAt !== undefined) {
      // Validate absolute expiry on the server. The browser only needs the remaining interval.
      const expiresInMs = expiresAt - clock();
      return sendJson(response, 200, expiresInMs > 0 && Number.isSafeInteger(expiresInMs) && expiresInMs <= 60_000
        ? { ...answer, expiresInMs } : { status: "unavailable" });
    }
    return sendJson(response, 200, { ...answer, ...(digest && passkeyLookup.permit(context, digest)) });
  }

  async function serveItems(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const { actor } = access.session;
    const match = /^\/v1\/vault\/([^/]+)\/items(?:\/([^/]+)(?:\/attachment\/([1-9]\d{0,2}))?)?$/.exec(path);
    if (!match) throw new Problem(400);
    const vault = uuid(match[1]);
    if (match[2] === undefined && request.method === "GET") {
      audit.action = "list_items";
      const rows = db.latest(actor, vault);
      db.audit(actor, audit.requestId, audit.action, 200, null);
      return sendJson(response, 200, rows);
    }
    const item = uuid(match[2]);
    audit.item = item;
    if (match[3] !== undefined) {
      if (request.method !== "GET") throw new Problem(400);
      audit.action = "read_attachment";
      const attachment = db.readAttachment(actor, vault, item, Number(match[3]));
      db.audit(actor, audit.requestId, audit.action, 200, item);
      return sendJson(response, 200, attachment);
    }
    if (request.method === "GET") {
      audit.action = "read_history";
      const rows = db.history(actor, vault, item);
      db.audit(actor, audit.requestId, audit.action, 200, item);
      return sendJson(response, 200, rows);
    }
    if (request.method !== "PUT") throw new Problem(400);

    audit.action = "write_version";
    const offline = request.headers["x-openpass-write"] === "offline";
    if (offline && !browserOfflineAccess) throw new Problem(403);
    const body = await readWrite(request, access, ["expectedVersion", "envelope"], maxItemWrite);
    const { expectedVersion } = body;
    if (typeof expectedVersion !== "number" || !Number.isSafeInteger(expectedVersion) ||
        expectedVersion < 0 || expectedVersion > maxItemVersion) throw new Problem(400);
    const { sealed, attachment } = itemContent(body.envelope);

    const proof = offline ? offlineDeviceProof(request) : undefined;
    const version = db.put(actor, vault, item, expectedVersion, sealed, attachment, audit.requestId, proof);
    return sendJson(response, 201, { version });
  }

  async function serveCollections(request: IncomingMessage, response: ServerResponse, vault: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const { actor } = access.session;
    if (request.method === "GET") {
      audit.action = "read_collections";
      return sendJson(response, 200, db.readCollections(actor, vault, audit.requestId));
    }
    if (request.method !== "PUT") throw new Problem(400);
    audit.action = "write_collections";
    const { expectedVersion, sealed } = await readWrite(request, access, ["expectedVersion", "sealed"], 49_152);
    if (typeof expectedVersion !== "number" || !Number.isSafeInteger(expectedVersion) ||
        expectedVersion < 0 || expectedVersion >= Number.MAX_SAFE_INTEGER) throw new Problem(400);
    const result = db.writeCollections(actor, vault, expectedVersion, envelope(sealed, 18, 32_768), audit.requestId);
    return sendJson(response, 200, result);
  }

  async function serveIncidentHistory(request: IncomingMessage, response: ServerResponse, vault: string,
    incident: string | undefined, access: AuthorizedSession, audit: RequestAudit) {
    const { actor } = access.session;
    if (request.method === "GET" && !incident) {
      audit.action = "read_incident_history";
      return sendJson(response, 200, db.readIncidentHistory(actor, vault, audit.requestId));
    }
    if (request.method !== "PUT" || !incident) throw new Problem(400);
    audit.action = "write_incident_history";
    const { expectedVersion, sealed } = await readWrite(request, access, ["expectedVersion", "sealed"], 49_152);
    if (typeof expectedVersion !== "number" || !Number.isSafeInteger(expectedVersion) ||
        expectedVersion < 0 || expectedVersion >= Number.MAX_SAFE_INTEGER) throw new Problem(400);
    return sendJson(response, 200, db.writeIncidentHistory(actor, vault, incident,
      expectedVersion, envelope(sealed, 18, 32_768), audit.requestId));
  }

  function serveIncidentRevisions(request: IncomingMessage, response: ServerResponse, vault: string,
    incident: string, after: number, access: AuthorizedSession, audit: RequestAudit) {
    if (request.method !== "GET" || !Number.isSafeInteger(after)) throw new Problem(400);
    audit.action = "read_incident_revisions";
    return sendJson(response, 200, db.readIncidentRevisions(access.session.actor, vault, incident,
      after, 50, audit.requestId));
  }

  async function serveBreachMonitoring(request: IncomingMessage, response: ServerResponse, vault: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const { actor } = access.session;
    if (request.method === "GET") {
      audit.action = "read_breach_monitoring";
      return sendJson(response, 200, db.readBreachMonitoring(actor, vault, audit.requestId));
    }
    if (request.method !== "PUT") throw new Problem(400);
    audit.action = "write_breach_monitoring";
    // A partial audit can retain the previous complete coverage for all 100 Personal items.
    const { expectedVersion, sealed, inventory } = await readWrite(request, access,
      ["expectedVersion", "sealed"], 110_000, ["inventory"]);
    if (typeof expectedVersion !== "number" || !Number.isSafeInteger(expectedVersion) ||
        expectedVersion < 0 || expectedVersion >= Number.MAX_SAFE_INTEGER) throw new Problem(400);
    let checkedInventory: { id: string; version: number; archived: boolean }[] | undefined;
    if (inventory !== undefined) {
      if (!Array.isArray(inventory) || inventory.length > maxVaultItems) throw new Problem(400);
      const rows = inventory.map(row => {
        if (!row || typeof row !== "object" || Array.isArray(row) ||
            Object.keys(row).length !== 3 ||
            typeof row.version !== "number" || !Number.isSafeInteger(row.version) ||
            row.version < 1 || row.version > maxItemVersion || typeof row.archived !== "boolean") {
          throw new Problem(400);
        }
        return { id: uuid(row.id), version: row.version, archived: row.archived };
      });
      if (rows.some((row, index) => index > 0 && rows[index - 1]!.id >= row.id)) throw new Problem(400);
      checkedInventory = rows;
    }
    return sendJson(response, 200, db.writeBreachMonitoring(actor, vault,
      expectedVersion, envelope(sealed, 18, 81_920), audit.requestId, checkedInventory));
  }

  async function serveArchive(request: IncomingMessage, response: ServerResponse, vault: string, item: string,
    access: AuthorizedSession, audit: RequestAudit) {
    if (request.method !== "PUT") throw new Problem(400);
    audit.item = item;
    const { expectedVersion, archived } = await readWrite(request, access, ["expectedVersion", "archived"], 256);
    if (typeof expectedVersion !== "number" || !Number.isSafeInteger(expectedVersion) ||
        expectedVersion < 1 || expectedVersion > maxItemVersion || typeof archived !== "boolean") throw new Problem(400);
    audit.action = archived ? "archive_item" : "unarchive_item";
    db.setArchive(access.session.actor, vault, item, expectedVersion, archived, audit.requestId);
    return sendJson(response, 200, {});
  }


  function retireDeviceSessions(access: AuthorizedSession) {
    const { issuer, tenant, subject } = access.session.actor;
    for (const [id, session] of sessions) {
      if ((boundDevice(session) || boundAccount(session)) && session.actor.subject === subject && session.actor.tenant === tenant &&
          session.actor.issuer === issuer && session !== access.session) sessions.delete(id);
    }
    clearDeviceBinding(access.session);
  }

  async function serveRotation(request: IncomingMessage, response: ServerResponse, vault: string,
    access: AuthorizedSession, audit: RequestAudit) {
    if (request.method !== "PUT") throw new Problem(400);
    audit.action = "rotate_vault_key";
    const { expectedGeneration, salt, wrapped, signature } = await readWrite(request, access,
      ["expectedGeneration", "salt", "wrapped", "signature"], 1024);
    const next = { salt: encoded(salt, 16), wrapped: envelope(wrapped, 48) };
    const key = db.rotateVaultKey(access.session.actor, vault, keyGeneration(expectedGeneration), next,
      encoded(signature, 64), audit.requestId);
    retireDeviceSessions(access);
    return sendJson(response, 200, presentVault(access.session.actor, { id: vault, key }));
  }

  async function serveKitUpdate(request: IncomingMessage, response: ServerResponse,
    access: AuthorizedSession, audit: RequestAudit) {
    audit.action = "update_recovery_kit";
    const { vault, expectedGeneration, kit, signature } = await readWrite(request, access,
      ["vault", "expectedGeneration", "kit", "signature"], 1536);
    const id = uuid(vault);
    const key = db.updateRecoveryKit(access.session.actor, id, keyGeneration(expectedGeneration),
      recoveryKit(kit), encoded(signature, 64), audit.requestId);
    retireDeviceSessions(access);
    return sendJson(response, 200, presentVault(access.session.actor, { id, key }));
  }

  function revokePeerSessions(access: AuthorizedSession) {
    const { issuer, tenant, subject } = access.session.actor;
    for (const [id, { actor }] of sessions) {
      if (id !== access.id && actor.issuer === issuer && actor.tenant === tenant && actor.subject === subject) {
        sessions.delete(id);
      }
    }
  }

  async function serveRecovery(request: IncomingMessage, response: ServerResponse,
    access: AuthorizedSession, audit: RequestAudit) {
    audit.action = "recover_vault";
    const { vault, expectedGeneration, salt, wrapped, kitSignature, vaultSignature, approval } = await readWrite(request, access,
      ["vault", "expectedGeneration", "salt", "wrapped", "kitSignature", "vaultSignature"], 1536, ["approval"]);
    const id = uuid(vault);
    const next = { salt: encoded(salt, 16), wrapped: envelope(wrapped, 48) };
    const key = db.completeRecovery(access.session.actor, id, keyGeneration(expectedGeneration), next,
      encoded(kitSignature, 64), encoded(vaultSignature, 64), audit.requestId,
      approval === undefined ? undefined : uuid(approval));
    clearDeviceBinding(access.session);
    revokePeerSessions(access);
    return sendJson(response, 200, presentVault(access.session.actor, { id, key }));
  }

  async function serveRecoveryRequest(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const { actor } = access.session;
    switch (request.method + " " + path) {
      case "GET /v1/recovery-requests":
        return sendJson(response, 200, db.recoveryStatus(actor));
      case "POST /v1/recovery-requests":
        audit.action = "request_managed_recovery";
        await readWrite(request, access, [], 32);
        return sendJson(response, 200, db.submitRecoveryRequest(actor, audit.requestId));
      case "POST /v1/recovery-requests/approve": {
        audit.action = "approve_managed_recovery";
        const { id } = await readWrite(request, access, ["id"], 128);
        db.approveRecoveryRequest(actor, uuid(id), audit.requestId);
        return sendJson(response, 200, {});
      }
      case "POST /v1/recovery-requests/material": {
        audit.action = "release_managed_recovery_material";
        const { id } = await readWrite(request, access, ["id"], 128);
        return sendJson(response, 200, db.recoveryMaterial(actor, uuid(id), audit.requestId));
      }
      default:
        throw new Problem(400);
    }
  }

  async function serveOfflineDevices(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const { actor } = access.session;
    const vault = uuid(request.headers["x-openpass-vault"]);
    switch (request.method + " " + path) {
      case "GET /v1/offline-devices":
        audit.action = "list_offline_devices";
        return sendJson(response, 200, db.listOfflineDevices(actor, vault));
      case "POST /v1/offline-devices":
        audit.action = "enroll_offline_device";
        await readWrite(request, access, [], 32);
        return sendJson(response, 201, db.enrollOfflineDevice(actor, vault, audit.requestId));
      case "GET /v1/offline-devices/current":
        audit.action = "check_offline_device";
        return sendJson(response, 200, db.checkOfflineDevice(actor, vault, offlineDeviceProof(request)));
      case "POST /v1/offline-devices/remove": {
        audit.action = "remove_offline_device";
        const { device } = await readWrite(request, access, ["device"], 128);
        db.removeOfflineDevice(actor, vault, uuid(device), audit.requestId);
        return sendJson(response, 200, {});
      }
      default:
        throw new Problem(400);
    }
  }

  async function serveTravel(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const { actor } = access.session;
    switch (request.method + " " + path) {
      case "GET /v1/travel":
        return sendJson(response, 200, db.travelStatus(actor));
      case "GET /v1/travel/managed":
        return sendJson(response, 200, db.managedTravelStatus(actor, [...bySubject.keys()]));
      case "PUT /v1/travel/personal": {
        audit.action = "set_personal_travel";
        const { enabled } = await readAuthenticatedBody(request, access, ["enabled"], 64);
        if (typeof enabled !== "boolean") throw new Problem(400);
        return sendJson(response, 200, db.setPersonalTravel(actor, enabled, audit.requestId));
      }
      case "PUT /v1/travel/managed": {
        audit.action = "set_managed_travel";
        const { subject, enabled } = await readAuthenticatedBody(request, access, ["subject", "enabled"], 4096);
        if (typeof enabled !== "boolean" || typeof subject !== "string" || !bySubject.has(subject)) throw new Problem(403);
        return sendJson(response, 200, db.setManagedTravel(actor, subject, enabled, audit.requestId));
      }
      default:
        throw new Problem(400);
    }
  }

  async function serveItemLinks(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const actor = access.session.actor;
    const owned = /^\/v1\/item-links\/owned\/([^/]+)(?:\/([^/]+))?$/.exec(path);
    if (owned) {
      const item = uuid(owned[1]);
      if (request.method === "GET" && !owned[2]) return sendJson(response, 200, db.links.history(actor, item));
      if (request.method === "POST" && !owned[2]) {
        audit.action = "create_item_link";
        const body = await readWrite(request, access, ["id", "expectedVersion", "recipient", "durationSeconds", "sealed"], 12_000);
        const id = uuid(body.id);
        audit.item = id;
        const { recipient, expectedVersion, durationSeconds } = body;
        const duration = itemLinkDurations.find(seconds => seconds === durationSeconds);
        if (!duration || typeof expectedVersion !== "number" || !Number.isInteger(expectedVersion) ||
            expectedVersion < 1 || expectedVersion > maxItemVersion || typeof recipient !== "string" ||
            !recipient || recipient.length > 512) throw new Problem(400);
        if (recipient === actor.subject || !regularAccount({ ...actor, subject: recipient })) throw new Problem(403);
        db.links.create(actor, { id, item, version: expectedVersion, recipient, duration,
          sealed: envelope(body.sealed, 17, maxItemLinkCiphertext) }, audit.requestId);
        return sendJson(response, 201, { id });
      }
      if (request.method === "DELETE" && owned[2]) {
        audit.action = "revoke_item_link";
        const id = uuid(owned[2]);
        audit.item = id;
        db.links.revoke(actor, item, id, audit.requestId);
        return sendJson(response, 200, {});
      }
      throw new Problem(400);
    }

    const redeem = /^\/v1\/item-links\/([^/]+)(\/open)?$/.exec(path);
    if (!redeem) throw new Problem(400);
    const id = uuid(redeem[1]);
    audit.item = id;
    if (request.method === "GET" && !redeem[2]) {
      audit.action = "check_item_link";
      return sendJson(response, 200, db.links.admit(actor, id));
    }
    if (request.method === "POST" && redeem[2]) {
      audit.action = "open_item_link";
      await readWrite(request, access, [], 32);
      return sendJson(response, 200, db.links.admit(actor, id, audit.requestId));
    }
    throw new Problem(400);
  }

  async function serveMigration(request: IncomingMessage, response: ServerResponse, vault: string,
    access: AuthorizedSession, audit: RequestAudit, view?: string) {
    const { actor } = access.session;
    if (request.method === "GET") {
      audit.action = "read_migration";
      const snapshot = db.readMigration(actor, vault, audit.requestId);
      if (view === "marker") return sendJson(response, 200, { marker: snapshot.marker });
      if (view === "export") return sendJson(response, 200, { marker: snapshot.marker, rows: snapshot.rows });
      return sendJson(response, 200, snapshot);
    }
    if (view || request.method !== "POST") throw new Problem(400);
    audit.action = "import_migration";
    const { marker, items } = await readWrite(request, access, ["marker", "items"], maxVaultItems * 49_152 + 1024);
    if (!Array.isArray(items) || !items.length || items.length > maxVaultItems) throw new Problem(400);
    const checked = items.map((entry: unknown) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry) || Object.keys(entry).length !== 3 ||
          !Object.hasOwn(entry, "id") || !Object.hasOwn(entry, "envelope") || !Object.hasOwn(entry, "receipt")) {
        throw new Problem(400);
      }
      const { id, envelope: item, receipt } = entry as Record<string, unknown>;
      const { sealed, attachment } = itemContent(item);
      if (!sealed || attachment) throw new Problem(400);
      return { id: uuid(id), envelope: sealed, receipt: envelope(receipt, 82) };
    });
    return sendJson(response, 201, db.importMigration(actor, vault, encoded(marker, 32), checked, audit.requestId));
  }

  async function serveOrganizationPartners(request: IncomingMessage, response: ServerResponse,
    access: AuthorizedSession, audit: RequestAudit) {
    const { actor } = access.session;
    const organization = configuredOrganization(actor);
    if (organization?.role !== "administrator") throw new Problem(403);
    const configured = partners.list({ issuer: actor.issuer, tenant: actor.tenant, organization: organization.id });
    if (request.method === "GET") return sendJson(response, 200, configured.map(db.partners.view));
    audit.action = "organization_partner_decision";
    const { id, version, revision, decision } = await readWrite(request, access, ["id", "version", "revision", "decision"], 512);
    if (!isOrganizationId(id) || (decision !== "approve" && decision !== "revoke")) throw new Problem(400);
    const partner = configured.find(entry => entry.id === id);
    if (!partner) throw new Problem(403);
    return sendJson(response, 200, db.partners.decide(partner, actor.subject, version, revision, decision, audit.requestId));
  }

  async function serveOrganization(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const actor = access.session.actor;
    audit.action = "organization_request";
    switch (request.method + " " + path) {
      case "GET /v1/organization":
        return sendJson(response, 200, db.organization.view(actor));
      case "GET /v1/organization/reports": {
        audit.action = "read_organization_report";
        const organization = configuredOrganization(actor);
        if (organization?.role !== "administrator") throw new Problem(403);
        const { issuer, tenant } = actor;
        return sendJson(response, 200, db.reporting.report({ issuer, tenant, organization: organization.id }));
      }
      case "GET /v1/organization/partners":
      case "POST /v1/organization/partners":
        return serveOrganizationPartners(request, response, access, audit);
      case "POST /v1/organization/group": {
        audit.action = "organization_create_group";
        const { group } = await readWrite(request, access, ["group"], 512);
        if (!isOrganizationId(group)) throw new Problem(400);
        db.organization.addGroup(actor, group, audit.requestId);
        return sendJson(response, 201, {});
      }
      case "PUT /v1/organization/membership": {
        audit.action = "organization_set_membership";
        const { group, subject, active } = await readWrite(request, access, ["group", "subject", "active"], 4096);
        if (!isOrganizationId(group) || typeof subject !== "string" || !subject || subject.length > 512 ||
            typeof active !== "boolean") throw new Problem(400);
        const managed = directory.targetFor({ ...actor, subject });
        if (managed?.scope.groups.includes(group)) throw new Problem(403);
        db.organization.setMembership(actor, group, subject, active, audit.requestId);
        return sendJson(response, 200, {});
      }
      case "PUT /v1/organization/policy": {
        audit.action = "organization_set_policy";
        const { vault, group, limit } = await readWrite(request, access, ["vault", "group", "limit"], 512);
        if (!isOrganizationId(group) || (limit !== "viewer" && limit !== "editor")) throw new Problem(400);
        db.organization.setPolicy(actor, uuid(vault), group, limit, audit.requestId);
        return sendJson(response, 200, {});
      }
      default:
        throw new Problem(400);
    }
  }

  async function serveFamilyPair(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit, candidate: "work" | "personal" | undefined) {
    const { actor } = access.session;
    switch (request.method + " " + path) {
      case "POST /v1/family-benefit/pair": {
        audit.action = "family_pair_issue";
        await readWrite(request, access, [], 32);
        if (candidate !== "work" || access.session.providerId === "primary" ||
            typeof accountEpoch(actor) !== "string" || familyParticipant(actor)) throw new Problem(403);
        return sendJson(response, 201, db.familyBenefits.issuePair(actor, audit.requestId));
      }
      case "POST /v1/family-benefit/pair/redeem": {
        audit.action = "family_pair_redeem";
        const { code } = await readWrite(request, access, ["code"], 256);
        if (candidate !== "personal" || typeof code !== "string" || familyParticipant(actor)) throw new Problem(403);
        db.familyBenefits.redeemPair(actor, code, familyBenefit.eligible,
          work => typeof accountEpoch(work) === "string", audit.requestId);
        return sendJson(response, 201, {});
      }
      case "POST /v1/family-benefit/pair/unlink": {
        audit.action = "family_pair_unlink";
        await readWrite(request, access, [], 32);
        const current = familyParticipant(actor);
        if (!current || !db.familyBenefits.pairFor(actor)) throw new Problem(403);
        db.familyBenefits.unpair(current, audit.requestId);
        return sendJson(response, 200, {});
      }
      default:
        throw new Problem(400);
    }
  }

  async function serveFamilyBenefit(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    audit.action = "family_benefit_request";
    const { actor } = access.session;
    const participant = familyParticipant(actor);
    const candidate = familyBenefit.candidate(actor);
    if (!participant && !candidate) throw new Problem(403);
    if (path.startsWith("/v1/family-benefit/pair")) {
      return serveFamilyPair(request, response, path, access, audit, candidate);
    }
    const eligibility = () => participant && familyPairEligible(participant)
      ? accountEpoch(participant.pair.work) : undefined;
    switch (request.method + " " + path) {
      case "GET /v1/family-benefit":
        return sendJson(response, 200, participant
          ? { ...db.familyBenefits.view(participant, eligibility),
            ...(db.familyBenefits.pairFor(actor) && { pairing: "self-service" }) }
          : { side: candidate, phase: "unpaired" });
      case "POST /v1/family-benefit/offer":
        audit.action = "family_benefit_offer";
        await readWrite(request, access, [], 32);
        {
          const current = familyParticipant(actor);
          if (!current || !familyPairEligible(current)) throw new Problem(403);
          db.familyBenefits.offer(current, () => accountEpoch(current.pair.work), audit.requestId);
        }
        return sendJson(response, 201, {});
      case "POST /v1/family-benefit/accept":
      case "POST /v1/family-benefit/unlink": {
        const action = path.endsWith("/accept") ? "accept" : "unlink";
        audit.action = "family_benefit_" + action;
        const { id } = await readWrite(request, access, ["id"], 256);
        const current = familyParticipant(actor);
        if (!current || !familyPairEligible(current)) throw new Problem(403);
        db.familyBenefits.change(current, () => accountEpoch(current.pair.work), uuid(id), action, audit.requestId);
        return sendJson(response, 200, {});
      }
      default:
        throw new Problem(400);
    }
  }

  async function serveFamily(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const actor = access.session.actor;
    const action = path.slice("/v1/family/".length);
    audit.action = "family_request";
    if (request.method === "GET" && path === "/v1/family") {
      return sendJson(response, 200, db.family.view(actor));
    }
    if (request.method !== "POST") throw new Problem(400);
    if (action === "invite") {
      audit.action = "family_invite";
      const { subject } = await readWrite(request, access, ["subject"], 4096);
      if (typeof subject !== "string" || !subject || subject.length > 512) throw new Problem(400);
      return sendJson(response, 201, db.family.invite(actor, subject, audit.requestId));
    }
    switch (action) {
      case "accept":
      case "remove":
      case "promote":
      case "demote": {
        audit.action = "family_" + action;
        const { id } = await readWrite(request, access, ["id"], 256);
        db.family.change(actor, uuid(id), action, audit.requestId);
        return sendJson(response, 200, {});
      }
      default:
        throw new Problem(400);
    }
  }

  async function serveBrowserHandoffAgent(request: IncomingMessage, response: ServerResponse, path: string, target: string) {
    if (target !== path || request.headersDistinct.origin || request.headersDistinct.cookie) throw new Problem(400);
    const match = /^\/v1\/browser-handoff\/agents\/([a-z][a-z0-9-]{0,47})(?:\/([^/]+))?$/.exec(path);
    if (!match) throw new Problem(400);
    const grant = handoffs.authorize(match[1]!, request.headersDistinct.authorization);
    if (request.method === "POST" && !match[2]) {
      const { site, action } = await readObject(request, ["site", "action"], 2048);
      return sendJson(response, 201, handoffs.request(grant, site, action));
    }
    if (request.method === "GET" && match[2]) return sendJson(response, 200, handoffs.status(grant, uuid(match[2])));
    throw new Problem(400);
  }

  function employeePolicy(actor: Actor, id: string) {
    const membership = configuredOrganization(actor);
    if (membership?.id !== id && !membership?.memberOf?.includes(id)) return;
    return companies.find(entry => entry.tenant === actor.tenant && entry.id === id);
  }

  async function serveEmployee(request: IncomingMessage, response: ServerResponse, access: AuthorizedSession,
    action: string) {
    if (request.method !== "POST" || !/^[a-z]{1,16}$/.test(action)) throw new Problem(400);
    const { company: id, handle, details } = await readWrite(request, access,
      ["company", "details"], (action === "save" || action === "confirm") ? 2_010_000 :
        action === "coveragewrite" ? 600_000 :
        (action === "incidentwrite" || action === "deliverywrite") ? 49_152 : 8192, ["handle"]);
    if (!isOrganizationId(id) || !details || typeof details !== "object" || Array.isArray(details)) throw new Problem(400);
    const { session } = access;
    const { actor, assuranceUntil } = session;
    const company = employeePolicy(actor, id);
    if (!company) throw new Problem(403);
    if (action !== "unlock" && action !== "coveragehead" &&
        (session.employee?.company !== id || session.employee.handle !== handle)) throw new Problem(403);
    if (action === "lock") {
      delete session.employee;
      return sendJson(response, 200, {});
    }
    const result = db.employees.request({
      actor, company, assuranceUntil, handle: session.employee?.handle ?? "",
      current() {
        requireCurrentAccess(access);
        requireTravelAccess(actor);
      },
      eligible: subject => Boolean(employeePolicy({ ...actor, subject }, id)),
    }, action, details as Record<string, unknown>);
    if (action === "unlock") {
      session.employee = { company: id, handle: randomUUID() };
      return sendJson(response, 200, { ...result, handle: session.employee.handle, until: Math.min(assuranceUntil, session.expires) });
    }
    return sendJson(response, 200, result);
  }

  async function serveVault(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    if (path.startsWith("/v1/employee/")) {
      audit.action = "employee_request";
      return serveEmployee(request, response, access, path.slice("/v1/employee/".length));
    }
    if (path.startsWith("/v1/trusted-devices/")) {
      const operation = path.slice("/v1/trusted-devices/".length) as keyof typeof deviceFields;
      if (request.method !== "POST" || !Object.hasOwn(deviceFields, operation)) throw new Problem(400);
      audit.action = "trusted_device_" + operation;
      const body = await readWrite(request, access, deviceFields[operation], 2048);
      if (operation === "kit_activate") {
        body.kit = recoveryKit(body.kit);
        if (!body.kit) throw new Problem(400);
      }
      if (!certificate) throw new Problem(403);
      if (typeof body.id === "string" && UUID_PATTERN.test(body.id)) audit.item = body.id;
      const result = db.devices({
        origin: options.origin, session: access.session, request: audit.requestId,
        travel: db.travelStatus(access.session.actor).generation,
        auditDevice(id) { audit.item = id; },
        current(candidate) {
          for (const session of sessions.values()) {
            if (candidate === session) return validSession(session) && session.assuranceUntil > clock() &&
              (!session.renewal || session.renewal.expires > clock()) && !db.travelRestricted(session.actor);
          }
          return false;
        },
        endRegistrationSessions(instance) {
          for (const [id, session] of sessions) if (boundAccount(session) === instance) sessions.delete(id);
        },
        revoke(device) {
          for (const [id, session] of sessions) if (boundDevice(session) === device) sessions.delete(id);
        },
      }, operation, body);
      if (operation === "kit_activate") {
        retireDeviceSessions(access);
        const actor = access.session.actor;
        return sendJson(response, 200, presentVault(actor, db.getVault(actor)));
      }
      return sendJson(response, 200, result);
    }
    if (path.startsWith("/v1/item-links/")) return serveItemLinks(request, response, path, access, audit);
    if (path === "/v1/organization" || path.startsWith("/v1/organization/")) {
      return serveOrganization(request, response, path, access, audit);
    }
    if (path === "/v1/family-benefit" || path.startsWith("/v1/family-benefit/")) {
      return serveFamilyBenefit(request, response, path, access, audit);
    }
    if (path === "/v1/family" || path.startsWith("/v1/family/")) {
      return serveFamily(request, response, path, access, audit);
    }
    const migration = /^\/v1\/vault\/([^/]+)\/migration(?:\/(export|marker))?$/.exec(path);
    if (migration) return serveMigration(request, response, uuid(migration[1]), access, audit, migration[2]);
    const rotation = /^\/v1\/vault\/([^/]+)\/key$/.exec(path);
    if (rotation) return serveRotation(request, response, uuid(rotation[1]), access, audit);
    const scoped = /^\/v1\/vault\/([^/]+)\/collections$/.exec(path);
    if (scoped) return serveCollections(request, response, uuid(scoped[1]), access, audit);
    const incidentRevisions = /^\/v1\/vault\/([^/]+)\/incidents\/([^/]+)\/revisions\/(0|[1-9]\d{0,15})$/.exec(path);
    if (incidentRevisions) return serveIncidentRevisions(request, response,
      uuid(incidentRevisions[1]), uuid(incidentRevisions[2]), Number(incidentRevisions[3]), access, audit);
    const incidents = /^\/v1\/vault\/([^/]+)\/incidents(?:\/([^/]+))?$/.exec(path);
    if (incidents) return serveIncidentHistory(request, response, uuid(incidents[1]),
      incidents[2] ? uuid(incidents[2]) : undefined, access, audit);
    const monitoring = /^\/v1\/vault\/([^/]+)\/breach-monitoring$/.exec(path);
    if (monitoring) return serveBreachMonitoring(request, response, uuid(monitoring[1]), access, audit);
    const monitoringHead = /^\/v1\/vault\/([^/]+)\/breach-monitoring\/head$/.exec(path);
    if (monitoringHead) {
      if (request.method !== "GET") throw new Problem(400);
      requireTravelAccess(access.session.actor);
      audit.action = "read_breach_monitoring_head";
      return sendJson(response, 200, db.readBreachMonitoringHead(access.session.actor,
        uuid(monitoringHead[1]), audit.requestId));
    }
    if (path === "/v1/offline-devices" || path.startsWith("/v1/offline-devices/")) {
      if (!browserOfflineAccess) {
        audit.action = "offline_access_disabled";
        throw new Problem(403);
      }
      return serveOfflineDevices(request, response, path, access, audit);
    }
    if (path === "/v1/recovery-requests" || path.startsWith("/v1/recovery-requests/")) {
      return serveRecoveryRequest(request, response, path, access, audit);
    }
    const wallet = /^\/v1\/vault\/([^/]+)\/items\/([^/]+)\/wallet-passkey$/.exec(path);
    if (wallet) return serveWalletPasskey(request, response, access, audit, uuid(wallet[1]), uuid(wallet[2]));
    const lookup = /^\/v1\/vault\/([^/]+)\/items\/([^/]+)\/wallet-passkey\/lookup$/.exec(path);
    if (lookup) return servePasskeyLookup(request, response, access, audit, uuid(lookup[1]), uuid(lookup[2]));
    const archive = /^\/v1\/vault\/([^/]+)\/items\/([^/]+)\/archive$/.exec(path);
    if (archive) return serveArchive(request, response, uuid(archive[1]), uuid(archive[2]), access, audit);
    const { actor, csrf, expires } = access.session;
    switch (request.method + " " + path) {
      case "GET /v1/session": {
        const personalTransfer = regularAccount(actor) && !activeAccount(actor)?.managedTravel &&
          !configuredOrganization(actor);
        return sendJson(response, 200, { csrf, expires,
          account: { subject: actor.subject, tenant: actor.tenant, username: access.session.username },
          ...(certificate && regularAccount(actor) && { trustedDevices: true }),
          ...(sharedGuest(actor) && { sharedGuest: true }),
          ...(!browserOfflineAccess && { browserOfflineAccessDisabled: true }),
          ...(personalTransfer && options.iphoneAutoFill && { iphoneAutoFillAvailable: true }),
          ...(personalTransfer && options.androidAutoFill && { androidAutoFillAvailable: true }),
          ...(activeAccount(actor)?.family && { familyAvailable: true }),
          ...((familyParticipant(actor) || familyBenefit.candidate(actor)) && { familyBenefitAvailable: true }),
          ...(handoffs.available(actor) && { browserHandoffAvailable: true }),
          ...(configuredOrganization(actor)?.role === "administrator" && { organizationAdmin: true }) });
      }
      case "GET /v1/vault-directory": {
        audit.action = "read_vault_directory";
        const directory = db.shared.directory(actor, () => db.family.activeFamily(actor), () => db.household.directory(actor));
        const businesses = directory.businesses.map(business => employeePolicy(actor, business.id)
          ? { ...business, employee: true } : business);
        return sendJson(response, 200, { ...directory, businesses });
      }
      case "GET /v1/browser-handoff":
        return sendJson(response, 200, handoffs.list(actor));
      case "POST /v1/browser-handoff": {
        audit.action = "browser_handoff_decision";
        const { id, decision } = await readWrite(request, access, ["id", "decision"], 512);
        if (decision !== "approved" && decision !== "declined") throw new Problem(400);
        return sendJson(response, 200, handoffs.decide(actor, uuid(id), decision));
      }
      case "POST /v1/sign-out":
        sessions.delete(access.id);
        response.setHeader("Set-Cookie", cookieName + "=; " + cookieAttributes + "; Max-Age=0");
        return sendJson(response, 200, {});
      case "GET /v1/vault":
        return sendJson(response, 200, presentVault(actor, db.getVault(actor)));
      case "PUT /v1/vault/recovery-kit":
        return serveKitUpdate(request, response, access, audit);
      case "POST /v1/vault/recover":
        return serveRecovery(request, response, access, audit);
      case "PUT /v1/vault": {
        audit.action = "create_vault";
        const { id, salt, wrapped, rotation } = await readWrite(request, access, ["id", "salt", "wrapped"], 1024, ["rotation"]);
        const vault = uuid(id);
        db.createVault(actor, vault, { salt: encoded(salt, 16), wrapped: envelope(wrapped, 48),
          ...(rotation !== undefined && { rotation: rotationEnrollment(rotation) }),
        }, audit.requestId);
        return sendJson(response, 201, { id: vault });
      }
      default:
        return serveItems(request, response, path, access, audit);
    }
  }

  function sharedEvent(audit: RequestAudit) {
    return { requestId: audit.requestId,
      action: audit.household ? audit.action.replace("shared", "household") : audit.action, vault: audit.sharedVault ?? null,
      item: audit.item, target: audit.target ?? null, role: audit.sharedRole ?? null };
  }

  async function serveShared(request: IncomingMessage, response: ServerResponse, path: string,
    access: AuthorizedSession, audit: RequestAudit) {
    const actor = access.session.actor;
    if (request.method === "GET" && path === "/v1/shared-vaults") {
      return sendJson(response, 200, db.shared.list(actor));
    }
    const service = audit.household ? db.household : db.shared;
    const coverageHeadPath = /^\/v1\/(?:shared|household)-vaults\/([^/]+)\/breach-monitoring\/head$/.exec(path);
    if (coverageHeadPath) {
      if (request.method !== "GET") throw new Problem(400);
      const vault = uuid(coverageHeadPath[1]);
      audit.sharedVault = vault;
      audit.action = "read_shared_breach_coverage_head";
      return sendJson(response, 200, service.breachCoverage.head(actor, vault, sharedEvent(audit)));
    }
    const coveragePath = /^\/v1\/(?:shared|household)-vaults\/([^/]+)\/breach-monitoring$/.exec(path);
    if (coveragePath) {
      const vault = uuid(coveragePath[1]);
      audit.sharedVault = vault;
      if (request.method === "GET") {
        audit.action = "read_shared_breach_coverage";
        return sendJson(response, 200, service.breachCoverage.read(actor, vault, sharedEvent(audit)));
      }
      if (request.method !== "PUT") throw new Problem(400);
      audit.action = "write_shared_breach_coverage";
      const fields = ["expectedVersion", "keyGeneration", "sealed"];
      if (audit.household) fields.push("audienceVersion");
      const body = await readWrite(request, access, fields, 49_152,
        ["expectedMonitoringVersion", "inventory"]);
      const expectedVersion = body.expectedVersion;
      if (typeof expectedVersion !== "number" || !Number.isSafeInteger(expectedVersion) ||
          expectedVersion < 0 || expectedVersion >= maxItemVersion ||
          (body.inventory !== undefined &&
            (!Array.isArray(body.inventory) || body.inventory.length > maxSharedItems))) throw new Problem(400);
      const inventory = body.inventory?.map(value => {
        if (!value || typeof value !== "object" || Array.isArray(value) ||
            Object.keys(value).length !== 2 || !Number.isSafeInteger(value.version) ||
            value.version < 1 || value.version > maxItemVersion) throw new Problem(400);
        return { id: uuid(value.id), version: value.version as number };
      });
      return sendJson(response, 200, service.breachCoverage.write(actor, vault,
        expectedVersion as number, keyGeneration(body.keyGeneration),
        audit.household ? encoded(body.audienceVersion, 32) : undefined,
        inventory, envelope(body.sealed, 18, 32_768), sharedEvent(audit),
        scheduledMonitoringVersion(body.expectedMonitoringVersion)));
    }
    const incidentPath = /^\/v1\/(?:shared|household)-vaults\/([^/]+)\/incidents(?:\/([^/]+)(?:\/revisions\/(0|[1-9]\d{0,15}))?)?$/.exec(path);
    if (incidentPath) {
      const vault = uuid(incidentPath[1]);
      const incident = incidentPath[2] ? uuid(incidentPath[2]) : null;
      audit.sharedVault = vault;
      if (request.method === "GET" && !incident) {
        audit.action = "read_shared_incident_history";
        return sendJson(response, 200, service.incidents.list(actor, vault, sharedEvent(audit)));
      }
      if (request.method === "GET" && incident && incidentPath[3] !== undefined) {
        audit.action = "read_shared_incident_revisions";
        return sendJson(response, 200, service.incidents.revisions(actor, vault, incident,
          Number(incidentPath[3]), sharedEvent(audit)));
      }
      if (request.method !== "PUT" || !incident || incidentPath[3] !== undefined) throw new Problem(400);
      audit.action = "write_shared_incident_history";
      const fields = ["item", "expectedVersion", "expectedItemVersion", "keyGeneration", "sealed"];
      if (audit.household) fields.push("audienceVersion");
      const body = await readWrite(request, access, fields, 49_152, ["expectedMonitoringVersion"]);
      const item = uuid(body.item);
      audit.item = item;
      const { expectedVersion, expectedItemVersion } = body;
      if (typeof expectedVersion !== "number" || !Number.isSafeInteger(expectedVersion) ||
          expectedVersion < 0 || expectedVersion >= maxItemVersion ||
          typeof expectedItemVersion !== "number" || !Number.isSafeInteger(expectedItemVersion) ||
          expectedItemVersion < 1 || expectedItemVersion > maxItemVersion) throw new Problem(400);
      return sendJson(response, 200, service.incidents.write(actor, vault, incident, item,
        expectedVersion, expectedItemVersion, keyGeneration(body.keyGeneration),
        audit.household ? encoded(body.audienceVersion, 32) : undefined,
        envelope(body.sealed, 18, 32_768), sharedEvent(audit),
        scheduledMonitoringVersion(body.expectedMonitoringVersion)));
    }
    const match = /^\/v1\/(?:shared|household)-vaults\/([^/]+)(?:\/(members|items|rotation)(?:\/([^/]+))?)?$/.exec(path);
    if (!match) throw new Problem(400);
    const vault = uuid(match[1]);
    audit.sharedVault = vault;
    let section = match[2] ?? "vault";
    if (match[3] && section === "rotation" && ["start", "reset", "page", "finish"].includes(match[3])) {
      section += "-" + match[3];
    } else if (match[3] && section !== "items") throw new Problem(400);
    switch (request.method + " " + section) {
      case "GET vault":
        audit.action = "open_shared_vault";
        return sendJson(response, 200, service.open(actor, vault, sharedEvent(audit)));
      case "PUT vault": {
        audit.action = "create_shared_vault";
        const fields = audit.household ? ["salt", "wrapped", "family", "group"] : ["salt", "wrapped"];
        const { salt, wrapped, family, group } = await readWrite(request, access, fields, 512);
        const key = { salt: encoded(salt, 16), wrapped: envelope(wrapped, 48) };
        if (audit.household) {
          if (typeof family !== "string" || typeof group !== "string") throw new Problem(400);
          db.household.create(actor, vault, key, sharedEvent(audit), { family, group });
        } else {
          db.shared.create(actor, vault, key, sharedEvent(audit));
        }
        return sendJson(response, 201, { id: vault });
      }
      case "GET members":
        audit.action = "list_shared_members";
        return sendJson(response, 200, service.members(actor, vault, sharedEvent(audit)));
      case "PUT members": {
        const { subject, role } = await readWrite(request, access, ["subject", "role"], 2048);
        audit.action = role === null ? "remove_shared_member" : "set_shared_member";
        if (role !== null && !isMemberRole(role) && role !== "manager") throw new Problem(400);
        if (typeof subject !== "string" || !subject || subject.length > 512) throw new Problem(400);
        const sameTenant = activeAccount({ ...actor, subject }) !== undefined;
        if (sameTenant) audit.target = subject;
        if (role !== null) {
          audit.sharedRole = role;
          if (!sameTenant) throw new Problem(403);
        }
        if (audit.household) {
          if (role === "guest") throw new Problem(400);
          db.household.setMember(actor, vault, subject, role, sharedEvent(audit));
        } else {
          if (role === "manager") throw new Problem(400);
          db.shared.setMember(actor, vault, subject, role, sharedEvent(audit));
        }
        return sendJson(response, 200, {});
      }
      case "GET items":
        if (match[3]) throw new Problem(400);
        audit.action = "list_shared_items";
        return sendJson(response, 200, service.items(actor, vault, sharedEvent(audit)));
      case "PUT items": {
        audit.action = "write_shared_item";
        const item = uuid(match[3]);
        audit.item = item;
        const fields = audit.household ? ["expectedVersion", "envelope", "audienceVersion"] : ["expectedVersion", "envelope"];
        const { expectedVersion, envelope: ciphertext, keyGeneration: generation, audienceVersion } =
          await readWrite(request, access, fields, 49_152, ["keyGeneration"]);
        if (typeof expectedVersion !== "number" || !Number.isInteger(expectedVersion) ||
            expectedVersion < 0 || expectedVersion >= maxItemVersion) throw new Problem(400);
        const { sealed, attachment } = itemContent(ciphertext);
        if (!sealed || attachment) throw new Problem(400);
        const version = service.write(actor, vault, item, expectedVersion, sealed, sharedEvent(audit),
          generation === undefined ? 1 : keyGeneration(generation), audit.household ? encoded(audienceVersion, 32) : undefined);
        return sendJson(response, 201, { version });
      }
      case "GET rotation":
        audit.action = "read_shared_rotation";
        return sendJson(response, 200, service.rotationStatus(actor, vault, sharedEvent(audit)));
      case "POST rotation-start": {
        audit.action = "start_shared_rotation";
        const { expectedKeyGeneration, expectedRotationEpoch, salt, wrapped } = await readWrite(request, access,
          ["expectedKeyGeneration", "expectedRotationEpoch", "salt", "wrapped"], 1024);
        const key = { salt: encoded(salt, 16), wrapped: envelope(wrapped, 48) };
        return sendJson(response, 200, service.beginRotation(actor, vault, keyGeneration(expectedKeyGeneration),
          rotationEpoch(expectedRotationEpoch), key, sharedEvent(audit)));
      }
      case "POST rotation-reset": {
        audit.action = "reset_shared_rotation";
        const { expectedKeyGeneration, expectedRotationEpoch, stageKeyDigest } = await readWrite(request, access,
          ["expectedKeyGeneration", "expectedRotationEpoch", "stageKeyDigest"], 256);
        return sendJson(response, 200, service.resetRotation(actor, vault,
          keyGeneration(expectedKeyGeneration), rotationEpoch(expectedRotationEpoch),
          encoded(stageKeyDigest, 32), sharedEvent(audit)));
      }
      case "PUT rotation-page": {
        audit.action = "stage_shared_rotation";
        const { expectedKeyGeneration, expectedRotationEpoch, stageKeyDigest, rows } = await readWrite(request, access,
          ["expectedKeyGeneration", "expectedRotationEpoch", "stageKeyDigest", "rows"],
          rotationPageLimit * 49_152 + 1024);
        if (!Array.isArray(rows) || rows.length < 1 || rows.length > rotationPageLimit) throw new Problem(400);
        const replacements = rows.map(value => {
          if (!value || typeof value !== "object" || Object.keys(value).length !== 4) throw new Problem(400);
          const { kind, id, version, sealed } = value as Record<string, unknown>;
          if (!Number.isSafeInteger(version) || (version as number) < 1 || (version as number) > maxItemVersion) {
            throw new Problem(400);
          }
          if (kind === "item") {
            const content = itemContent(sealed);
            if (!content.sealed || content.attachment) throw new Problem(400);
            return { kind: "item" as const, id: uuid(id), version: version as number, sealed: content.sealed };
          }
          if (kind !== "case" && kind !== "revision" && kind !== "coverage") throw new Problem(400);
          return { kind: kind as "case" | "revision" | "coverage", id: uuid(id), version: version as number,
            sealed: envelope(sealed, 18, 32_768) };
        });
        return sendJson(response, 200, service.stageRotation(actor, vault, keyGeneration(expectedKeyGeneration),
          rotationEpoch(expectedRotationEpoch), encoded(stageKeyDigest, 32), replacements, sharedEvent(audit)));
      }
      case "POST rotation-finish": {
        audit.action = "finish_shared_rotation";
        const { expectedKeyGeneration, expectedRotationEpoch, stageKeyDigest } = await readWrite(request, access,
          ["expectedKeyGeneration", "expectedRotationEpoch", "stageKeyDigest"], 256);
        const generation = service.finishRotation(actor, vault, keyGeneration(expectedKeyGeneration),
          rotationEpoch(expectedRotationEpoch), encoded(stageKeyDigest, 32), sharedEvent(audit));
        return sendJson(response, 200, { keyGeneration: generation });
      }
      case "PUT rotation": {
        audit.action = "rotate_shared_vault_key";
        if (service.open(actor, vault).role !== (audit.household ? "manager" : "owner")) throw new Problem(403);
        const { expectedKeyGeneration, expectedRotationEpoch, salt, wrapped, items } = await readWrite(request, access,
          ["expectedKeyGeneration", "expectedRotationEpoch", "salt", "wrapped", "items"],
          maxSharedItems * 49_152 + 1024);
        if (!Array.isArray(items) || items.length > maxSharedItems) throw new Problem(400);
        const replacements = items.map(value => {
          if (!value || typeof value !== "object" || Object.keys(value).length !== 3) throw new Problem(400);
          const { id, version, envelope: ciphertext } = value as Record<string, unknown>;
          if (typeof version !== "number" || !Number.isInteger(version) || version < 1 || version > maxItemVersion) {
            throw new Problem(400);
          }
          const { sealed, attachment } = itemContent(ciphertext);
          if (!sealed || attachment) throw new Problem(400);
          return { id: uuid(id), version, envelope: sealed };
        });
        const generation = service.rotate(actor, vault, keyGeneration(expectedKeyGeneration),
          rotationEpoch(expectedRotationEpoch),
          { salt: encoded(salt, 16), wrapped: envelope(wrapped, 48) }, replacements, sharedEvent(audit));
        return sendJson(response, 200, { keyGeneration: generation });
      }
      default:
        throw new Problem(400);
    }
  }

  function recordRefusal(audit: RequestAudit, error: unknown): unknown {
    if (!audit.actor || !(error instanceof Problem) ||
        (!audit.action.startsWith("trusted_device_") && ![403, 409].includes(error.status) && !(audit.sharedVault !== undefined && error.status === 423))) return error;
    try {
      if (audit.sharedVault !== undefined) db.shared.audit(audit.actor, sharedEvent(audit), error.status);
      else db.audit(audit.actor, audit.requestId, audit.action, error.status, audit.item);
      return error;
    } catch {
      return new Problem(503);
    }
  }

  function serveEvents(request: IncomingMessage, response: ServerResponse, path: string, target: string) {
    const subscriber = /^\/v1\/events\/([a-z0-9_-]{1,64})$/.exec(path);
    if (request.method !== "GET" || !subscriber) throw new Problem(400);
    const scope = authenticateSubscriber(subscriber[1]!, request.headersDistinct.authorization);
    return sendJson(response, 200, db.reporting.events(scope, ...eventPage(path, target)));
  }

  function servePartner(request: IncomingMessage, response: ServerResponse, path: string, target: string, requestId: string) {
    const match = /^\/v1\/partners\/([a-z0-9_-]{1,64})\/([^/]+)$/.exec(path);
    if (request.method !== "GET" || request.headersDistinct.origin || request.headersDistinct.cookie ||
        !match || !isPartnerOperation(match[2])) throw new Problem(400);
    const operation = match[2];
    const partner = partners.authenticate(match[1]!, request.headersDistinct.authorization);
    const { issuer, tenant, organization } = partner.scope;
    if (operation === "events") {
      return sendJson(response, 200, db.partners.read(partner, operation, requestId,
        () => db.reporting.events(partner.scope, ...eventPage(path, target))));
    }
    if (path !== target) throw new Problem(400);
    const users = db.partners.read(partner, operation, requestId, identify => options.accounts.flatMap(account => {
      if (account.tenant !== tenant || account.organization?.id !== organization) return [];
      const managed = directory.targetFor({ issuer, tenant, subject: account.subject });
      return managed ? [{ id: identify(account.subject), active: db.directory.epoch(managed) !== null }] : [];
    }).sort((left, right) => left.id.localeCompare(right.id)));
    return sendJson(response, 200, { users });
  }

  async function serveDirectory(request: IncomingMessage, response: ServerResponse, path: string, requestId: string) {
    const connector = /^\/v1\/directory\/([a-z0-9_-]{1,64})\/user$/.exec(path);
    if (request.method !== "PUT" || !connector) throw new Problem(400);
    const target = directory.authenticate(connector[1]!, request.headersDistinct.authorization);
    const state = directoryState(await readObject(request, ["externalId", "revision", "active", "groups"], 8192));
    return sendJson(response, 200, db.directory.reconcile(target(state.externalId), state, requestId));
  }

  async function handle(request: IncomingMessage, response: ServerResponse) {
    const audit: RequestAudit = { requestId: randomUUID(), action: "vault_request", item: null };
    try {
      const target = request.url ?? "";
      if (request.headers.host !== url.host || !target.startsWith("/") || target.startsWith("//") ||
          target.startsWith("/\\")) throw new Problem(400);
      const path = target.split("?", 1)[0]!;
      if (request.method === "GET" && await servePublic(request, response, path, target)) return;
      if (request.method === "POST" && path === "/auth/register/start") {
        if (request.headers.origin !== options.origin || target !== path) throw new Problem(403);
        if (await signIn.serve(request, response, path, target)) return;
      }
      if (path === "/auth/android/redeem" && certificate && request.method === "POST") {
        if (request.headers.origin !== options.origin || target !== path) throw new Problem(403);
        const { code, verifier } = await readObject(request, ["code", "verifier"], 512);
        response.setHeader("Set-Cookie", signIn.redeem(code, verifier).setCookie);
        return sendJson(response, 200, {});
      }
      if (path.startsWith("/v1/trusted-devices/")) audit.action = "trusted_device_request";
      if (path.startsWith("/v1/partners/")) {
        servePartner(request, response, path, target, audit.requestId);
        return;
      }
      if (path.startsWith("/v1/events/")) {
        serveEvents(request, response, path, target);
        return;
      }
      if (path.startsWith("/v1/directory/")) {
        await serveDirectory(request, response, path, audit.requestId);
        return;
      }
      if (path.startsWith("/v1/browser-handoff/agents/")) {
        await serveBrowserHandoffAgent(request, response, path, target);
        return;
      }
      const access = currentSession(request);
      audit.actor = access.session.actor;
      checkSessionProof(request, access.session);
      const renewal = access.session.renewal;
      if (renewal && renewal.expires <= clock() && !(request.method === "POST" && path === "/v1/sign-out")) {
        await renewIfNeeded(access, renewal);
        // The owner may have signed out or been suspended during the provider request.
        requireCurrentAccess(access);
      }
      if (path === "/v1/travel" || path.startsWith("/v1/travel/")) {
        if (sharedGuest(access.session.actor)) throw new Problem(403);
        await serveTravel(request, response, path, access, audit);
        return;
      }
      if (path === "/v1/shared-vaults" || path.startsWith("/v1/shared-vaults/") || path.startsWith("/v1/household-vaults/")) {
        audit.household = path.startsWith("/v1/household-vaults/");
        audit.sharedVault = null;
        audit.action = "shared_vault_request";
        requireTravelAccess(access.session.actor);
        await serveShared(request, response, path, access, audit);
        return;
      }
      const operation = request.method + " " + path;
      if (operation !== "GET /v1/session" && operation !== "POST /v1/sign-out") {
        if (sharedGuest(access.session.actor)) throw new Problem(403);
        requireTravelAccess(access.session.actor);
      }
      await serveVault(request, response, path, access, audit);
    } catch (error) {
      if (error instanceof TravelRestriction) {
        if (error.vaultId) response.setHeader("x-openpass-travel-vault", error.vaultId);
        response.setHeader("x-openpass-travel-generation", String(error.generation));
      }
      sendProblem(response, recordRefusal(audit, error), audit.requestId);
    }
  }

  const server = createServer({ ...options.tls, requestTimeout: 15_000 }, (request, response) => { void handle(request, response); });
  server.on("close", () => {
    signIn.clear();
    sessions.clear();
    db.close();
  });
  return server;
}
