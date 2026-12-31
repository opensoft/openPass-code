// P21–P26 setup boundary. Callers must obtain the current scope, login listing
// and evidence through their existing authorized vault and service APIs.
export interface LoginRef {
  vaultId: string;
  id: string;
  revision: number;
}

export interface ScopedLogin extends LoginRef {
  serviceId?: string;
  archived?: boolean;
  trashed?: boolean;
  restricted?: boolean;
}

export interface ReviewScope {
  revision: number;
  vaults: readonly { id: string; unlocked: boolean; permitted: boolean }[];
}

export type CheckResult = "finding" | "clear" | "unknown";

export interface ScanSource {
  vaultId: string;
  revision: number;
}

export interface ScanEvidence {
  login: LoginRef;
  scopeRevision: number;
  scanRevision: number;
  completeness: "complete" | "incomplete";
  weak: CheckResult;
  reused: CheckResult;
  checkedAt: number;
  lastSuccessfulAt?: number;
}

export interface BreachSource {
  sourceId: string;
  revision: number;
  eligibility: "eligible" | "ineligible" | "unknown";
}

export interface BreachMatch {
  login: LoginRef;
  sourceId: string;
  sourceRevision: number;
  incidentId: string;
  result: "confirmed" | "clear" | "unknown";
}

export interface ServiceSource {
  serviceId: string;
  revision: number;
  twoFactorSupport: "supported" | "unsupported" | "unknown";
}

export interface ServiceProtection {
  login: LoginRef;
  serviceId: string;
  serviceRevision: number;
  factor: "enabled" | "disabled" | "external" | "unknown";
  recovery: "ready" | "low" | "missing" | "external" | "unknown";
}

export interface OriginalDeviceRecovery {
  login: LoginRef;
  operationId: string;
  originalDeviceId: string;
  authorized: boolean;
  protectedStorage: boolean;
  trustedClock: boolean;
  expiresAt: number;
}

export interface FindingScopeInput {
  scope: ReviewScope;
  logins: readonly ScopedLogin[];
  scanSources: readonly ScanSource[];
  scans: readonly ScanEvidence[];
  sources: readonly BreachSource[];
  matches: readonly BreachMatch[];
  services: readonly ServiceSource[];
  protections: readonly ServiceProtection[];
  recoveries: readonly OriginalDeviceRecovery[];
  currentDeviceId: string;
  now: number;
}

export interface ScopedFindingInput {
  scopeRevision: number;
  login: LoginRef;
  scan: { completeness: "complete" | "incomplete" | "unknown"; weak: CheckResult; reused: CheckResult;
    revision?: number; checkedAt?: number; lastSuccessfulAt?: number };
  reports: readonly { sourceId: string; sourceRevision: number | null; incidentId?: string;
    state: "confirmed" | "clear" | "held" | "unknown" }[];
  protection: { factor: ServiceProtection["factor"] | "unsupported";
    recovery: ServiceProtection["recovery"]; serviceRevision?: number };
  continuation: { state: "available"; operationId: string } |
    { state: "unavailable"; reason: "none" | "different-device" | "not-authorized" |
      "storage-unavailable" | "clock-untrusted" | "expired" };
}

const itemKey = ({ vaultId, id }: Pick<LoginRef, "vaultId" | "id">) => JSON.stringify([vaultId, id]);
const sameLogin = (a: LoginRef, b: LoginRef) => itemKey(a) === itemKey(b) && a.revision === b.revision;
const validRevision = (value: number) => Number.isSafeInteger(value) && value > 0;
const unique = <T>(values: readonly T[], match: (value: T) => boolean): T | undefined => {
  const found = values.filter(match);
  return found.length === 1 ? found[0] : undefined;
};

function scanFor(login: LoginRef, scopeRevision: number, scanSources: readonly ScanSource[],
  scans: readonly ScanEvidence[]): ScopedFindingInput["scan"] {
  const source = unique(scanSources, row => row.vaultId === login.vaultId);
  const scan = unique(scans, row => sameLogin(row.login, login) && row.scopeRevision === scopeRevision);
  if (!source || !scan || !validRevision(source.revision) || scan.scanRevision !== source.revision ||
    !Number.isFinite(scan.checkedAt) || scan.checkedAt < 0 ||
    (scan.lastSuccessfulAt !== undefined &&
      (!Number.isFinite(scan.lastSuccessfulAt) || scan.lastSuccessfulAt < 0 ||
        scan.lastSuccessfulAt > scan.checkedAt))) {
    return { completeness: "unknown", weak: "unknown", reused: "unknown" };
  }
  return { revision: source.revision, completeness: scan.completeness,
    weak: scan.completeness === "complete" ? scan.weak : "unknown",
    reused: scan.completeness === "complete" ? scan.reused : "unknown",
    checkedAt: scan.checkedAt, lastSuccessfulAt: scan.lastSuccessfulAt };
}

function reportsFor(login: LoginRef, sources: readonly BreachSource[], matches: readonly BreachMatch[]):
    ScopedFindingInput["reports"] {
  const linked = matches.filter(row => sameLogin(row.login, login));
  return [...new Set(linked.map(row => row.sourceId).filter(Boolean))].map(sourceId => {
    const source = unique(sources, row => row.sourceId === sourceId);
    if (!source || !validRevision(source.revision)) {
      return { sourceId, sourceRevision: null, state: "unknown" as const };
    }
    if (source.eligibility !== "eligible") return { sourceId: source.sourceId,
      sourceRevision: source.revision, state: source.eligibility === "ineligible" ? "held" as const : "unknown" as const };
    const match = unique(linked, row => row.sourceId === source.sourceId &&
      row.sourceRevision === source.revision);
    if (!match) return { sourceId: source.sourceId, sourceRevision: source.revision, state: "unknown" as const };
    if (match.result === "confirmed" && !match.incidentId) {
      return { sourceId, sourceRevision: source.revision, state: "unknown" as const };
    }
    return { sourceId: source.sourceId, sourceRevision: source.revision,
      ...(match.result === "confirmed" ? { incidentId: match.incidentId } : {}), state: match.result };
  });
}

function protectionFor(login: ScopedLogin, services: readonly ServiceSource[],
  protections: readonly ServiceProtection[]): ScopedFindingInput["protection"] {
  const service = unique(services, row => row.serviceId === login.serviceId);
  if (!service || !validRevision(service.revision) || service.twoFactorSupport === "unknown") {
    return { factor: "unknown", recovery: "unknown" };
  }
  if (service.twoFactorSupport === "unsupported") return { factor: "unsupported", recovery: "unknown",
    serviceRevision: service.revision };
  const evidence = unique(protections, row => sameLogin(row.login, login) && row.serviceId === service.serviceId &&
    row.serviceRevision === service.revision);
  if (!evidence) return { factor: "unknown", recovery: "unknown", serviceRevision: service.revision };
  return { factor: evidence.factor, recovery: evidence.factor === "enabled" ? evidence.recovery : "unknown",
    serviceRevision: service.revision };
}

function continuationFor(login: LoginRef, recoveries: readonly OriginalDeviceRecovery[],
  currentDeviceId: string, now: number): ScopedFindingInput["continuation"] {
  const recovery = unique(recoveries, row => sameLogin(row.login, login));
  if (!recovery) return { state: "unavailable", reason: "none" };
  if (!recovery.operationId || !Number.isFinite(now) || !Number.isFinite(recovery.expiresAt)) {
    return { state: "unavailable", reason: "none" };
  }
  if (recovery.originalDeviceId !== currentDeviceId) return { state: "unavailable", reason: "different-device" };
  if (!recovery.authorized) return { state: "unavailable", reason: "not-authorized" };
  if (!recovery.protectedStorage) return { state: "unavailable", reason: "storage-unavailable" };
  if (!recovery.trustedClock) return { state: "unavailable", reason: "clock-untrusted" };
  if (recovery.expiresAt <= now) return { state: "unavailable", reason: "expired" };
  return { state: "available", operationId: recovery.operationId };
}

export function joinFindingScope(input: FindingScopeInput): ScopedFindingInput[] {
  if (!validRevision(input.scope.revision)) return [];
  const seen = new Set<string>();
  const duplicate = new Set<string>();
  for (const login of input.logins) {
    const key = itemKey(login);
    if (seen.has(key)) duplicate.add(key);
    seen.add(key);
  }
  return input.logins.filter(login => {
    const vault = unique(input.scope.vaults, row => row.id === login.vaultId);
    return Boolean(login.vaultId && login.id && validRevision(login.revision) && vault?.unlocked &&
      vault.permitted && !login.archived && !login.trashed && !login.restricted && !duplicate.has(itemKey(login)));
  }).map(login => ({
    scopeRevision: input.scope.revision,
    login: { vaultId: login.vaultId, id: login.id, revision: login.revision },
    scan: scanFor(login, input.scope.revision, input.scanSources, input.scans),
    reports: reportsFor(login, input.sources, input.matches),
    protection: protectionFor(login, input.services, input.protections),
    continuation: continuationFor(login, input.recoveries, input.currentDeviceId, input.now),
  }));
}
