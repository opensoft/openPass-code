import { createHash, randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createLocalJWKSet, jwtVerify } from "jose";
import type { JSONWebKeySet } from "jose";
import { baseHeaders } from "../api/http.ts";
import { Problem } from "../api/problems.ts";
import { createOperatorOidc } from "../auth/operator-oidc.ts";
import type { OperatorOidcConfig } from "../auth/operator-oidc.ts";
import { exact, record } from "../config/protected-file.ts";
import { requireVaultAssurance, requiredAcrValues, vaultAuthenticationMaxAgeSeconds } from "./assurance.ts";
import type { Actor } from "./store.ts";

export type VaultOidc = Omit<OperatorOidcConfig, "operatorOrigin"> & { requiredAcrValues?: readonly string[] };
export type AdditionalVaultProvider = VaultOidc & {
  id: string;
  label: string;
  algorithm: "ES256" | "RS256";
  jwks: JSONWebKeySet;
  clientSecret?: string;
};

type ProviderBinding = { issuer: string; subject: string };
export type SignInPolicy = { allowPrimary: boolean; bindings: ProviderBinding[] };
type SignInAccount = Omit<Actor, "issuer"> & { signIn?: SignInPolicy };
export type Renewal = { expires: number; refresh: () => Promise<number>; pending?: Promise<void> };
type Admission = (actor: Actor) => string | null;
interface VerifiedSignIn {
  actor: Actor;
  epoch: string | null;
  tokenExpires: number;
  binding: string;
  providerId: string;
  assuranceUntil: number;
  renewal?: Renewal;
  username?: string;
}
type Provider = AdditionalVaultProvider & { callbackPath: string };

const primaryId = "primary";

export function isAdditionalProviderId(value: unknown): value is string {
  return typeof value === "string" && value !== primaryId && value.length <= 32 &&
    /^[a-z]/.test(value) && !/[^a-z0-9-]/.test(value);
}

export function parseSignInPolicy(value: unknown): SignInPolicy | undefined {
  if (value === undefined) return;
  const policy = record(value);
  exact(policy, ["allowPrimary", "bindings"]);
  if (typeof policy.allowPrimary !== "boolean" || !Array.isArray(policy.bindings) || policy.bindings.length > 4 ||
      (!policy.allowPrimary && !policy.bindings.length)) throw new TypeError("Invalid vault sign-in policy");

  const bindings = policy.bindings.map(raw => {
    const binding = record(raw);
    exact(binding, ["issuer", "subject"]);
    const { issuer, subject } = binding;
    if (typeof issuer !== "string" || !issuer.length || issuer.length > 2048 ||
        typeof subject !== "string" || !subject.length || subject.length > 512) throw new TypeError("Invalid identity binding");
    return { issuer, subject };
  });
  if (new Set(bindings.map(binding => binding.issuer)).size !== bindings.length) {
    throw new TypeError("Duplicate provider binding on one account");
  }
  return { allowPrimary: policy.allowPrimary, bindings };
}

function readBindings(providers: Provider[], accounts: SignInAccount[], canonicalIssuer: string) {
  const byIssuer = new Map(providers.map(({ issuer }) => [issuer, new Map<string, Actor>()]));
  const primarySubjects = byIssuer.get(canonicalIssuer)!;
  for (const { subject, tenant, signIn } of accounts) {
    const policy = parseSignInPolicy(signIn);
    const actor = { subject, tenant, issuer: canonicalIssuer };
    if (policy?.allowPrimary !== false) primarySubjects.set(subject, actor);
    for (const binding of policy?.bindings ?? []) {
      const subjects = binding.issuer !== canonicalIssuer && byIssuer.get(binding.issuer);
      if (!subjects || subjects.has(binding.subject)) throw new TypeError("Unknown provider or duplicate identity binding");
      subjects.set(binding.subject, actor);
    }
  }
  return byIssuer;
}

function html(response: ServerResponse, status: number, title: string, body: string) {
  baseHeaders(response);
  response.writeHead(status, { "Content-Type": "text/html; charset=utf-8" });
  response.end('<!doctype html><html lang="en"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">'
    + '<link rel="stylesheet" href="/assets/vault.css"><title>' + title + '</title></head><body><main><h1>'
    + title + '</h1>' + body + '</main></body></html>');
}

type SignInClient = "app" | "browser" | "unknown";

function retrySignIn(client: SignInClient, selectProvider: boolean) {
  if (client === "app") return "Close this tab, return to the openPass app and tap Sign in.";
  if (client === "unknown") {
    return 'If you started in the openPass app, close this tab and tap Sign in there. '
      + 'For browser sign-in, <a href="/">return to the web vault</a>.';
  }
  const retry = selectProvider ? "Choose a sign-in provider" : "Try signing in again";
  return '<a href="/auth/login">' + retry + '</a>';
}

function showSignInFailure(response: ServerResponse, status: 401 | 503, selectProvider: boolean, client: SignInClient) {
  const message = status === 503 ? "The sign-in service is temporarily unavailable. Try again in a moment."
    : "Start a new sign-in with an approved account.";
  const choice = selectProvider ? " You can use another provider if your account allows it." : "";
  html(response, status, "Could not sign in",
    '<p>' + message + choice + '</p><p>' + retrySignIn(client, selectProvider) + '</p>'
    + '<p><a href="/help/#sign-in">Get help with sign-in</a></p>');
}

function labelText(label: string) {
  return label.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function additionalProvider(config: AdditionalVaultProvider): Provider {
  const { id, label, algorithm } = config;
  if (!isAdditionalProviderId(id) || typeof label !== "string" || !label.length || label.length > 64 ||
      label !== label.trim() || /[\p{Cc}\p{Bidi_Control}]/u.test(label) || (algorithm !== "ES256" && algorithm !== "RS256")) {
    throw new TypeError("Invalid configured vault provider");
  }
  return { ...config, callbackPath: "/auth/callback/" + id };
}

export function createVaultSignIn(options: {
  origin: string;
  primary: VaultOidc;
  jwks: JSONWebKeySet;
  providers?: readonly AdditionalVaultProvider[];
  accounts: SignInAccount[];
  resolvePrimary?: (subject: string, register: boolean) => Actor | undefined;
  registrationEnabled?: boolean;
  clock: () => number;
  fetch?: typeof fetch;
  android?: boolean;
  beginAdmission: () => Admission;
  openSession: (signIn: VerifiedSignIn, now: number) => { setCookie: string };
  renewPrimarySession?: boolean;
}) {
  const { origin, primary, jwks, accounts, clock, openSession } = options;
  const additional = options.providers ?? [];
  if (additional.length > 4) throw new TypeError("Too many configured vault providers");
  const providers: Provider[] = [{ ...primary, jwks, id: primaryId, label: "Primary sign-in", algorithm: "ES256",
    callbackPath: "/auth/callback" }, ...additional.map(additionalProvider)];
  if (new Set(providers.map(provider => provider.id)).size !== providers.length ||
      new Set(providers.map(provider => provider.issuer)).size !== providers.length) {
    throw new TypeError("Duplicate provider ID or issuer");
  }
  const bindings = readBindings(providers, accounts, primary.issuer);
  const selectProvider = additional.length > 0;
  const returns = new Map<string, { until: number; challenge: string; open: () => { setCookie: string } }>();
  function redeem(code: unknown, verifier: unknown) {
    if (typeof code !== "string" || typeof verifier !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(verifier)) throw new Problem(401);
    const pending = returns.get(code);
    returns.delete(code);
    if (!pending || pending.until <= clock() ||
        createHash("sha256").update(verifier).digest("base64url") !== pending.challenge) throw new Problem(401);
    return pending.open();
  }
  const methods = providers.map(provider => {
    const { issuer, clientId, algorithm, callbackPath, clientSecret } = provider;
    const trustedKeys = createLocalJWKSet(provider.jwks);
    const allowedAcr = requiredAcrValues(provider.requiredAcrValues);
    const subjects = bindings.get(issuer)!;
    async function verify(token: string, nonce: string, initial: boolean, register = false) {
      const now = clock();
      const { payload } = await jwtVerify(token, trustedKeys, {
        algorithms: [algorithm], issuer, audience: clientId, requiredClaims: ["sub", "iat", "exp", ...(initial ? ["nonce"] : [])],
        maxTokenAge: "10 minutes", currentDate: new Date(now),
      });
      const subject = payload.sub;
      if (typeof subject !== "string" || ((initial || payload.nonce !== undefined) && payload.nonce !== nonce) || payload.aud !== clientId ||
          (payload.azp !== undefined && payload.azp !== clientId)) throw new Problem(401);
      requireVaultAssurance(payload, allowedAcr, now);
      let actor: Actor | undefined;
      if (register) {
        if (provider.id !== primaryId || !options.registrationEnabled || !options.resolvePrimary) throw new Problem(401);
        actor = options.resolvePrimary(subject, true);
      } else {
        actor = subjects.get(subject);
        if (!actor && provider.id === primaryId) actor = options.resolvePrimary?.(subject, false);
      }
      if (!actor) throw new Problem(401);
      if (provider.id === primaryId) subjects.set(subject, actor);
      const binding = createHash("sha256").update(JSON.stringify([provider.id, issuer, clientId, payload.sub])).digest("base64url");
      const assuranceUntil = allowedAcr ? (Number(payload.auth_time) + vaultAuthenticationMaxAgeSeconds) * 1000 : Infinity;
      // Only a display label. Account selection always uses the configured subject binding.
      const username = [payload.preferred_username, payload.name].find((value): value is string =>
        typeof value === "string" && value.length <= 128 && Boolean(value.trim()) && !/[\p{Cc}\p{Bidi_Control}]/u.test(value));
      return { actor, expires: payload.exp! * 1000, now, binding, providerId: provider.id,
        assuranceUntil, username: username?.trim() };
    }
    async function finishSignIn(admit: Admission, register: boolean, token: string, nonce: string,
      renew?: () => Promise<string>, appChallenge?: string) {
      const { actor, expires, now, binding, providerId, assuranceUntil, username } = await verify(token, nonce, true, register);
      const renewal = renew && { expires, async refresh() {
        const assertion = await renew();
        try {
          const updated = await verify(assertion, nonce, false);
          // Each provider binding owns one actor instance for the life of this server.
          if (updated.actor !== actor || updated.binding !== binding) throw new Problem(401);
          return updated.expires;
        } catch {
          throw new Problem(401);
        }
      } };
      const verified = { actor, epoch: admit(actor), tokenExpires: expires, binding, providerId,
        assuranceUntil, renewal, username };
      const open = () => openSession(verified, clock());
      if (!appChallenge) return open();
      for (const [code, entry] of returns) if (entry.until <= now) returns.delete(code);
      if (!options.android || returns.size >= 128) throw new Problem(403);
      const appCode = randomBytes(32).toString("base64url");
      returns.set(appCode, { challenge: appChallenge, until: Math.min(now + 60_000, expires, assuranceUntil), open });
      return { appCode };
    }
    const begin = (register = false) => finishSignIn.bind(null, options.beginAdmission(), register);
    const handler = createOperatorOidc({ ...provider, operatorOrigin: origin }, begin, {
      clock, fetch: options.fetch, callbackPath, clientSecret,
      renewPrimarySession: provider.id === primaryId && options.renewPrimarySession,
      authenticationContext: allowedAcr && { acrValues: allowedAcr, maxAgeSeconds: vaultAuthenticationMaxAgeSeconds } });
    return { provider, handler, available: subjects.size > 0 };
  });

  const available = methods.filter(method => method.available ||
    (method.provider.id === primaryId && options.registrationEnabled));
  const signInRoutes = new Map(available.map(method => ["/auth/login/" + method.provider.id, method.handler]));
  if (!selectProvider) signInRoutes.set("/auth/login", methods[0]!.handler);
  const callbacks = new Map(methods.map(method => [method.provider.callbackPath, method.handler]));
  const choices = available.map(({ provider }) =>
    '<li><a class="primary" href="/auth/login/' + provider.id + '">' + labelText(provider.label) + '</a></li>').join("");

  async function serve(request: IncomingMessage, response: ServerResponse, path: string, target: string) {
    const app = options.android && /^\/auth\/android\/start\/([A-Za-z0-9_-]{43})(?:\/([a-z0-9-]+))?$/.exec(path);
    if (app) {
      if (!app[2] && selectProvider) {
        html(response, 200, "Choose a sign-in provider", "<ul>" +
          choices.replaceAll('href="/auth/login/', 'href="' + path + '/') + "</ul>");
        return true;
      }
      const method = available.find(({ provider }) => provider.id === (app[2] ?? primaryId));
      if (!method) throw new Problem(403);
      for (const other of methods) other.handler.cancel(request);
      method.handler.start(request, response, app[1]);
      return true;
    }
    if (path === "/auth/register") {
      if (!options.registrationEnabled) throw new Problem(403);
      html(response, 200, "Create a Personal account",
        '<p>Your primary sign-in will create a new Personal account. You will create a separate vault and passphrase afterward.</p>'
        + '<form method="post" action="/auth/register/start"><button class="primary" type="submit">Continue to sign-in</button></form>'
        + '<p><a href="/">Cancel</a></p>');
      return true;
    }
    if (path === "/auth/register/start" && request.method === "POST") {
      if (!options.registrationEnabled) throw new Problem(403);
      for (const { handler } of methods) if (handler !== methods[0]!.handler) handler.cancel(request);
      methods[0]!.handler.start(request, response, undefined, true);
      return true;
    }
    if (path === "/auth/login" && selectProvider) {
      html(response, 200, "Choose a sign-in provider",
        "<ul>" + choices + '</ul><p><a href="/help/#sign-in">Get help with sign-in</a></p>');
      return true;
    }
    const start = signInRoutes.get(path);
    if (start) {
      for (const { handler } of methods) {
        if (handler !== start) handler.cancel(request);
      }
      start.start(request, response);
      return true;
    }
    const finish = callbacks.get(path);
    if (!finish) return false;
    let client: SignInClient = options.android ? "unknown" : "browser";
    try {
      const params = new URLSearchParams(target.slice(path.length + 1));
      await finish.finish(request, response, params, matched => { client = matched; });
    } catch (error) {
      if (!(error instanceof Problem) || (error.status !== 401 && error.status !== 503)) throw error;
      const navigation = request.headers["sec-fetch-mode"] === "navigate" &&
        request.headers["sec-fetch-dest"] === "document";
      if (!selectProvider && !navigation) throw error;

      showSignInFailure(response, error.status, selectProvider, client);
    }
    return true;
  }

  return { serve, redeem, clear() { returns.clear(); methods.forEach(({ handler }) => handler.clear()); } };
}
