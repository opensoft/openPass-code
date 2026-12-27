import { createHash, randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { baseHeaders } from "../api/http.ts";
import { Problem } from "../api/problems.ts";

export interface OperatorOidcConfig {
  issuer: string;
  clientId: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  operatorOrigin: string;
}

export interface OperatorOidcOptions {
  clock?: () => number;

  fetch?: typeof globalThis.fetch;
  callbackPath?: string;
  clientSecret?: string;
  renewPrimarySession?: boolean;
  authenticationContext?: { acrValues: readonly string[]; maxAgeSeconds: number };
}

type Renew = () => Promise<string>;
type OpenSession = (assertion: string, nonce: string, renew?: Renew, appChallenge?: string) => Promise<{ setCookie: string } | { appCode: string }>;

interface Transaction {
  openSession: OpenSession;
  appChallenge?: string;
  state: string;
  verifier: string;
  nonce: string;
  expiresAt: number;
}

const ttl = 300_000;
const maxResponseBytes = 32_768;
const cookieName = "__Host-openpass-oidc";
const cookieAttributes = "Path=/; Secure; HttpOnly; SameSite=Lax";
const clearCookie = `${cookieName}=; ${cookieAttributes}; Max-Age=0`;

function httpsUrl(raw: string): URL {
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash
      || url.href.includes("?") || url.href.includes("#") || url.href !== raw && url.origin !== raw) {
      throw new Problem(503);
    }
    return url;
  } catch {
    throw new Problem(503);
  }
}

function randomValue(): string {
  return randomBytes(32).toString("base64url");
}

function correlation(request: IncomingMessage): string | undefined {
  const prefix = cookieName + "=";
  const cookies = request.headers.cookie?.split(";").map(value => value.trim())
    .filter(value => value.startsWith(prefix));
  const value = cookies?.[0]?.slice(prefix.length);
  return cookies?.length === 1 && value && /^[A-Za-z0-9_-]{43}$/.test(value) ? value : undefined;
}

function readAuthorizationCode(params: URLSearchParams, issuer: string): string {
  const issuers = params.getAll("iss");
  if (issuers.length > 1 || (issuers.length === 1 && issuers[0] !== issuer)) throw new Problem(401);
  if (params.has("error") || params.has("id_token") || params.has("access_token")) throw new Problem(401);
  const codes = params.getAll("code");
  const code = codes[0];
  if (codes.length !== 1 || !code || code.length > 4096) throw new Problem(401);
  return code;
}

function tokenValue(value: unknown): string {
  if (typeof value !== "string" || !value.length || value.length > 16_384) throw new Problem(503);
  return value;
}

async function readAssertion(response: Response, renewal: boolean) {
  if (response.status === 400 || response.status === 401 || response.status === 403) throw new Problem(401);
  if (response.status !== 200 || !response.body ||
    response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
    throw new Problem(503);
  }
  const length = response.headers.get("content-length");
  if (length !== null && (!/^\d+$/.test(length) || Number(length) > maxResponseBytes)) throw new Problem(503);
  const reader = response.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxResponseBytes) throw new Problem(503);
      if (value.byteLength) parts.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const data: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(parts, size)));
  if (!data || typeof data !== "object" || !Object.hasOwn(data, "id_token")) throw new Problem(503);
  const tokens = data as Record<string, unknown>;
  const assertion = tokenValue(tokens.id_token);
  const refresh = renewal && Object.hasOwn(tokens, "refresh_token") ? tokenValue(tokens.refresh_token) : undefined;
  return { assertion, refresh };
}

export function createOperatorOidc(config: OperatorOidcConfig, beginSession: (register?: boolean) => OpenSession,
  options: OperatorOidcOptions = {}) {
  const { issuer, clientId, operatorOrigin } = config;
  const issuerOrigin = httpsUrl(issuer).origin;
  const authorizationEndpoint = httpsUrl(config.authorizationEndpoint);
  const tokenEndpoint = httpsUrl(config.tokenEndpoint);
  if (httpsUrl(operatorOrigin).origin !== operatorOrigin || authorizationEndpoint.origin !== issuerOrigin
    || tokenEndpoint.origin !== issuerOrigin || typeof clientId !== "string" || !clientId.trim()
    || clientId.length > 256) throw new Problem(503);
  const callbackPath = options.callbackPath ?? "/auth/callback";
  if (!/^\/auth\/callback(?:\/[a-z][a-z0-9-]{0,31})?$/.test(callbackPath) || /[^a-z0-9/-]/.test(callbackPath)) {
    throw new TypeError("Invalid OIDC callback path");
  }
  const secret = options.clientSecret;
  if (secret !== undefined && (typeof secret !== "string" || !secret.length || secret.length > 4096 || /\p{Cc}/u.test(secret))) {
    throw new TypeError("Invalid OIDC client secret");
  }
  const redirectUri = operatorOrigin + callbackPath;
  const transactions = new Map<string, Transaction>();
  const clock = options.clock ?? Date.now;
  const fetchToken = options.fetch ?? globalThis.fetch;

  async function exchange(body: URLSearchParams) {
    const controller = new AbortController();
    const deadline = Promise.withResolvers<never>();
    const timer = setTimeout(() => {
      deadline.reject(new Problem(503));
      controller.abort();
    }, 5_000);
    try {
      body.set("client_id", clientId);
      if (secret !== undefined) body.set("client_secret", secret);
      const request = fetchToken(tokenEndpoint.href, {
        method: "POST", redirect: "error", credentials: "omit", cache: "no-store", signal: controller.signal,
        headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
        body,
      }).then(reply => readAssertion(reply, options.renewPrimarySession === true));
      return await Promise.race([request, deadline.promise]);
    } catch (error) {
      throw error instanceof Problem ? error : new Problem(503);
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  }

  function renewal(initial: string): Renew {
    let current = initial;
    return async () => {
      const result = await exchange(new URLSearchParams({ grant_type: "refresh_token", refresh_token: current }));
      current = result.refresh ?? current;
      return result.assertion;
    };
  }

  function cancel(request: IncomingMessage): void {
    const previous = correlation(request);
    if (previous) transactions.delete(previous);
  }

  return {
    clear(): void { transactions.clear(); },
    cancel,

    start(request: IncomingMessage, response: ServerResponse, appChallenge?: string, register = false): void {
      baseHeaders(response);
      if (request.method !== (register ? "POST" : "GET")) throw new Problem(400);
      const now = clock();
      for (const [key, tx] of transactions) if (tx.expiresAt <= now) transactions.delete(key);
      cancel(request);
      if (transactions.size >= 128) throw new Problem(503);
      const browser = randomValue();
      const tx = { appChallenge, state: randomValue(), verifier: randomValue(), nonce: randomValue(), expiresAt: now + ttl };
      transactions.set(browser, { ...tx, openSession: beginSession(register) });
      const url = new URL(authorizationEndpoint);
      url.search = new URLSearchParams({ response_type: "code", scope: "openid", client_id: clientId,
        redirect_uri: redirectUri, state: tx.state, nonce: tx.nonce, code_challenge_method: "S256",

        code_challenge: createHash("sha256").update(tx.verifier).digest("base64url") }).toString();
      if (options.authenticationContext) {
        const { acrValues, maxAgeSeconds } = options.authenticationContext;
        url.searchParams.set("acr_values", acrValues.join(" "));
        url.searchParams.set("max_age", String(maxAgeSeconds));
      }
      response.writeHead(303, { Location: url.href,
        "Set-Cookie": `${cookieName}=${browser}; ${cookieAttributes}; Max-Age=${ttl / 1000}` });
      response.end();
    },

    async finish(request: IncomingMessage, response: ServerResponse, params: URLSearchParams,
      onCorrelated?: (client: "app" | "browser") => void): Promise<void> {
      baseHeaders(response);
      if (request.method !== "GET") throw new Problem(400);
      const browser = correlation(request);
      const tx = browser && transactions.get(browser);
      const states = params.getAll("state");
      if (!browser || !tx || states.length !== 1 || states[0] !== tx.state) throw new Problem(401);
      // Consume synchronously before contacting the issuer, including provider errors and expired transactions.
      transactions.delete(browser);
      response.setHeader("Set-Cookie", clearCookie);
      // Only a matched, consumed transaction can identify the client for retry guidance.
      onCorrelated?.(tx.appChallenge ? "app" : "browser");
      if (tx.expiresAt <= clock()) throw new Problem(401);
      const code = readAuthorizationCode(params, issuer);
      const { assertion, refresh } = await exchange(new URLSearchParams({
        grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: tx.verifier,
      }));
      if (options.renewPrimarySession && !refresh) throw new Problem(503);
      if (tx.expiresAt <= clock()) throw new Problem(401);
      let session;
      try {
        session = await tx.openSession(assertion, tx.nonce, refresh ? renewal(refresh) : undefined, tx.appChallenge);
      } catch (error) {
        throw error instanceof Problem ? error : new Problem(401);
      }
      if ("appCode" in session) {
        if (!tx.appChallenge || !/^[A-Za-z0-9_-]{43}$/.test(session.appCode)) throw new Problem(401);
        // A fragment keeps the short-lived, proof-bound code out of access logs.
        response.writeHead(303, { Location: "/auth/android/finish#" + session.appCode });
        response.end();
        return;
      }
      response.writeHead(303, { Location: "/auth/complete", "Set-Cookie": [clearCookie, session.setCookie] });
      response.end();
    },
  };
}
