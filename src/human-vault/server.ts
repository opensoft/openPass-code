import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import type { ServerOptions } from "node:https";
import { createLocalJWKSet, jwtVerify } from "jose";
import type { JSONWebKeySet } from "jose";
import { baseHeaders, readObject, sendJson, sendProblem, UUID_PATTERN } from "../api/http.ts";
import { Problem } from "../api/problems.ts";
import { createOperatorOidc } from "../auth/operator-oidc.ts";
import type { OperatorOidcConfig } from "../auth/operator-oidc.ts";
import { openHumanVault } from "./store.ts";
import type { Actor, Envelope, LoginEnvelope } from "./store.ts";

export interface VaultServerOptions {
  dbPath: string;
  tls: ServerOptions;
  origin: string;
  oidc: Omit<OperatorOidcConfig, "operatorOrigin">;
  jwks: JSONWebKeySet;
  accounts: Omit<Actor, "issuer">[];
  clock?: () => number;
  oidcFetch?: typeof fetch;
}

interface Session {
  actor: Actor;
  expires: number;
  csrf: string;
}

const cookieName = "__Host-openpass-vault";
const cookieAttributes = "Path=/; Secure; HttpOnly; SameSite=Strict";
const codePattern = /^[A-Za-z0-9_-]+$/;
const assetTypes = {
  "/": ["index.html", "text/html"],
  "/assets/vault.mjs": ["vault.mjs", "text/javascript"],
  "/assets/crypto.mjs": ["crypto.mjs", "text/javascript"],
  "/assets/vault.css": ["vault.css", "text/css"],
} as const;
const assets = new Map(Object.entries(assetTypes).map(([path, [file, type]]) => [
  path, { type, body: readFileSync(new URL("./web/" + file, import.meta.url)) },
]));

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

function envelope(value: unknown, min: number, max = min): Envelope {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, "iv") || !Object.hasOwn(value, "data")) throw new Problem(400);
  const { iv, data } = value as Record<string, unknown>;
  return { iv: encoded(iv, 12), data: encoded(data, min, max) };
}

function loginEnvelope(value: unknown): LoginEnvelope {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, "summary") || !Object.hasOwn(value, "secret")) throw new Problem(400);
  const { summary, secret } = value as Record<string, unknown>;
  return { summary: envelope(summary, 17, 7000), secret: envelope(secret, 17, 4500) };
}
export function createVaultServer(options: VaultServerOptions) {
  const url = new URL(options.origin);
  if (url.protocol !== "https:" || url.origin !== options.origin) throw new TypeError("Vault requires an HTTPS origin");
  const clock = options.clock ?? Date.now;
  const sessions = new Map<string, Session>();
  const bySubject = new Map(options.accounts.map(actor => [actor.subject, actor]));
  if (bySubject.size === 0 || bySubject.size !== options.accounts.length) throw new TypeError("Invalid vault account mapping");
  const jwks = createLocalJWKSet(options.jwks);
  const oidc = createOperatorOidc({ ...options.oidc, operatorOrigin: options.origin }, async (token, nonce) => {
    const now = clock();
    const { payload } = await jwtVerify(token, jwks, {
      algorithms: ["ES256"], issuer: options.oidc.issuer, audience: options.oidc.clientId,
      requiredClaims: ["sub", "iat", "exp", "nonce"], maxTokenAge: "10 minutes", currentDate: new Date(now),
    });
    const actor = payload.sub === undefined ? undefined : bySubject.get(payload.sub);
    if (!actor || payload.nonce !== nonce || payload.aud !== options.oidc.clientId ||
        (payload.azp !== undefined && payload.azp !== options.oidc.clientId)) throw new Problem(401);
    const expires = Math.min(payload.exp! * 1000, now + 900_000);
    if (expires <= now) throw new Problem(401);
    for (const [key, session] of sessions) {
      if (session.expires <= now) sessions.delete(key);
    }
    if (sessions.size >= 128) throw new Problem(503);
    const id = randomBytes(32).toString("base64url");
    sessions.set(id, { actor: { ...actor, issuer: options.oidc.issuer }, expires, csrf: randomBytes(32).toString("base64url") });
    return { setCookie: `${cookieName}=${id}; ${cookieAttributes}; Max-Age=${Math.floor((expires - now) / 1000)}` };
  }, { clock, fetch: options.oidcFetch });

  const db = openHumanVault(options.dbPath);

  async function handle(request: IncomingMessage, response: ServerResponse) {
    const requestId = randomUUID();
    let actor: Actor | undefined;
    let action = "vault_request";
    let item: string | null = null;
    try {
      const target = request.url ?? "";
      if (request.headers.host !== url.host || !target.startsWith("/") || target.startsWith("//") ||
          target.startsWith("/\\")) throw new Problem(400);
      const path = target.split("?", 1)[0]!;
      const method = request.method;
      if (method === "GET") {
        if (path === "/healthz") return sendJson(response, 200, { status: "ready" });
        if (path === "/auth/login") return oidc.start(request, response);
        if (path === "/auth/callback") return await oidc.finish(request, response, new URLSearchParams(target.slice(path.length + 1)));
        if (path === "/auth/complete") {
          baseHeaders(response);
          response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          response.end('<!doctype html><html lang="en"><meta charset="utf-8"><title>Continue to openPass</title>'
            + '<meta http-equiv="refresh" content="0;url=/"><main><a href="/">Continue to the vault</a></main></html>');
          return;
        }
        const asset = assets.get(path);
        if (asset) {
          baseHeaders(response);
          response.writeHead(200, { "Content-Type": asset.type + "; charset=utf-8" });
          response.end(asset.body);
          return;
        }
      }

      const prefix = cookieName + "=";
      const cookies = request.headers.cookie?.split(";").map(value => value.trim())
        .filter(value => value.startsWith(prefix)) ?? [];
      const sessionId = cookies.length === 1 ? cookies[0]!.slice(prefix.length) : "";
      const session = sessions.get(sessionId);
      if (!session || session.expires <= clock()) {
        sessions.delete(sessionId);
        throw new Problem(401);
      }
      actor = session.actor;
      async function readWrite(keys: readonly string[], limit: number) {
        const body = await readObject(request, keys, limit);
        if (sessions.get(sessionId) !== session || session!.expires <= clock()) throw new Problem(401);
        return body;
      }
      if (method !== "GET") {
        const proof = request.headers["x-csrf-token"];
        if (request.headers.origin !== options.origin || typeof proof !== "string" || proof.length !== 43 ||
            !codePattern.test(proof) || !timingSafeEqual(Buffer.from(proof), Buffer.from(session.csrf))) throw new Problem(403);
      }
      if (method === "GET" && path === "/v1/session") {
        return sendJson(response, 200, { csrf: session.csrf, expires: session.expires });
      }
      if (method === "POST" && path === "/v1/sign-out") {
        sessions.delete(sessionId);
        response.setHeader("Set-Cookie", `${cookieName}=; ${cookieAttributes}; Max-Age=0`);
        return sendJson(response, 200, {});
      }
      if (path === "/v1/vault" && method === "GET") {
        return sendJson(response, 200, db.getVault(actor));
      }
      if (path === "/v1/vault" && method === "PUT") {
        action = "create_vault";
        const { id, salt, wrapped } = await readWrite(["id", "salt", "wrapped"], 512);
        const vault = uuid(id);
        db.createVault(actor, vault, { salt: encoded(salt, 16), wrapped: envelope(wrapped, 48) }, requestId);
        return sendJson(response, 201, { id: vault });
      }

      const match = /^\/v1\/vault\/([^/]+)\/items(?:\/([^/]+))?$/.exec(path);
      if (!match) throw new Problem(400);
      const vault = uuid(match[1]);
      if (match[2] === undefined && method === "GET") {
        action = "list_items";
        const rows = db.latest(actor, vault);
        db.audit(actor, requestId, action, 200, null);
        return sendJson(response, 200, rows);
      }
      item = uuid(match[2]);
      if (method === "GET") {
        action = "read_history";
        const rows = db.history(actor, vault, item);
        db.audit(actor, requestId, action, 200, item);
        return sendJson(response, 200, rows);
      }
      if (method === "PUT") {
        action = "write_version";
        const body = await readWrite(["expectedVersion", "envelope"], 16_384);
        const { expectedVersion } = body;
        if (typeof expectedVersion !== "number" || !Number.isSafeInteger(expectedVersion) ||
            expectedVersion < 0 || expectedVersion > 100) throw new Problem(400);
        const sealed = body.envelope === null ? null : loginEnvelope(body.envelope);
        const version = db.put(actor, vault, item, expectedVersion, sealed, requestId);
        return sendJson(response, 201, { version });
      }
      throw new Problem(400);
    } catch (error) {
      if (actor && error instanceof Problem && (error.status === 403 || error.status === 409)) {
        try {
          db.audit(actor, requestId, action, error.status, item);
        } catch {
          sendProblem(response, new Problem(503), requestId);
          return;
        }
      }
      sendProblem(response, error, requestId);
    }
  }

  const server = createServer({ ...options.tls, requestTimeout: 15_000 }, (request, response) => { void handle(request, response); });
  server.on("close", () => {
    oidc.clear();
    sessions.clear();
    db.close();
  });
  return server;
}
