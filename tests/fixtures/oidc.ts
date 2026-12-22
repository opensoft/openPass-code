import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:net";
import { createIdentityVerifier } from "../../src/auth/index.ts";
import { createStatusConnector } from "../../src/connector/status.ts";
import { createOpenPass } from "../../src/server.ts";
import { createCustodyFixture } from "./custody.ts";
import { createIdentityFixture } from "./identity.ts";
import { createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "./oidc-issuer.ts";
import { startStatusUpstream } from "./status-upstream.ts";

const host = "127.0.0.1";
export const sessionCookieName = "__Host-openpass-session";
export const transactionCookieName = "__Host-openpass-oidc";

export async function reservePort() {
  const server = createServer().listen(0, host);
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  return address.port;
}

type PilotOptions = {
  clock?: () => number;
  fetchOverride?: (trustedFetch: typeof fetch) => typeof fetch;
};

class LoopbackPortInUse extends Error {}

// A different fixture can bind the chosen port while this issuer starts.
// Rebuild the exact origin and redirect together. Never retry a login or a
// test assertion, and surface the original bind error on the last attempt.
export async function oidcPilot(options: PilotOptions = {}, selectPort = reservePort) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await startPilot(options, selectPort);
    } catch (error) {
      if (!(error instanceof LoopbackPortInUse)) throw error;
      if (attempt === 2) throw error.cause;
    }
  }
}

async function startPilot({ clock = Date.now, fetchOverride }: PilotOptions, selectPort: typeof reservePort) {
  const [tls, identities] = await Promise.all([createOidcTls(), createIdentityFixture(clock)]);
  const port = await selectPort();
  const origin = `https://${host}:${port}`;
  const redirectUri = origin + "/auth/callback";
  const issuer = await startOidcIssuer(tls, redirectUri, identities);
  const secret = "oidc-synthetic-" + randomUUID();
  const upstream = await startStatusUpstream({ tokens: [secret] }).catch(async error => {
    await issuer.close();
    throw error;
  });
  const { operatorJwks, workloadJwks, grantJwks, walletJwks, ids } = identities;
  const grants = new Map<string, string>();
  const identity = createIdentityVerifier({ ...ids, operatorJwks, workloadJwks, grantJwks, walletJwks,
    operatorIssuer: issuer.issuer }, async reference => grants.get(reference) ?? null, clock);
  const custody = createCustodyFixture();
  const connector = createStatusConnector(upstream.origin, { ca: upstream.ca, timeoutMs: 750 });
  const trustedFetch = trustedLoopbackFetch(tls.cert, [issuer.issuer]);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  const observedBodies: string[] = [];
  const observedSafeHeaders: string[] = [];

  async function closeAuxiliary() {
    await Promise.all([upstream.close(), issuer.close()]);
  }

  const options = { dbPath: ":memory:", operatorOrigin: origin, clock, identity, custody, connector, tls,
    oidc: { issuer: issuer.issuer, clientId: issuer.clientId, authorizationEndpoint: issuer.authorizationEndpoint,
      tokenEndpoint: issuer.tokenEndpoint }, oidcFetch: fetchOverride?.(trustedFetch) ?? trustedFetch };
  const app = await (async () => {
    try {
      const instance = createOpenPass(options);
      instance.server.listen(port, host);
      try {
        await once(instance.server, "listening");
      } catch (error) {
        instance.server.close();
        if ((error as NodeJS.ErrnoException).code === "EADDRINUSE") {
          throw new LoopbackPortInUse("OIDC fixture port was claimed", { cause: error });
        }
        throw error;
      }
      return instance;
    } catch (error) {
      await closeAuxiliary();
      throw error;
    }
  })();

  async function send(path: string, init: RequestInit = {}) {
    const url = new URL(path, origin);
    assert.equal(url.origin, origin);
    const response = await https(url, { redirect: "manual", signal: AbortSignal.timeout(8000), ...init });
    const body = await response.text();
    observedBodies.push(body);
    const location = response.headers.get("location");
    if (url.pathname !== "/auth/login" && location) observedSafeHeaders.push(location);
    return { status: response.status, body, headers: response.headers };
  }

  async function begin() {
    const response = await send("/auth/login");
    assert.equal(response.status, 303);
    const location = response.headers.get("location");
    assert.ok(location, "sign-in did not redirect to the provider");
    const authorization = new URL(location);
    assert.equal(authorization.origin, issuer.issuer);
    const cookie = response.headers.getSetCookie().find(value => value.startsWith(transactionCookieName + "="));
    assert.ok(cookie, "sign-in did not issue a correlation cookie");
    const transaction = cookie.split(";", 1)[0]!;
    return { cookie, transaction, authorization };
  }

  async function authorize(authorization: URL) {
    const response = await https(authorization, { redirect: "manual", signal: AbortSignal.timeout(3000) });
    assert.equal(response.status, 302);
    const location = response.headers.get("Location");
    assert.ok(location, "provider did not redirect to the broker callback");
    const callback = new URL(location);
    assert.equal(callback.origin, origin);
    assert.equal(callback.pathname, "/auth/callback");
    return callback;
  }

  async function roundTrip() {
    const initiated = await begin();
    const callback = await authorize(initiated.authorization);
    return { ...initiated, callback };
  }

  async function finish(callback: URL, transaction?: string) {
    return send(callback.href, { headers: transaction ? { Cookie: transaction } : {} });
  }

  async function close() {
    await new Promise<void>(resolve => {
      app.server.close(() => resolve());
      app.server.closeAllConnections();
    });
    await closeAuxiliary();
  }

  return { app, origin, tls, identities, issuer, upstream, custody, secret, grants, close, send, begin,
    authorize, roundTrip, finish, observedBodies, observedSafeHeaders };
}
