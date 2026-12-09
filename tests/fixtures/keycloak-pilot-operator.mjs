import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { GITHUB_WORKLOAD_ISSUER } from "../../src/auth/github-workload.ts";
import { loadRuntimeOptions } from "../../src/runtime.ts";
import { createOpenPass } from "../../src/server.ts";
import { PILOT_TRUST, STAGING_DESTINATION } from "../../src/staging/profile.ts";
import { createIdentityFixture } from "./identity.ts";
import { closeHttpsServer, trustedLoopbackFetch } from "./oidc-issuer.ts";
import { pilotVaultClients } from "./pilot.ts";

const realm = "openpass-pilot-operator";
const clientId = "openpass-pilot-fixture";
const tenant = "phase3-operator-fixture";
const operatorRole = "operator";
const label = "Pilot operator qualification";
const token = randomBytes(24).toString("base64url");
const operator = { id: randomUUID(), username: "fixture-operator", password: randomBytes(24).toString("base64url") };
const outsider = { id: randomUUID(), username: "fixture-outsider", password: randomBytes(24).toString("base64url") };

function claim(name, value) {
  return {
    name, protocol: "openid-connect", protocolMapper: "oidc-hardcoded-claim-mapper",
    config: { "claim.name": name, "claim.value": value, "jsonType.label": "String", "id.token.claim": "true" },
  };
}

export function pilotOperatorRealm(origin) {
  return {
    realm, enabled: true, sslRequired: "all",
    clients: [{
      clientId, enabled: true, protocol: "openid-connect", publicClient: true,
      standardFlowEnabled: true, directAccessGrantsEnabled: false, redirectUris: [origin + "/auth/callback"],
      attributes: { "pkce.code.challenge.method": "S256", "id.token.signed.response.alg": "ES256" },
      protocolMappers: [claim("tenant_id", tenant), claim("role", operatorRole)],
    }],
    components: {
      "org.keycloak.keys.KeyProvider": [{
        name: "fixture-es256", providerId: "ecdsa-generated",
        config: { priority: ["200"], enabled: ["true"], active: ["true"], ecdsaEllipticCurveKey: ["P-256"] },
      }],
    },
    users: [operator, outsider].map(({ id, username, password }) => ({
      id, username, firstName: "Pilot", lastName: "Fixture", email: username + "@example.test", emailVerified: true,
      enabled: true, credentials: [{ type: "password", value: password, temporary: false }],
    })),
  };
}

export async function verifyPhase3Operator({ browser, origin, keycloakOrigin, cert, tls, temp }) {
  const issuer = keycloakOrigin + "/realms/" + realm;
  const fetchIssuer = trustedLoopbackFetch(cert, [keycloakOrigin]);
  const discovery = await fetchIssuer(issuer + "/.well-known/openid-configuration", { signal: AbortSignal.timeout(3000) });
  assert.ok(discovery.ok, "The dedicated operator realm is unavailable");
  const metadata = await discovery.json();
  assert.equal(metadata.issuer, issuer, "The operator realm must preserve its exact issuer");
  const keyResponse = await fetchIssuer(metadata.jwks_uri, { signal: AbortSignal.timeout(3000) });
  assert.ok(keyResponse.ok, "The operator issuer JWKS is unavailable");
  const keys = (await keyResponse.json()).keys.filter(key => key.kty === "EC" && key.crv === "P-256" && key.use === "sig");
  assert.ok(keys.length > 0, "The dedicated operator realm must publish a permitted signing key");

  const { ids, grantJwks, walletJwks } = await createIdentityFixture();
  const { operation, ...identity } = ids;
  const path = join(temp, "pilot-runtime.json");
  const database = join(temp, "pilot.sqlite");
  const certFile = join(tls, "cert.pem");
  const keyFile = join(tls, "key.pem");
  const vaultUrl = "https://openpass-pilot-operator.vault.azure.net";
  const readerClientId = randomUUID(), writerClientId = randomUUID();
  const custody = pilotVaultClients(vaultUrl);
  const fixtureVersions = [];
  const custodyReads = [];
  let calls = 0;
  let broker;
  const contexts = [];
  const unexpected = new Set();

  async function start(role) {
    await writeFile(path, JSON.stringify({
      operatorOrigin: origin, tlsCertFile: certFile, tlsKeyFile: keyFile, enrollmentSecretName: "pilot-operator-fixture",
      upstreamOrigin: "https://api.github.com",
      keyVault: { vaultUrl, readerClientId, writerClientId },
      identity: {
        ...identity, tenantId: tenant, operatorIssuer: issuer, operatorSubject: operator.id,
        operatorAudience: clientId, operatorRole: role, operatorJwks: { keys },
        workloadIssuer: GITHUB_WORKLOAD_ISSUER, workloadSubject: "repo:opensoft@638385/pilot-fixture@1234567890:environment:" + PILOT_TRUST.environment,
        workloadJwks: { keys: [] }, environment: PILOT_TRUST.environment,
        brokerAudience: PILOT_TRUST.brokerAudience, grantIssuer: PILOT_TRUST.grantIssuer, grantJwks, walletJwks,
      },
      oidc: { issuer, clientId, authorizationEndpoint: metadata.authorization_endpoint, tokenEndpoint: metadata.token_endpoint },
      pilot: {
        workflowSha: "a".repeat(40), executionSha: "b".repeat(40),
        snapshotFeed: { origin: "https://10.255.255.254:1", caFile: certFile, clientCertFile: certFile, clientKeyFile: keyFile },
      },
    }), { mode: 0o600 });
    const options = loadRuntimeOptions(path, database, {
      oidcFetch: fetchIssuer,
      vaultClients: {
        reader: {
          async getSecret(name, { version }) {
            custodyReads.push({ name, version });
            return custody.reader.getSecret(name, { version });
          },
        },
        writer: {
          async setSecret(name, value) {
            assert.equal(name, "pilot-operator-fixture");
            assert.ok(value === token, "The broker wrote an unexpected fixture credential");
            const receipt = await custody.writer.setSecret(name, value);
            fixtureVersions.push(receipt.properties.version);
            return receipt;
          },
        },
      },
      stagingUpstreamFetch: async (target, request) => {
        assert.equal(target, STAGING_DESTINATION);
        assert.equal(request?.method, "GET");
        assert.ok(new Headers(request?.headers).get("Authorization") === "Bearer " + token);
        calls++;
        return Response.json({ id: 1464967714, full_name: "opensoft/openPass-spec",
          private: PILOT_TRUST.repositoryPrivate, archived: false, disabled: false });
      },
    });
    assert.equal(options.connector?.destination, STAGING_DESTINATION);
    broker = createOpenPass(options).server;
    broker.listen(Number(new URL(origin).port), "127.0.0.1");
    await once(broker, "listening");
  }

  async function signIn(account, authorized) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    contexts.push(context);
    await context.route("**/*", route => {
      const target = new URL(route.request().url()).origin;
      if (target === origin || target === keycloakOrigin) return route.continue();
      unexpected.add(target);
      return route.abort();
    });
    const page = await context.newPage();
    await page.goto(origin);
    await page.getByRole("link", { name: "Sign in to the vault", exact: true }).click();
    await page.locator("#username").fill(account.username);
    await page.locator("#password").fill(account.password);
    const callback = page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.origin === origin && url.pathname === "/auth/callback";
    });
    await page.locator("#kc-login").click();
    assert.equal((await callback).status(), authorized ? 303 : 401);
    if (authorized) {
      await page.getByRole("heading", { name: "Operator vault", exact: true }).waitFor();
    } else {
      assert.equal((await context.request.get(origin + "/v1/operator/items")).status(), 401);
      assert.ok(!(await context.cookies(origin)).some(cookie => cookie.name === "__Host-openpass-session"));
    }
    return page;
  }

  try {
    await start("unapproved-role");
    const wrongRole = await signIn(operator, false);
    await wrongRole.context().close();
    await closeHttpsServer(broker);

    await start(operatorRole);
    const wrongSubject = await signIn(outsider, false);
    await wrongSubject.context().close();
    assert.equal(calls, 0);
    assert.equal(fixtureVersions.length, 0);
    assert.deepEqual(custodyReads, []);
    console.log("PASS signed Keycloak identities with the wrong configured role or subject received no broker session");

    const owner = await signIn(operator, true);
    await owner.locator("#label").fill(label);
    await owner.locator("#secret").fill(token);
    const enrollment = owner.waitForResponse(response => response.request().method() === "POST" &&
      response.url() === origin + "/v1/operator/items");
    await owner.getByRole("button", { name: "Enroll credential", exact: true }).click();
    const response = await enrollment;
    assert.equal(response.status(), 201);
    const { item_id: itemId } = await response.json();
    assert.ok(typeof itemId === "string");
    const readItem = async context => {
      const result = await context.request.get(origin + "/operator/items/" + itemId);
      assert.ok(result.ok(), "The operator could not read the enrolled item metadata");
      return result.json();
    };
    const before = await readItem(owner.context());
    assert.ok(before.active_version_id);
    assert.equal(calls, 1);
    assert.equal(fixtureVersions.length, 1);
    assert.deepEqual(custodyReads, [{ name: "pilot-operator-fixture", version: fixtureVersions[0] }]);
    console.log("PASS the exact Keycloak operator enrolled one synthetic Metadata credential through the normal console");

    await closeHttpsServer(broker);
    await start(operatorRole);
    assert.equal((await owner.context().request.get(origin + "/v1/operator/items")).status(), 401);
    const replacement = await signIn(operator, true);
    assert.deepEqual(await readItem(replacement.context()), before);
    assert.equal(calls, 1);
    assert.equal(fixtureVersions.length, 1);
    assert.deepEqual(custodyReads, [{ name: "pilot-operator-fixture", version: fixtureVersions[0] }]);
    assert.deepEqual([...unexpected], [], "The browser must stay on the local broker and Keycloak origins");
    console.log("PASS reopening the broker retired its old session and retained the exact durable item and version");
  } finally {
    await Promise.allSettled(contexts.map(context => context.close()));
    if (broker?.listening) await closeHttpsServer(broker);
  }
}
