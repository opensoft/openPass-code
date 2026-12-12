import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { once } from "node:events";
import type { RequestListener } from "node:http";
import { createServer as createHttpsServer, Server as HttpsServer } from "node:https";
import { createServer } from "node:net";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { backup, DatabaseSync } from "node:sqlite";
import test from "node:test";
import { promisify } from "node:util";
import { createLocalJWKSet, decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import type { JWTPayload } from "jose";
import { verifyPilotReplay } from "../../scripts/verify-phase3-replay.ts";
import { createGitHubWorkloadVerifier, GITHUB_WORKLOAD_ISSUER } from "../../src/auth/github-workload.ts";
import { createIdentityVerifier } from "../../src/auth/index.ts";
import { createGitHubRepositoryConnector } from "../../src/connector/github-repository.ts";
import { createKeyVaultCustody } from "../../src/custody/key-vault.ts";
import { loadRuntimeOptions } from "../../src/runtime.ts";
import { createOpenPass } from "../../src/server.ts";
import { openStagingIssuer, publishGrantSnapshot } from "../../src/staging/issuer.ts";
import { createKeyVaultSigningKey, signStagingJwt } from "../../src/staging/key-signing.ts";
import type { StagingSigningKey } from "../../src/staging/key-signing.ts";
import { BROKER_AUDIENCE, PILOT_TRUST, SIGNER_AUDIENCE, STAGING_DESTINATION, STAGING_ENVIRONMENT,
  SNAPSHOT_TYPE, STAGING_GRANT_ISSUER, STAGING_OPERATION } from "../../src/staging/profile.ts";
import { issuerSnapshotHandler, walletProofHandler } from "../../src/staging/service.ts";
import { createSnapshotFeedReader } from "../../src/staging/snapshot-feed.ts";
import { signedSnapshotResolver } from "../../src/staging/snapshot.ts";
import { createStagingWalletSigner } from "../../src/staging/wallet-signer.ts";
import { openStore } from "../../src/storage/store.ts";
import { createCustodyFixture } from "../fixtures/custody.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";
import { asJson, pilotVaultClients } from "../fixtures/pilot.ts";

const repository = {
  id: 1464967714, private: true, archived: false, disabled: false, full_name: "opensoft/openPass-spec",
};

const pilotClaims = {
  sub: "repo:opensoft@638385/pilot-dispatch-fixture@1234567890:environment:openpass-phase3-pilot",
  repository: "opensoft/pilot-dispatch-fixture", repository_id: "1234567890", repository_visibility: "private",
  workflow_ref: "opensoft/pilot-dispatch-fixture/.github/workflows/phase3-pilot.yml@refs/heads/main",
  actor_id: "1513478", run_attempt: "1", environment: PILOT_TRUST.environment,
};

function fixtureSigningKey(kid: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  let calls = 0;
  const key: StagingSigningKey = {
    kid,
    async sign(input) {
      calls += 1;
      return sign("sha256", input, { key: privateKey, dsaEncoding: "ieee-p1363" });
    },
  };
  return { key, jwks: { keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "ES256" }] },
    calls: () => calls };
}

async function githubFixture(clock: () => number) {
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const kid = "github-fixture";
  const pins = { subject: "repo:opensoft@638385/openPass-code@1464967780:environment:openpass-phase2-qa",
    workflowSha: "a".repeat(40), executionSha: "b".repeat(40) };
  const jwks = createLocalJWKSet({ keys: [{ ...await exportJWK(publicKey), kid, alg: "RS256" }] });
  return {
    pins,
    jwks,
    sign(audience: string, overrides: JWTPayload = {}) {
      const iat = Math.floor(clock() / 1000);
      return new SignJWT({
        iss: GITHUB_WORKLOAD_ISSUER, aud: audience, sub: pins.subject, iat, nbf: iat, exp: iat + 300,
        repository_owner_id: "638385", repository_id: "1464967780", repository: "opensoft/openPass-code",
        ref: "refs/heads/main", workflow_ref: "opensoft/openPass-code/.github/workflows/phase2-staging.yml@refs/heads/main",
        workflow_sha: pins.workflowSha, sha: pins.executionSha, environment: STAGING_ENVIRONMENT,
        event_name: "workflow_dispatch", runner_environment: "self-hosted", ...overrides,
      }).setProtectedHeader({ alg: "RS256", kid }).sign(privateKey);
    },
  };
}

test("Phase 2 staged broker admits the fixed read and refuses invalid, expired, revoked and rolled-back grants", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-phase2-"));
  const servers: HttpsServer[] = [];
  let closeIssuer: (() => void) | undefined;
  t.after(async () => {
    await Promise.all(servers.filter(server => server.listening).map(closeHttpsServer));
    closeIssuer?.();
    await rm(directory, { recursive: true, force: true });
  });
  let now = Math.floor(Date.now() / 1000) * 1000;
  const clock = () => now;
  const [operator, github, tls] = await Promise.all([createIdentityFixture(clock), githubFixture(clock), createOidcTls()]);
  const issuerKey = fixtureSigningKey("issuer-fixture");
  const walletKey = fixtureSigningKey("wallet-fixture");
  const { tenantId, compositionId, holderRef, walletRef, operation: _fixtureOperation, ...operatorIds } = operator.ids;
  const identity = {
    ...operatorIds, tenantId, compositionId, holderRef, walletRef, environment: STAGING_ENVIRONMENT,
    operatorJwks: operator.operatorJwks, workloadJwks: { keys: [] }, workloadIssuer: GITHUB_WORKLOAD_ISSUER,
    workloadSubject: github.pins.subject, grantIssuer: STAGING_GRANT_ISSUER, brokerAudience: BROKER_AUDIENCE,
    grantJwks: issuerKey.jwks, walletJwks: walletKey.jwks,
  };

  const reservation = createServer().listen(0, "127.0.0.1");
  await once(reservation, "listening");
  const address = reservation.address();
  assert.ok(address && typeof address !== "string");
  const { port } = address;
  await new Promise<void>((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()));
  const operatorOrigin = "https://127.0.0.1:" + port;
  const configFile = join(directory, "runtime.json");
  const dbPath = join(directory, "broker.db");
  const grantsFile = join(directory, "grant.jwt");
  const tlsKeyFile = join(directory, "key.pem");
  const tlsCertFile = join(directory, "cert.pem");
  const vaultUrl = "https://openpass-phase2-fixture.vault.azure.net";
  const config = {
    operatorOrigin, tlsKeyFile, tlsCertFile, grantsFile, identity,
    staging: { workflowSha: github.pins.workflowSha, executionSha: github.pins.executionSha },
    oidc: { issuer: identity.operatorIssuer, clientId: identity.operatorAudience,
      authorizationEndpoint: identity.operatorIssuer + "/authorize", tokenEndpoint: identity.operatorIssuer + "/token" },
    keyVault: { vaultUrl, readerClientId: randomUUID(), writerClientId: randomUUID() },
    upstreamOrigin: "https://api.github.com",
  };
  await Promise.all([
    writeFile(configFile, JSON.stringify(config), { mode: 0o600 }),
    writeFile(tlsKeyFile, tls.key, { mode: 0o600 }),
    writeFile(tlsCertFile, tls.cert, { mode: 0o600 }),
  ]);

  const custody = createCustodyFixture();
  const secret = "github-fixture-" + randomUUID();
  let upstreamCalls = 0;
  const runtime = loadRuntimeOptions(configFile, dbPath, {
    clock, vaultClients: pilotVaultClients(vaultUrl, custody), stagingWorkloadKey: github.jwks,
    async stagingUpstreamFetch(url, options) {
      upstreamCalls += 1;
      assert.equal(url, STAGING_DESTINATION);
      assert.equal(options?.method, "GET");
      assert.equal(options?.redirect, "manual");
      assert.equal(options?.body, undefined);
      assert.equal(new Headers(options?.headers).get("Authorization"), "Bearer " + secret);
      return Response.json({ ...repository, internal_note: "do not return upstream content" });
    },
  });
  const client = trustedLoopbackFetch(tls.cert, [operatorOrigin]);
  const useEvidence: Array<{ request_id: string; custody_reads: number; connector_calls: number }> = [];
  assert.equal(typeof runtime.observeAgentUse, "function");
  async function start() {
    const app = createOpenPass({ ...runtime, observeAgentUse: trace => useEvidence.push(trace) });
    const { server } = app;
    assert.ok(server instanceof HttpsServer);
    servers.push(server);
    server.listen(port, "127.0.0.1");
    await once(server, "listening");
    return { ...app, server };
  }
  async function post(path: string, body: unknown, headers: Record<string, string>) {
    const json = asJson(body);
    const response = await client(operatorOrigin + path, {
      ...json, method: "POST", headers: { ...json.headers, ...headers }, signal: AbortSignal.timeout(3000),
    });
    return { status: response.status, body: await response.json() as Record<string, unknown> };
  }
  const app = await start();
  const nonce = randomUUID();
  const session = await app.openOperatorSession(await operator.signOperator({ nonce }), nonce);
  const asOperator = { Cookie: session.cookie, Origin: operatorOrigin, "X-CSRF-Token": session.csrfToken };
  const enrolled = await post("/v1/operator/items", { label: "QA repository metadata", secret }, asOperator);
  assert.equal(enrolled.status, 201);
  assert.equal(custody.readAttempts.length, 1);
  assert.equal(upstreamCalls, 1);
  const enrollmentRead = custody.readAttempts[0];
  const itemId = String(enrolled.body.item_id);
  const grantId = "issuer-" + randomUUID();
  const issuerPath = join(directory, "issuer.db");
  const binding = { tenantId, holderRef, walletRef, compositionId, itemId };
  const issuerConfig = { ...binding, grantId, issuedBy: "fixture-operator" };
  const issuer = openStagingIssuer(issuerPath, issuerConfig, issuerKey.key, clock);
  closeIssuer = () => issuer.close();
  issuer.issue(now + 300_000);
  await publishGrantSnapshot(grantsFile, issuer);
  const originalSnapshot = await readFile(grantsFile, "utf8");

  const assigned = await post("/v1/operator/items/" + itemId + "/grants", { issuer_grant_reference: grantId }, asOperator);
  assert.equal(assigned.status, 201);
  const assignmentId = String(assigned.body.grant_id);
  const proofFor = createStagingWalletSigner(github.pins, async () => ({ ...binding, assignmentId }), walletKey.key,
    clock, createGitHubWorkloadVerifier(github.pins, SIGNER_AUDIENCE, clock, github.jwks));
  const signerToken = await github.sign(SIGNER_AUDIENCE);
  const brokerToken = await github.sign(BROKER_AUDIENCE);
  const legacySubject = "repo:opensoft/openPass-code:environment:openpass-phase2-qa";
  const legacyToken = await github.sign(BROKER_AUDIENCE, { sub: legacySubject });
  const verifier = createGitHubWorkloadVerifier(github.pins, BROKER_AUDIENCE, clock, github.jwks);
  await assert.rejects(verifier(legacyToken), { code: "ERR_JWT_CLAIM_VALIDATION_FAILED" });
  const exercise = () => ({ request_id: randomUUID(), item_id: itemId, grant_id: assignmentId, operation: STAGING_OPERATION });
  const use = (body: ReturnType<typeof exercise>, proof: string, token = brokerToken) => post("/v1/agent/uses", body, {
    Authorization: "Bearer " + token, "X-OpenPass-Wallet-Proof": proof,
  });
  const permitted = exercise();
  await assert.rejects(proofFor(brokerToken, permitted));
  await assert.rejects(proofFor(signerToken, { ...permitted, destination: "https://elsewhere.invalid" }));
  await assert.rejects(proofFor(signerToken, { ...permitted, grant_id: randomUUID() }));
  assert.equal(walletKey.calls(), 0);
  const proof = await proofFor(signerToken, permitted);
  assert.equal((await use(permitted, proof, signerToken)).status, 401);
  assert.deepEqual(useEvidence.at(-1), { request_id: permitted.request_id, custody_reads: 0, connector_calls: 0 });
  for (const wrongClaim of [{ sha: "c".repeat(40) }, { workflow_sha: "d".repeat(40) },
    { runner_environment: "github-hosted" }, { repository_id: "1" }, { environment: "openpass-phase2-rehearsal" }]) {
    assert.equal((await use(permitted, proof, await github.sign(BROKER_AUDIENCE, wrongClaim))).status, 401);
  }
  assert.equal((await use(exercise(), proof)).status, 403);
  const wrongKey = await createStagingWalletSigner(github.pins, async () => ({ ...binding, assignmentId }), issuerKey.key,
    clock, createGitHubWorkloadVerifier(github.pins, SIGNER_AUDIENCE, clock, github.jwks))(signerToken, permitted);
  assert.equal((await use(permitted, wrongKey)).status, 403);
  assert.deepEqual(custody.readAttempts, [enrollmentRead]);
  assert.equal(upstreamCalls, 1);

  const previousTraceCount = useEvidence.length;
  const concurrent = await Promise.all([use(permitted, proof), use(permitted, proof)]);
  assert.deepEqual(concurrent.map(result => result.status).sort((a, b) => a - b), [200, 409]);
  assert.deepEqual(concurrent.find(result => result.status === 200)?.body,
    { request_id: permitted.request_id, status: "ready" });
  const concurrentTrace = useEvidence.slice(previousTraceCount);
  assert.equal(concurrentTrace.length, 2);
  assert.ok(concurrentTrace.every(trace => trace.request_id === permitted.request_id));
  assert.deepEqual(concurrentTrace.map(trace => [trace.custody_reads, trace.connector_calls])
    .sort((first, second) => first[0]! - second[0]!), [[0, 0], [1, 1]]);
  assert.deepEqual(custody.readAttempts, [enrollmentRead, enrollmentRead]);
  assert.equal(upstreamCalls, 2);

  const expiry = Math.floor(now / 1000) + 1;
  const proofRequest = permitted;
  const workloadRequest = exercise();
  const shortSignerToken = await github.sign(SIGNER_AUDIENCE, { exp: expiry });
  const shortBrokerToken = await github.sign(BROKER_AUDIENCE, { exp: expiry });
  const shortProof = await proofFor(shortSignerToken, proofRequest);
  const currentProof = await proofFor(signerToken, workloadRequest);
  assert.equal(decodeJwt(shortProof).exp, expiry);
  assert.ok(decodeJwt(currentProof).exp! > expiry);
  now = expiry * 1000 - 1;
  assert.equal((await use(proofRequest, shortProof, shortBrokerToken)).status, 409);
  assert.deepEqual(useEvidence.at(-1), { request_id: proofRequest.request_id, custody_reads: 0, connector_calls: 0 });
  now = expiry * 1000;
  assert.equal((await use(proofRequest, shortProof)).status, 403);
  assert.deepEqual(useEvidence.at(-1), { request_id: proofRequest.request_id, custody_reads: 0, connector_calls: 0 });
  assert.equal((await use(workloadRequest, currentProof, shortBrokerToken)).status, 401);
  assert.deepEqual(useEvidence.at(-1), { request_id: workloadRequest.request_id, custody_reads: 0, connector_calls: 0 });

  const auditResponse = await client(operatorOrigin + "/v1/operator/audit?item_id=" + itemId,
    { headers: asOperator, signal: AbortSignal.timeout(3000) });
  assert.equal(auditResponse.status, 200);
  const auditText = await auditResponse.text();
  const { items: audit } = JSON.parse(auditText) as { items: Record<string, unknown>[] };
  const successfulUse = audit.filter(row => row.request_id === permitted.request_id &&
    (row.outcome === "admitted" || row.outcome === "succeeded")).reverse();
  assert.deepEqual(successfulUse.map(row => [row.outcome, row.grant_id, row.version_id]), [
    ["admitted", assignmentId, enrolled.body.active_version_id],
    ["succeeded", assignmentId, enrolled.body.active_version_id],
  ]);
  assert.ok(audit.some(row => row.request_id === proofRequest.request_id && row.outcome === "denied"));
  for (const material of [secret, proof, shortProof, signerToken, shortBrokerToken, brokerToken]) {
    assert.ok(!auditText.includes(material));
  }

  const denied = exercise();
  const deniedProof = await proofFor(signerToken, denied);
  const wrongSnapshotKey = await signStagingJwt(walletKey.key, decodeJwt(originalSnapshot), SNAPSHOT_TYPE);
  await writeFile(grantsFile, wrongSnapshotKey);
  assert.equal((await use(denied, deniedProof)).status, 503);

  now += 1_000;
  const futureSnapshot = await issuer.snapshot();
  now -= 1_000;
  await writeFile(grantsFile, futureSnapshot);
  assert.equal((await use(denied, deniedProof)).status, 503);
  await writeFile(grantsFile, originalSnapshot);
  now += 25_000;
  assert.equal((await use(denied, deniedProof)).status, 503);

  await publishGrantSnapshot(grantsFile, issuer);
  const recentActive = await readFile(grantsFile);
  now += 1_000;
  issuer.revoke();
  await publishGrantSnapshot(grantsFile, issuer);
  assert.equal((await use(denied, deniedProof)).status, 403);
  assert.deepEqual(useEvidence.at(-1), { request_id: denied.request_id, custody_reads: 0, connector_calls: 0 });
  await closeHttpsServer(app.server);
  await writeFile(grantsFile, recentActive);
  await start();
  assert.equal((await use(denied, deniedProof)).status, 503);
  assert.deepEqual(custody.readAttempts, [enrollmentRead, enrollmentRead]);
  assert.equal(upstreamCalls, 2);

  const reopenedIssuer = openStagingIssuer(issuerPath, issuerConfig, issuerKey.key, clock);
  try {
    assert.throws(() => reopenedIssuer.issue(now + 300_000), { message: "Root grant is already issued" });
    await publishGrantSnapshot(grantsFile, reopenedIssuer);
    assert.equal((await use(denied, deniedProof)).status, 403);
  } finally {
    reopenedIssuer.close();
  }
});

test("Phase 2 metadata connector refuses redirects, oversized JSON and unexpected repository state", async () => {
  const results = [
    new Response(null, { status: 302, headers: { Location: "https://elsewhere.invalid" } }),
    Response.json({ ...repository, id: 1 }),
    Response.json({ ...repository, archived: true }),
    Response.json({ ...repository, private: false }),
    Response.json({ ...repository, padding: "x".repeat(32768) }),
    new Response(JSON.stringify(repository), { headers: { "Content-Type": "text/plain" } }),
  ];
  for (const result of results) {
    const connector = createGitHubRepositoryConnector(async () => result);
    await assert.rejects(connector.read("fixture-token"), { status: 502 });
  }
});

test("Phase 2 Key Vault signs a digest with the pinned key version and rejects an unexpected key", async () => {
  const keyId = "https://openpass-qa-fixture.vault.azure.net/keys/issuer/" + "1".repeat(32);
  const input = Buffer.from("compact.header-and-payload");
  const signature = Buffer.alloc(64, 7);
  let returnedKey = keyId;
  const key = createKeyVaultSigningKey(keyId, "fixture-key", randomUUID(), {
    credential: { async getToken(scope) {
      assert.equal(scope, "https://vault.azure.net/.default");
      return { token: "fixture-identity-token", expiresOnTimestamp: Date.now() + 30000 };
    } },
    async fetcher(url, options) {
      assert.equal(url, keyId + "/sign?api-version=2025-07-01");
      assert.equal(options?.method, "POST");
      assert.equal(options?.redirect, "manual");
      assert.equal(new Headers(options?.headers).get("Authorization"), "Bearer fixture-identity-token");
      assert.deepEqual(JSON.parse(String(options?.body)), {
        alg: "ES256", value: createHash("sha256").update(input).digest("base64url"),
      });
      return Response.json({ kid: returnedKey, value: signature.toString("base64url") });
    },
  });
  assert.deepEqual(await key.sign(input), signature);
  returnedKey = keyId.slice(0, -1) + "2";
  await assert.rejects(key.sign(input), { message: "Signing service unavailable" });
});

test("a pre-Phase 2 connector database keeps its original synthetic operation", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-legacy-binding-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, "legacy.db");
  const destination = "https://synthetic.invalid/v1/status";
  const legacy = new DatabaseSync(path);
  legacy.exec("CREATE TABLE connector_binding (singleton INTEGER PRIMARY KEY CHECK(singleton=1), destination TEXT NOT NULL) STRICT");
  legacy.prepare("INSERT INTO connector_binding(singleton,destination) VALUES (1,?)").run(destination);
  legacy.close();
  openStore(path, Date.now, destination).close();
  assert.throws(() => openStore(path, Date.now, destination, STAGING_OPERATION), {
    message: "Connector binding differs from the stored operation",
  });
});

test("private staging services require mTLS for snapshots and the exact signer HTTP request", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-phase2-tls-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const tls = await createOidcTls();
  const caFile = join(directory, "server-trust.pem");
  const clientCertFile = join(directory, "client.pem");
  const clientKeyFile = join(directory, "client-key.pem");
  await Promise.all([
    writeFile(caFile, tls.cert),
    promisify(execFile)("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
      "-days", "1", "-subj", "/CN=openpass-broker-fixture",
      "-addext", "extendedKeyUsage=clientAuth", "-keyout", clientKeyFile, "-out", clientCertFile,
    ], { timeout: 10_000 }),
  ]);
  async function start(server: HttpsServer) {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => closeHttpsServer(server));
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    return "https://127.0.0.1:" + address.port;
  }
  let snapshots = 0;
  const issuer = await start(createHttpsServer({
    ...tls, ca: await readFile(clientCertFile), requestCert: true, rejectUnauthorized: true,
  }, issuerSnapshotHandler(async () => {
    snapshots += 1;
    return "snapshot-fixture";
  })));
  const issuerFetch = trustedLoopbackFetch(tls.cert, [issuer]);
  await assert.rejects(issuerFetch(issuer + "/v1/grant-snapshot"));
  assert.equal(snapshots, 0);
  const read = createSnapshotFeedReader({ origin: issuer, caFile, clientCertFile, clientKeyFile });
  assert.equal(await read(AbortSignal.timeout(1000)), "snapshot-fixture");
  assert.equal(snapshots, 1);

  let proofs = 0;
  const signer = await start(createHttpsServer(tls, walletProofHandler(async token => {
    assert.equal(token, "fixture-workload-token");
    proofs += 1;
    return "fixture-proof";
  })));
  const signerFetch = trustedLoopbackFetch(tls.cert, [signer]);
  const body = { request_id: randomUUID(), item_id: "fixture-item", grant_id: "fixture-grant", operation: STAGING_OPERATION };
  async function post(value: unknown, authorization?: string) {
    const json = asJson(value);
    const response = await signerFetch(signer + "/v1/wallet/proofs", {
      ...json, method: "POST", headers: { ...json.headers, ...authorization && { Authorization: authorization } },
    });
    return { status: response.status, body: await response.json() };
  }
  assert.equal((await post(body)).status, 401);
  assert.equal((await post({ ...body, allow: true }, "Bearer fixture-workload-token")).status, 400);
  assert.equal(proofs, 0);
  assert.deepEqual(await post(body, "Bearer fixture-workload-token"), { status: 200, body: { proof: "fixture-proof" } });
  assert.equal(proofs, 1);
});

test("Phase 3 pilot and Phase 2 QA workload, snapshot and wallet audiences are isolated", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-pilot-trust-"));
  const clock = () => 1_800_000_000_000;
  const github = await githubFixture(clock);
  const operator = await createIdentityFixture(clock);
  const issuerKey = fixtureSigningKey("pilot-issuer");
  const walletKey = fixtureSigningKey("pilot-wallet");
  const subject = pilotClaims.sub;
  const pins = { ...github.pins, subject };
  const legacyPilotSubject = github.pins.subject.replace(STAGING_ENVIRONMENT, PILOT_TRUST.environment);
  const useVerifier = createGitHubWorkloadVerifier(pins, PILOT_TRUST.brokerAudience, clock, github.jwks, PILOT_TRUST);
  const qaVerifier = createGitHubWorkloadVerifier(github.pins, BROKER_AUDIENCE, clock, github.jwks);
  const useToken = await github.sign(PILOT_TRUST.brokerAudience, pilotClaims);
  assert.equal(await useVerifier(useToken), clock() + 300_000);
  await assert.rejects(qaVerifier(useToken));
  await assert.rejects(useVerifier(await github.sign(BROKER_AUDIENCE)));
  for (const wrong of [
    { environment: STAGING_ENVIRONMENT }, { workflow_ref: "other" }, { workflow_sha: "c".repeat(40) },
    { sha: "c".repeat(40) }, { sub: github.pins.subject }, { runner_environment: "github-hosted" },
    { repository_id: "1464967780" }, { repository: "opensoft/other" }, { repository_owner_id: "123" },
    { repository_visibility: "public" }, { repository_visibility: "internal" }, { repository_visibility: undefined },
    { actor_id: "123" }, { run_attempt: "2" },
  ]) {
    const token = await github.sign(PILOT_TRUST.brokerAudience, { ...pilotClaims, ...wrong });
    await assert.rejects(useVerifier(token));
  }

  const { tenantId, holderRef, walletRef, compositionId } = operator.ids;
  const itemId = randomUUID();
  const grantId = randomUUID();
  const binding = { tenantId, holderRef, walletRef, compositionId, itemId, grantId, issuedBy: "pilot-fixture" };
  const issuer = openStagingIssuer(join(directory, "issuer.db"), binding, issuerKey.key, clock, PILOT_TRUST);
  t.after(() => issuer.close());
  issuer.issue(clock() + 600_000);

  const db = openStore(join(directory, "broker.db"), clock, STAGING_DESTINATION, STAGING_OPERATION);
  t.after(() => db.close());
  t.after(() => rm(directory, { recursive: true, force: true }));
  const ids = { ...operator.ids, grantIssuer: PILOT_TRUST.grantIssuer, grantJwks: issuerKey.jwks,
    operatorJwks: operator.operatorJwks, workloadJwks: { keys: [] }, walletJwks: walletKey.jwks,
    brokerAudience: PILOT_TRUST.brokerAudience, environment: PILOT_TRUST.environment };
  const tls = await createOidcTls();
  const certPath = join(directory, "ca.pem");
  const keyPath = join(directory, "client-key.pem");
  const configPath = join(directory, "pilot.json");
  await Promise.all([writeFile(certPath, tls.cert), writeFile(keyPath, tls.key)]);
  const { operation: _operation, ...enrollment } = ids;
  const config = {
    operatorOrigin: "https://127.0.0.1:8047",
    tlsCertFile: certPath, tlsKeyFile: keyPath, enrollmentSecretName: "dedicated-pilot-secret",
    identity: { ...enrollment, workloadSubject: subject, workloadIssuer: GITHUB_WORKLOAD_ISSUER },
    oidc: { issuer: ids.operatorIssuer, clientId: ids.operatorAudience,
      authorizationEndpoint: ids.operatorIssuer + "/authorize", tokenEndpoint: ids.operatorIssuer + "/token" },
    keyVault: { vaultUrl: "https://openpass-pilot-test.vault.azure.net", readerClientId: randomUUID(), writerClientId: randomUUID() },
    upstreamOrigin: "https://api.github.com",
    pilot: { workflowSha: pins.workflowSha, executionSha: pins.executionSha, snapshotFeed: {
      origin: "https://10.192.0.10:8443", caFile: certPath, clientCertFile: certPath, clientKeyFile: keyPath,
    } },
  };
  const dbPath = join(directory, "configured-broker.db");
  await writeFile(configPath, JSON.stringify(config));
  let privateRepository = false;
  const options = loadRuntimeOptions(configPath, dbPath, {
    stagingUpstreamFetch: async () => Response.json({ ...repository, private: privateRepository }),
  });
  assert.equal(options.connector?.destination, STAGING_DESTINATION);
  assert.equal(await options.connector.read("fixture-token"), "ready");
  privateRepository = true;
  await assert.rejects(options.connector.read("fixture-token"), { status: 502 });
  assert.equal(typeof options.identityForStore, "function");
  assert.throws(() => loadRuntimeOptions(configPath, ":memory:"));
  for (const invalid of [
    { ...config, staging: config.pilot },
    { ...config, grantsFile: join(directory, "legacy-snapshot.json") },
    { ...config, enrollmentSecretName: undefined },
    { ...config, pilot: { ...config.pilot, snapshotFeed: undefined } },
    { ...config, pilot: { ...config.pilot, snapshotFeed: { ...config.pilot.snapshotFeed, origin: "https://public.example" } } },
    { ...config, identity: { ...config.identity, workloadSubject: github.pins.subject } },
    { ...config, identity: { ...config.identity, workloadSubject: legacyPilotSubject } },
    { ...config, identity: { ...config.identity, workloadSubject: subject.replace("@638385", "@123") } },
    { ...config, identity: { ...config.identity, workloadSubject: subject.replace("@1234567890", "") } },
    { ...config, identity: { ...config.identity, environment: STAGING_ENVIRONMENT } },
  ]) {
    await writeFile(configPath, JSON.stringify(invalid));
    assert.throws(() => loadRuntimeOptions(configPath, dbPath));
  }

  const resolver = signedSnapshotResolver(db, ids, () => issuer.snapshot(), clock, PILOT_TRUST);
  const qaResolver = signedSnapshotResolver(db, ids, () => issuer.snapshot(), clock);
  const grant = await resolver(grantId, AbortSignal.timeout(2000));
  assert.ok(grant && typeof grant !== "string");
  assert.equal(decodeJwt(grant.assertion).environment, PILOT_TRUST.environment);
  assert.equal(decodeJwt(grant.assertion).aud, PILOT_TRUST.brokerAudience);
  await assert.rejects(qaResolver(grantId, AbortSignal.timeout(2000)));

  const walletVerifier = createGitHubWorkloadVerifier(pins, PILOT_TRUST.signerAudience, clock, github.jwks, PILOT_TRUST);
  const signer = createStagingWalletSigner(pins, async () => ({ ...binding, assignmentId: grantId }),
    walletKey.key, clock, walletVerifier, PILOT_TRUST);
  const request = { request_id: randomUUID(), item_id: itemId, grant_id: grantId, operation: STAGING_OPERATION };
  const signerToken = await github.sign(PILOT_TRUST.signerAudience, pilotClaims);
  const proof = decodeJwt(await signer(signerToken, request));
  assert.equal(proof.aud, PILOT_TRUST.brokerAudience);
  assert.equal(proof.request_id, request.request_id);
  await assert.rejects(signer(useToken, request));
  const publicSignerToken = await github.sign(PILOT_TRUST.signerAudience, { ...pilotClaims, repository_visibility: "public" });
  await assert.rejects(signer(publicSignerToken, request));
  assert.equal(walletKey.calls(), 1, "A denied workflow must not call the wallet signing key");

  issuer.revoke();
  assert.equal(await resolver(grantId, AbortSignal.timeout(2000)), null);
});

test("Phase 3 retires an expired fixture without resetting the issuer or the broker watermark", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-pilot-expiry-"));
  const cleanup: Array<() => void> = [];
  t.after(async () => {
    for (const close of cleanup.reverse()) close();
    await rm(directory, { recursive: true, force: true });
  });
  let now = 1_800_000_000_000;
  const clock = () => now;
  const operator = await createIdentityFixture(clock);
  const { tenantId, holderRef, walletRef, compositionId } = operator.ids;
  function fixture(label: string) {
    const key = fixtureSigningKey(label);
    const binding = { tenantId, holderRef, walletRef, compositionId, issuedBy: "fixture-operator",
      itemId: randomUUID(), grantId: randomUUID() };
    const issuerPath = join(directory, label + "-issuer.db");
    const brokerPath = join(directory, label + "-broker.db");
    const issuer = openStagingIssuer(issuerPath, binding, key.key, clock, PILOT_TRUST);
    cleanup.push(() => issuer.close());
    const store = openStore(brokerPath, clock, STAGING_DESTINATION, STAGING_OPERATION);
    cleanup.push(() => store.close());
    const ids = { ...operator.ids, operatorJwks: operator.operatorJwks, workloadJwks: operator.workloadJwks,
      walletJwks: operator.walletJwks, grantJwks: key.jwks, grantIssuer: PILOT_TRUST.grantIssuer,
      brokerAudience: PILOT_TRUST.brokerAudience, environment: PILOT_TRUST.environment };
    function verify(feed = issuer) {
      const resolve = signedSnapshotResolver(store, ids, () => feed.snapshot(), clock, PILOT_TRUST);
      return createIdentityVerifier(ids, resolve, clock, { operation: STAGING_OPERATION })
        .verifyGrant(binding.grantId, binding.itemId, STAGING_DESTINATION);
    }
    return { binding, key, issuer, issuerPath, brokerPath, store, verify };
  }

  const first = fixture("initial");
  first.issuer.issue(now + 60_000);
  assert.equal((await first.verify()).sourceRevision, 1);
  now += 60_000;
  await assert.rejects(first.verify(), { reason: "grant_invalid" });
  assert.throws(() => first.issuer.issue(now + 60_000), /already issued/);
  const different = { ...first.binding, itemId: randomUUID(), grantId: randomUUID() };
  assert.throws(() => openStagingIssuer(first.issuerPath, different, first.key.key, clock, PILOT_TRUST),
    /different enrollment/);

  // A second revision-1 feed under the old key cannot replace the earlier grant.
  const conflicting = openStagingIssuer(join(directory, "conflicting.db"), different, first.key.key, clock, PILOT_TRUST);
  cleanup.push(() => conflicting.close());
  conflicting.issue(now + 60_000);
  await assert.rejects(first.verify(conflicting), { reason: "grant_source_unavailable" });
  first.issuer.revoke();
  await assert.rejects(first.verify(), { reason: "grant_invalid" });
  const watermark = "SELECT revision, digest FROM phase2_grant_watermark WHERE singleton=1";
  const retired = first.store.prepare(watermark).get();
  assert.deepEqual({ ...retired }, { revision: 2, digest: "" });
  await assert.rejects(first.verify(conflicting), { reason: "grant_source_unavailable" });

  const next = fixture("replacement");
  next.issuer.issue(now + 60_000);
  assert.equal((await next.verify()).issuerGrantId, next.binding.grantId);
  await assert.rejects(next.verify(first.issuer), { reason: "grant_source_unavailable" });
  await assert.rejects(first.verify(next.issuer), { reason: "grant_source_unavailable" });
  assert.equal((await next.verify()).sourceRevision, 1);
  const original = new DatabaseSync(first.brokerPath, { readOnly: true });
  try { assert.deepEqual(original.prepare(watermark).get(), retired); } finally { original.close(); }
  for (const account of [first, next]) {
    assert.equal(account.store.prepare("SELECT count(*) AS n FROM uses").get()?.n, 0);
  }
});

test("Phase 3 Metadata recovery drains an in-flight read and replays the stop before resuming", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-pilot-recovery-"));
  const servers: HttpsServer[] = [];
  let issuer: ReturnType<typeof openStagingIssuer> | undefined;
  t.after(async () => {
    await Promise.all(servers.filter(server => server.listening).map(closeHttpsServer));
    issuer?.close();
    await rm(directory, { recursive: true, force: true });
  });

  const clock = () => now;
  let now = Math.floor(Date.now() / 1000) * 1000;
  const [operator, github, tls, port] = await Promise.all([
    createIdentityFixture(clock), githubFixture(clock), createOidcTls(), reservePort(),
  ]);
  const origin = "https://127.0.0.1:" + port;
  const issuerKey = fixtureSigningKey("pilot-recovery-issuer");
  const walletKey = fixtureSigningKey("pilot-recovery-wallet");
  const { tenantId, holderRef, compositionId, walletRef } = operator.ids;
  const pins = { ...github.pins, subject: pilotClaims.sub };
  const ids = { ...operator.ids, operatorJwks: operator.operatorJwks, workloadJwks: { keys: [] },
    workloadIssuer: GITHUB_WORKLOAD_ISSUER, workloadSubject: pins.subject,
    environment: PILOT_TRUST.environment, brokerAudience: PILOT_TRUST.brokerAudience,
    grantIssuer: PILOT_TRUST.grantIssuer, grantJwks: issuerKey.jwks, walletJwks: walletKey.jwks };
  const workloadVerifier = createGitHubWorkloadVerifier(pins, PILOT_TRUST.brokerAudience, clock, github.jwks, PILOT_TRUST);
  const signerVerifier = createGitHubWorkloadVerifier(pins, PILOT_TRUST.signerAudience, clock, github.jwks, PILOT_TRUST);
  const custody = createCustodyFixture();
  const vaultUrl = "https://openpass-pilot-recovery.vault.azure.net";
  const vaultClients = pilotVaultClients(vaultUrl, custody);
  const providerVersions: string[] = [];
  const vault = createKeyVaultCustody({ vaultUrl, readerClientId: randomUUID(), writerClientId: randomUUID() }, {
    reader: {
      getSecret(name, options) {
        assert.ok(options?.version);
        providerVersions.push(options.version);
        return vaultClients.reader.getSecret(name, options);
      },
    },
    writer: vaultClients.writer,
  });
  const initial = "initial-" + randomUUID(), replacement = "replacement-" + randomUUID();
  const validTokens = new Set([initial, replacement]);
  const upstreamCalls: string[] = [];
  let pendingRead: { started: () => void; release: Promise<void> } | undefined;
  const connector = createGitHubRepositoryConnector(async (target, options) => {
    assert.equal(target, STAGING_DESTINATION);
    assert.equal(options?.method, "GET");
    assert.equal(options?.redirect, "manual");
    const bearer = new Headers(options?.headers).get("Authorization")?.slice(7);
    assert.ok(bearer);
    upstreamCalls.push(bearer);
    const held = pendingRead;
    pendingRead = undefined;
    if (held) {
      held.started();
      await held.release;
    }
    return validTokens.has(bearer) ? Response.json({ ...repository, private: false }) : new Response(null, { status: 401 });
  }, PILOT_TRUST);

  const client = trustedLoopbackFetch(tls.cert, [origin]);
  async function start(dbPath: string, workloadOpen = true) {
    const app = createOpenPass({
      dbPath, operatorOrigin: origin, tls, clock, custody: vault, connector,
      enrollmentSecretName: "pilot-recovery-fixture",
      identityForStore: db => createIdentityVerifier(ids, signedSnapshotResolver(db, ids, async () => {
        assert.ok(issuer);
        return issuer.snapshot();
      }, clock, PILOT_TRUST), clock, { operation: STAGING_OPERATION, stagingWorkload: workloadVerifier }),
    });
    assert.ok(app.server instanceof HttpsServer);
    // Model the pilot's closed workload route at the fixture boundary during maintenance.
    const broker = app.server.listeners("request")[0] as RequestListener | undefined;
    assert.equal(app.server.listenerCount("request"), 1);
    assert.ok(broker);
    app.server.removeListener("request", broker);
    app.server.on("request", (request, response) => {
      if (!workloadOpen && request.url === "/v1/agent/uses") {
        response.writeHead(503, { "Content-Type": "application/json" }).end('{"code":"fixture_route_closed"}');
        return;
      }
      broker.call(app.server, request, response);
    });
    servers.push(app.server);
    app.server.listen(port, "127.0.0.1");
    await once(app.server, "listening");
    const nonce = randomUUID();
    const session = await app.openOperatorSession(await operator.signOperator({ nonce }), nonce);
    return {
      server: app.server, allowQualificationProbe: () => { workloadOpen = true; },
      headers: { Cookie: session.cookie, Origin: origin, "X-CSRF-Token": session.csrfToken },
    };
  }

  async function post(path: string, body: unknown, headers: Record<string, string>) {
    const json = asJson(body);
    const response = await client(origin + path, {
      ...json, method: "POST", headers: { ...json.headers, ...headers }, signal: AbortSignal.timeout(8000),
    });
    return { status: response.status, data: await response.json() as Record<string, unknown> };
  }

  function versionAt(database: string, itemId: string) {
    const db = new DatabaseSync(database, { readOnly: true });
    try {
      return db.prepare(`SELECT i.version,v.backend_version FROM items i
        JOIN versions v ON v.tenant=i.tenant AND v.item_id=i.id AND v.id=i.version
        WHERE i.tenant=? AND i.id=?`).get(tenantId, itemId);
    } finally { db.close(); }
  }

  const dbPath = join(directory, "pilot.db");
  const app = await start(dbPath);
  const enrolled = await post("/v1/operator/items", { label: "Pilot fixture", secret: initial }, app.headers);
  assert.equal(enrolled.status, 201);
  const itemId = String(enrolled.data.item_id);
  const itemPath = "/v1/operator/items/" + itemId;
  const originalVersion = versionAt(dbPath, itemId);
  assert.equal(originalVersion?.version, enrolled.data.active_version_id);
  const binding = { tenantId, holderRef, walletRef, compositionId, itemId };
  const grantId = "issuer-" + randomUUID();
  issuer = openStagingIssuer(join(directory, "issuer.db"), { ...binding, grantId, issuedBy: "fixture-operator" },
    issuerKey.key, clock, PILOT_TRUST);
  issuer.issue(now + 300_000);
  const assigned = await post(itemPath + "/grants", { issuer_grant_reference: grantId }, app.headers);
  assert.equal(assigned.status, 201);
  const assignmentId = String(assigned.data.grant_id);
  const revokePath = itemPath + "/grants/" + assignmentId + "/revoke";
  const signer = createStagingWalletSigner(pins, async () => ({ ...binding, assignmentId }),
    walletKey.key, clock, signerVerifier, PILOT_TRUST);
  const workloadToken = await github.sign(PILOT_TRUST.brokerAudience, pilotClaims);
  const signerToken = await github.sign(PILOT_TRUST.signerAudience, pilotClaims);
  const use = async (requestId = randomUUID(), token = workloadToken) => {
    const body = { request_id: requestId, item_id: itemId, grant_id: assignmentId, operation: STAGING_OPERATION };
    return post("/v1/agent/uses", body, { Authorization: "Bearer " + token,
      "X-OpenPass-Wallet-Proof": await signer(signerToken, body) });
  };
  const beforeDenied = [upstreamCalls.length, providerVersions.length];
  const publicWorkload = await github.sign(PILOT_TRUST.brokerAudience, { ...pilotClaims, repository_visibility: "public" });
  assert.equal((await use(randomUUID(), publicWorkload)).status, 401);
  assert.deepEqual([upstreamCalls.length, providerVersions.length], beforeDenied);
  assert.equal((await use()).status, 200);
  assert.equal(upstreamCalls.at(-1), initial);
  assert.equal(providerVersions.at(-1), originalVersion?.backend_version);

  const rotated = await post(itemPath + "/rotations",
    { expected_version_id: enrolled.data.active_version_id, secret: replacement }, app.headers);
  assert.equal(rotated.status, 200);
  const currentVersion = versionAt(dbPath, itemId);
  assert.equal(currentVersion?.version, rotated.data.active_version_id);
  assert.notEqual(currentVersion?.backend_version, originalVersion?.backend_version);
  assert.equal((await use()).status, 200);
  assert.equal(upstreamCalls.at(-1), replacement);
  assert.equal(providerVersions.at(-1), currentVersion?.backend_version);
  validTokens.delete(initial);
  await assert.rejects(connector.read(initial), { status: 502 });

  const saved = join(directory, "backup.db");
  const source = new DatabaseSync(dbPath, { readOnly: true });
  try { await backup(source, saved); } finally { source.close(); }
  const hashFile = async (path: string) => createHash("sha256").update(await readFile(path)).digest("hex");
  const digest = await hashFile(saved);
  const snapshot = new DatabaseSync(saved, { readOnly: true });
  let lastBackupSequence;
  try {
    assert.deepEqual(snapshot.prepare("PRAGMA integrity_check").all().map(row => row.integrity_check), ["ok"]);
    assert.deepEqual(snapshot.prepare("PRAGMA foreign_key_check").all(), []);
    lastBackupSequence = Number(snapshot.prepare("SELECT max(seq) AS seq FROM audit").get()?.seq);
    assert.ok(lastBackupSequence > 0);
  } finally { snapshot.close(); }

  const inFlightId = randomUUID();
  const reachedUpstream = Promise.withResolvers<void>();
  const releaseUpstream = Promise.withResolvers<void>();
  pendingRead = { started: reachedUpstream.resolve, release: releaseUpstream.promise };
  const inFlight = use(inFlightId);
  try {
    await Promise.race([reachedUpstream.promise, inFlight.then(() => assert.fail("Read finished before the stop drill"))]);
    now += 1000;
    assert.equal((await post(revokePath, {}, app.headers)).status, 200);
    assert.equal((await post(itemPath + "/disable", {}, app.headers)).status, 200);
    const counts = [custody.readAttempts.length, upstreamCalls.length];
    assert.equal((await use()).status, 403);
    assert.deepEqual([custody.readAttempts.length, upstreamCalls.length], counts);
  } finally {
    releaseUpstream.resolve();
    await inFlight;
  }
  assert.deepEqual(await inFlight, { status: 200, data: { request_id: inFlightId, status: "ready" } });
  const journal = new DatabaseSync(dbPath, { readOnly: true });
  let replay;
  try {
    const outcomes = journal.prepare("SELECT outcome FROM audit WHERE request_id=? ORDER BY seq").all(inFlightId);
    assert.deepEqual(outcomes.map(row => row.outcome), ["admitted", "succeeded"]);
    replay = journal.prepare(`SELECT action,item_id,grant_id FROM audit
      WHERE tenant=? AND seq>? AND action IN ('revoke','disable') AND outcome='succeeded'
      ORDER BY seq`).all(tenantId, lastBackupSequence);
  } finally { journal.close(); }
  assert.deepEqual(replay.map(row => [row.action, row.item_id, row.grant_id]), [
    ["revoke", itemId, assignmentId], ["disable", itemId, null],
  ]);
  await closeHttpsServer(app.server);

  const restorePath = join(directory, "restored.db");
  await copyFile(saved, restorePath);
  assert.equal(await hashFile(restorePath), digest);
  assert.deepEqual(versionAt(restorePath, itemId), currentVersion);
  const restored = await start(restorePath, false);
  const beforeReplay = [custody.readAttempts.length, upstreamCalls.length];
  assert.deepEqual(await use(), { status: 503, data: { code: "fixture_route_closed" } });
  assert.deepEqual([custody.readAttempts.length, upstreamCalls.length], beforeReplay);
  for (const row of replay) {
    const path = row.action === "revoke"
      ? "/v1/operator/items/" + row.item_id + "/grants/" + row.grant_id + "/revoke"
      : "/v1/operator/items/" + row.item_id + "/disable";
    assert.equal((await post(path, {}, restored.headers)).status, 200);
  }

  const baseline = { path: saved, sha256: digest };
  async function seal(path: string, name: string) {
    const copy = join(directory, name + ".sqlite");
    const db = new DatabaseSync(path, { readOnly: true });
    try { await backup(db, copy); } finally { db.close(); }
    return { path: copy, sha256: await hashFile(copy) };
  }
  const stopped = await seal(dbPath, "stopped");
  const replayed = await seal(restorePath, "replayed");
  const receipt = verifyPilotReplay(baseline, stopped, replayed);
  assert.deepEqual(receipt, { status: "stop-replayed", checkpoint: lastBackupSequence, revocations: 1, disables: 1 });
  const cli = join(import.meta.dirname, "../../scripts/verify-phase3-replay.ts");
  const args = [baseline, stopped, replayed].flatMap(sealed => [sealed.path, sealed.sha256]);
  const result = await promisify(execFile)(process.execPath, ["--disable-warning=ExperimentalWarning", cli, ...args]);
  assert.deepEqual(JSON.parse(result.stdout), receipt);
  assert.equal(result.stderr, "");
  assert.throws(() => verifyPilotReplay({ ...baseline, sha256: "0".repeat(64) }, stopped, replayed), /snapshot-seal/);
  assert.throws(() => verifyPilotReplay(baseline, stopped, baseline), /stop-state/);
  await assert.rejects(promisify(execFile)(process.execPath, ["--disable-warning=ExperimentalWarning", cli,
    ...args.slice(0, 4), baseline.path, baseline.sha256]), {
    code: 1, stdout: "", stderr: "Could not verify the protected pilot stop and replay. Keep admissions closed.\n",
  });
  assert.throws(() => verifyPilotReplay(baseline, stopped, stopped), /late-admission|independent-replay/);
  async function altered(sql: string, source = replayed) {
    const path = join(directory, randomUUID() + ".sqlite");
    await copyFile(source.path, path);
    const db = new DatabaseSync(path);
    try { db.exec(sql); } finally { db.close(); }
    return { path, sha256: await hashFile(path) };
  }
  const missed = await altered("UPDATE grants SET state='active'");
  assert.throws(() => verifyPilotReplay(baseline, stopped, missed), /stop-state/);
  const wrong = await altered("UPDATE versions SET backend_version=lower(hex(randomblob(16))) WHERE state='active'");
  assert.throws(() => verifyPilotReplay(baseline, stopped, wrong), /custody-changed/);
  const skipped = await altered("DROP TRIGGER audit_no_delete; DELETE FROM audit WHERE action='disable'");
  assert.throws(() => verifyPilotReplay(baseline, stopped, skipped), /stop-events/);
  const stale = await altered("UPDATE phase2_grant_watermark SET observed_at=0");
  assert.throws(() => verifyPilotReplay(baseline, stopped, stale), /issuer-changed/);
  const copied = await altered("DROP TRIGGER audit_no_update; UPDATE audit SET actor='other' WHERE action IN ('revoke','disable')");
  assert.throws(() => verifyPilotReplay(baseline, stopped, copied), /independent-replay/);
  const unresolved = await altered("UPDATE uses SET state='unknown'");
  assert.throws(() => verifyPilotReplay(baseline, stopped, unresolved), /unresolved-use/);
  const wrongUse = await altered("UPDATE uses SET state='failed'");
  assert.throws(() => verifyPilotReplay(baseline, stopped, wrongUse), /use-journal/);
  // Both the use and its two journal entries agree. Only the original assignment
  // and the sequence of successful version activations establish authority.
  const lastRead = "(SELECT request_id FROM audit WHERE action='use' AND outcome='admitted' ORDER BY seq DESC LIMIT 1)";
  const retiredVersion = "(SELECT id FROM versions WHERE state='retired' LIMIT 1)";
  const misattributed = await altered(`
    DROP TRIGGER audit_no_update;
    UPDATE uses SET actor='different-holder' WHERE request_id=${lastRead};
    UPDATE audit SET actor='different-holder' WHERE request_id=${lastRead};
  `, stopped);
  const retiredRead = await altered(`
    DROP TRIGGER audit_no_update;
    UPDATE uses SET version=${retiredVersion} WHERE request_id=${lastRead};
    UPDATE audit SET version_id=${retiredVersion} WHERE request_id=${lastRead};
  `, stopped);
  assert.throws(() => verifyPilotReplay(baseline, retiredRead, replayed), /admission-version/);
  assert.throws(() => verifyPilotReplay(baseline, misattributed, replayed), /admission-holder/);
  const expiredRead = await altered(`
    DROP TRIGGER audit_no_update;
    UPDATE audit SET occurred_at=(SELECT expires_at FROM grants)
      WHERE request_id=${lastRead} AND outcome='admitted';
  `, stopped);
  assert.throws(() => verifyPilotReplay(baseline, expiredRead, replayed), /admission-expiry/);
  const missingRotation = await altered(`
    DROP TRIGGER audit_no_update;
    UPDATE audit SET outcome='failed' WHERE action='rotate' AND outcome='succeeded';
  `);
  assert.throws(() => verifyPilotReplay(baseline, stopped, missingRotation), /admission-version|activation-history/);
  const notAssigned = await altered(`
    DROP TRIGGER audit_no_update;
    UPDATE audit SET outcome='failed' WHERE action='assign' AND outcome='succeeded';
  `);
  assert.throws(() => verifyPilotReplay(baseline, stopped, notAssigned), /admission-without-assignment/);
  const lostPrefix = await altered("DROP TRIGGER audit_no_update; UPDATE audit SET event_id='other' WHERE seq=1");
  assert.throws(() => verifyPilotReplay(baseline, stopped, lostPrefix), /audit-prefix/);
  for (const file of [baseline, stopped, replayed]) assert.equal(await hashFile(file.path), file.sha256);

  assert.ok(decodeJwt(await issuer.snapshot()).active, "Upstream grant is still present during local replay verification");
  restored.allowQualificationProbe();
  const counts = [custody.readAttempts.length, upstreamCalls.length];
  assert.equal((await use()).status, 403);
  assert.deepEqual([custody.readAttempts.length, upstreamCalls.length], counts);
  await closeHttpsServer(restored.server);
  await assert.rejects(use());
  assert.deepEqual([custody.readAttempts.length, upstreamCalls.length], counts);

  issuer.revoke();
  assert.equal(decodeJwt(await issuer.snapshot()).active, null);
  // The operator path can observe the revoked feed while workload ingress stays closed.
  const closed = await start(restorePath, false);
  const retiredAssignment = await post(itemPath + "/grants", { issuer_grant_reference: grantId }, closed.headers);
  assert.equal(retiredAssignment.status, 403);
  assert.deepEqual(await use(), { status: 503, data: { code: "fixture_route_closed" } });
  assert.deepEqual([custody.readAttempts.length, upstreamCalls.length], counts);
  await closeHttpsServer(closed.server);
  const retiredDb = new DatabaseSync(restorePath, { readOnly: true });
  try {
    const feed = retiredDb.prepare("SELECT revision,digest FROM phase2_grant_watermark WHERE singleton=1").get();
    assert.deepEqual({ ...feed }, { revision: 2, digest: "" });
    const latest = retiredDb.prepare("SELECT action,outcome,detail FROM audit ORDER BY seq DESC LIMIT 1").get();
    assert.deepEqual({ ...latest }, { action: "assign", outcome: "denied", detail: "grant_invalid" });
    assert.deepEqual(retiredDb.prepare("SELECT state FROM grants").all().map(row => row.state), ["revoked"]);
    assert.deepEqual(retiredDb.prepare("SELECT state FROM items").all().map(row => row.state), ["disabled"]);
  } finally { retiredDb.close(); }
  validTokens.delete(replacement);
  await assert.rejects(connector.read(replacement), { status: 502 });
});
