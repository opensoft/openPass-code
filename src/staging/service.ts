import { randomUUID } from "node:crypto";
import type { RequestListener } from "node:http";
import { createServer } from "node:https";
import type { ServerOptions } from "node:https";
import { isIP } from "node:net";
import { pathToFileURL } from "node:url";
import { baseHeaders, readObject, sendJson, sendProblem } from "../api/http.ts";
import { Problem } from "../api/problems.ts";
import { configuredPath, exact, readBounded, record, string } from "../config/protected-file.ts";
import { openStagingIssuer } from "./issuer.ts";
import { PILOT_TRUST, QA_TRUST } from "./profile.ts";
import { createKeyVaultSigningKey } from "./key-signing.ts";
import type { StagingSigningKey } from "./key-signing.ts";
import type { MetadataTrustProfile } from "./profile.ts";
import { SNAPSHOT_FEED_PATH, SNAPSHOT_MEDIA_TYPE } from "./snapshot-feed.ts";
import { createStagingWalletSigner } from "./wallet-signer.ts";

const proofPath = "/v1/wallet/proofs";

export function issuerSnapshotHandler(snapshot: () => Promise<string>): RequestListener {
  return async (request, response) => {
    try {
      if (request.method !== "GET" || request.url !== SNAPSHOT_FEED_PATH) throw new Problem(400);
      const token = await snapshot();
      baseHeaders(response);
      response.writeHead(200, { "Content-Type": SNAPSHOT_MEDIA_TYPE });
      response.end(token);
    } catch (error) {
      sendProblem(response, error, randomUUID());
    }
  };
}

export function walletProofHandler(sign: ReturnType<typeof createStagingWalletSigner>): RequestListener {
  return async (request, response) => {
    try {
      if (request.method !== "POST" || request.url !== proofPath) throw new Problem(400);
      const token = /^Bearer ([A-Za-z0-9._-]{1,8192})$/.exec(request.headers.authorization ?? "")?.[1];
      if (!token) throw new Problem(401);
      const body = await readObject(request, ["request_id", "item_id", "grant_id", "operation"], 2048);
      const proof = await sign(token, body).catch(() => { throw new Problem(403); });
      sendJson(response, 200, { proof });
    } catch (error) {
      sendProblem(response, error, randomUUID());
    }
  };
}

function protectedJson(path: unknown) {
  return record(JSON.parse(readBounded(configuredPath(path)).toString("utf8")));
}

function binding(config: Record<string, unknown>) {
  return {
    tenantId: string(config.tenantId), holderRef: string(config.holderRef),
    walletRef: string(config.walletRef), compositionId: string(config.compositionId), itemId: string(config.itemId),
  };
}

interface ServiceEndpoint {
  port: number;
  host: string;
  tls: ServerOptions;
}

async function runIssuer(
  settings: Record<string, unknown>, endpoint: ServiceEndpoint, trust: MetadataTrustProfile,
  key: StagingSigningKey, [command, value, extra]: string[],
) {
  exact(settings, ["dbFile", "grantBindingFile", "clientCaFile"]);
  const grant = protectedJson(settings.grantBindingFile);
  exact(grant, ["tenantId", "holderRef", "walletRef", "compositionId", "itemId", "grantId", "issuedBy"]);
  const issuer = openStagingIssuer(configuredPath(settings.dbFile), {
    ...binding(grant), grantId: string(grant.grantId), issuedBy: string(grant.issuedBy),
  }, key, Date.now, trust);
  try {
    if (command === "issue" && value !== undefined && extra === undefined) issuer.issue(Number(value));
    else if (command === "revoke" && value === undefined) issuer.revoke();
    else if (command === "serve" && value === undefined) {
      const server = createServer({ ...endpoint.tls, requestCert: true, rejectUnauthorized: true,
        ca: readBounded(configuredPath(settings.clientCaFile)) }, issuerSnapshotHandler(() => issuer.snapshot()));
      server.on("close", () => issuer.close());
      await start(server, endpoint.port, endpoint.host);
      return;
    } else throw new Error("Invalid issuer command");
  } catch (error) {
    issuer.close();
    throw error;
  }
  issuer.close();
}

async function runSigner(
  settings: Record<string, unknown>, endpoint: ServiceEndpoint, trust: MetadataTrustProfile, key: StagingSigningKey,
) {
  exact(settings, ["workloadPins", "assignmentBindingFile"]);
  const pins = record(settings.workloadPins);
  exact(pins, ["subject", "workflowSha", "executionSha"]);
  const file = configuredPath(settings.assignmentBindingFile);
  const sign = createStagingWalletSigner({
    subject: string(pins.subject), workflowSha: string(pins.workflowSha), executionSha: string(pins.executionSha),
  }, async () => {
    const assignment = protectedJson(file);
    exact(assignment, ["tenantId", "holderRef", "walletRef", "compositionId", "itemId", "assignmentId"]);
    return { ...binding(assignment), assignmentId: string(assignment.assignmentId) };
  }, key, Date.now, undefined, trust);
  await start(createServer(endpoint.tls, walletProofHandler(sign)), endpoint.port, endpoint.host);
}

async function main() {
  const pilotConfig = process.env.OPENPASS_PILOT_SERVICE_CONFIG;
  const qaConfig = process.env.OPENPASS_QA_SERVICE_CONFIG;
  if (pilotConfig !== undefined && qaConfig !== undefined) throw new Error("Select one service profile");
  const trust = pilotConfig === undefined ? QA_TRUST : PILOT_TRUST;
  const config = protectedJson(pilotConfig ?? qaConfig);
  const { keyId, keyKid, clientId, role, host, port, tlsCertFile, tlsKeyFile, ...settings } = config;
  const key = createKeyVaultSigningKey(string(keyId), string(keyKid), string(clientId));
  const args = process.argv.slice(2);
  const ip = string(host);
  if (isIP(ip) !== 4 || (!ip.startsWith("10.") && ip !== "127.0.0.1")
    || typeof port !== "number" || !Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error("A specific private listener is required");
  }
  const tls = {
    cert: readBounded(configuredPath(tlsCertFile)),
    key: readBounded(configuredPath(tlsKeyFile)),
    minVersion: "TLSv1.2" as const, requestTimeout: 10_000, headersTimeout: 5000, maxHeaderSize: 16_384,
  };
  const endpoint = { host: ip, port, tls };
  if (role === "issuer") return runIssuer(settings, endpoint, trust, key, args);
  if (role === "signer" && args.length === 1 && args[0] === "serve") return runSigner(settings, endpoint, trust, key);
  throw new Error("Invalid service role");
}

async function start(server: ReturnType<typeof createServer>, port: number, host: string) {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, resolve);
  });
  for (const signal of ["SIGINT", "SIGTERM"] as const) process.once(signal, () => server.close());
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch(() => {
    process.stderr.write("openPass metadata service failed to start or complete the command.\n");
    process.exitCode = 1;
  });
}
