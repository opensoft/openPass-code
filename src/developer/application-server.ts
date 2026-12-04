import { randomUUID } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { createServer } from "node:https";
import type { ServerOptions } from "node:https";
import { sendJson, sendProblem } from "../api/http.ts";
import { Problem } from "../api/problems.ts";
import { applicationSecretPath, loopbackOrigin, secretAddress } from "./application-api.ts";
import type { applicationPolicy } from "./application-policy.ts";

type AccessAudit = { requestId: string; status: number; application?: string };

function requestAddress(request: IncomingMessage, host: string) {
  const length = request.headers["content-length"];
  if (request.method !== "GET" || request.headers.host !== host || request.headersDistinct.origin ||
      request.headers["transfer-encoding"] || (length !== undefined && length !== "0")) {
    throw new Problem(400);
  }
  try {
    return secretAddress(request.url ?? "", applicationSecretPath);
  } catch {
    throw new Problem(400);
  }
}

export function createApplicationServer(options: {
  origin: string;
  tls: ServerOptions;
  environment: string;
  secrets: ReadonlyMap<string, string>;
  loadPolicy: () => ReturnType<typeof applicationPolicy>;
  audit: (event: AccessAudit) => void;
}) {
  const { origin, tls, environment, secrets, loadPolicy, audit } = options;
  const { host } = loopbackOrigin(origin);

  return createServer({ ...tls, requestTimeout: 5000, headersTimeout: 5000 }, (request, response) => {
    const requestId = randomUUID();
    let application: string | undefined;
    let failure: Problem | undefined;
    let value: string | undefined;
    try {
      const target = requestAddress(request, host);
      const caller = loadPolicy()(request.headersDistinct.authorization);
      application = caller.id;
      if (!caller.active) throw new Problem(401);
      if (target.environment !== environment || !caller.aliases.has(target.alias)) throw new Problem(403);
      value = secrets.get(target.alias);
      if (value === undefined) throw new Problem(403);
    } catch (error) {
      failure = error instanceof Problem ? error : new Problem(503);
    }

    try {
      audit({ requestId, status: failure?.status ?? 200, ...(application && { application }) });
    } catch {
      failure = new Problem(503);
    }
    response.setHeader("X-Request-Id", requestId);
    if (failure) return sendProblem(response, failure, requestId);
    return sendJson(response, 200, { value });
  });
}
