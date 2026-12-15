import { once, EventEmitter } from "node:events";
import { createServer } from "node:https";
import type { ServerResponse } from "node:http";
import { createFixtureTls } from "./tls.ts";

const listenHost = "127.0.0.1";
const statusPath = "/v1/status";

export type StatusMode = "valid" | "redirect" | "echo" | "timeout" | "malformed" | "oversized" | "hold";
type ServiceStatus = "ready" | "degraded";
type Attempt = {
  method: string | undefined;
  fixedPath: boolean;
  authenticated: boolean;
  headerNames: readonly string[];
};

function sendJson(response: ServerResponse, statusCode: number, payload: object) {
  response.writeHead(statusCode, { "content-type": "application/json" });
  response.end(JSON.stringify(payload));
}

export async function startStatusUpstream(options: {
  tokens?: readonly string[];
  status?: ServiceStatus;
  mode?: StatusMode;
} = {}) {
  const tls = await createFixtureTls("status");
  const authorizationValues = new Set(options.tokens?.map(token => `Bearer ${token}`));
  const attempts: Attempt[] = [];
  const events = new EventEmitter();
  const held = new Set<ServerResponse>();
  let mode = options.mode ?? "valid";
  let status = options.status ?? "ready";

  const server = createServer(tls, (request, response) => {
    const authorization = request.headers.authorization;
    const authenticated = authorization !== undefined && authorizationValues.has(authorization);
    const fixedPath = request.url === statusPath;
    const attempt: Attempt = {
      method: request.method,
      fixedPath,
      authenticated,
      headerNames: Object.keys(request.headers).sort(),
    };
    attempts.push(attempt);
    events.emit("attempt", attempt);

    if (!fixedPath || request.method !== "GET") {
      response.writeHead(404).end();
      return;
    }
    if (!authenticated) {
      response.writeHead(401).end();
      return;
    }

    switch (mode) {
      case "valid":
        sendJson(response, 200, { status });
        return;
      case "redirect":
        response.writeHead(302, { location: "/redirect-target" }).end();
        return;
      case "echo":
        sendJson(response, 200, { status: authorization.slice("Bearer ".length) });
        return;
      case "timeout":
        return;
      case "malformed":
        response.writeHead(200, { "content-type": "application/json" }).end("{");
        return;
      case "oversized":
        sendJson(response, 200, { status: "x".repeat(64 * 1024) });
        return;
      case "hold":
        held.add(response);
        response.once("close", () => held.delete(response));
    }
  });

  server.listen(0, listenHost);
  await once(server, "listening");
  const address = server.address();
  if (address === null || typeof address === "string") {
    server.close();
    throw new Error("The synthetic status service has no TCP address");
  }
  const origin = `https://${listenHost}:${address.port}`;

  return {
    origin,
    destination: `${origin}${statusPath}`,
    ca: tls.cert,
    attempts: attempts as readonly Attempt[],
    allowToken(token: string) {
      authorizationValues.add(`Bearer ${token}`);
    },
    setMode(next: StatusMode) {
      mode = next;
    },
    setStatus(next: ServiceStatus) {
      status = next;
    },
    async waitForAttempt(): Promise<Attempt> {
      const [attempt] = await once(events, "attempt");
      return attempt;
    },
    releaseHeld() {
      for (const response of held) sendJson(response, 200, { status });
      held.clear();
    },
    close(): Promise<void> {
      return new Promise(resolve => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
    },
  };
}
