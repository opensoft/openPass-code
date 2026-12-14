import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:https";
import { closeHttpsServer, createOidcTls, trustedLoopbackFetch } from "./oidc-issuer.ts";

const synthetic = () => randomBytes(24).toString("base64url");

// This relying service owns its credential state independently of all vault snapshots.
// Only the test operator can replace the set. The loopback endpoint only checks use.
export async function startIncidentService(t) {
  const tls = await createOidcTls();
  let active;
  const server = createServer(tls, (request, response) => {
    const value = request.headers["x-test-value"];
    const accepted = request.method === "POST" && active && (
      (request.url === "/password" && active.password === value) ||
      (request.url === "/api" && active.api === value) ||
      (request.url === "/recovery" && active.codes.delete(value))
    );
    response.writeHead(accepted ? 204 : 401).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => closeHttpsServer(server));
  const origin = "https://127.0.0.1:" + server.address().port;
  const send = trustedLoopbackFetch(tls.cert, [origin]);

  async function check(route, value, expected) {
    assert.ok(/^[A-Za-z0-9_-]{32}$/.test(value), "Unexpected synthetic field format");
    const response = await send(origin + route, {
      method: "POST", headers: { "x-test-value": value }, signal: AbortSignal.timeout(5000),
    });
    assert.equal(response.status, expected, "Unexpected relying service response for " + route);
  }

  return {
    issue() {
      active = { password: synthetic(), api: synthetic(), codes: new Set([synthetic(), synthetic()]) };
      return { password: active.password, api: active.api, codes: [...active.codes].join("\n") };
    },
    async verifyCurrent(values) {
      await check("/password", values.password, 204);
      await check("/api", values.api, 204);
      const codes = values.codes.split("\n");
      assert.equal(codes.length, 2);
      assert.ok(active.codes.has(codes[1]) && codes[0] !== codes[1], "Missing spare recovery code");
      await check("/recovery", codes[0], 204);
      await check("/recovery", codes[0], 401);
    },
    async verifyRetired(values) {
      await check("/password", values.password, 401);
      await check("/api", values.api, 401);
      // The spare was valid and unused before rotation, so rejection proves retirement.
      await check("/recovery", values.codes.split("\n")[1], 401);
    },
  };
}
