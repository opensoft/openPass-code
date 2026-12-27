import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import { directoryConnectors } from "../../src/human-vault/directory-config.ts";
import type { VaultAccount } from "../../src/human-vault/recovery-scope.ts";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "./identity.ts";
import { reservePort } from "./oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "./oidc-issuer.ts";

export async function familyBenefitFixture(t: TestContext, accounts: (workIssuer: string) => VaultAccount[],
  clock: () => number) {
  const [port, tls, personalKeys, workKeys] = await Promise.all([
    reservePort(), createOidcTls(), createIdentityFixture(clock), createIdentityFixture(clock),
  ]);
  const origin = "https://127.0.0.1:" + port;
  const primary = await startOidcIssuer(tls, origin + "/auth/callback", personalKeys);
  const work = await startOidcIssuer(tls, origin + "/auth/callback/work", workKeys);
  const temp = await mkdtemp(join(tmpdir(), "openpass-family-benefit-"));
  const dbPath = join(temp, "vault.sqlite");
  const tokenFile = join(temp, "directory-token");
  let vault: ReturnType<typeof createVaultServer> | undefined;
  t.after(async () => {
    try {
      if (vault?.listening) await closeHttpsServer(vault);
      await Promise.all([primary.close(), work.close()]);
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
  const token = randomBytes(32).toString("base64url");
  await writeFile(tokenFile, token, { mode: 0o600 });
  const https = trustedLoopbackFetch(tls.cert, [origin, primary.issuer, work.issuer]);
  vault = createVaultServer({
    origin, tls, dbPath, clock, oidc: primary, jwks: personalKeys.operatorJwks, oidcFetch: https,
    providers: [{ ...work, id: "work", label: "Work SSO", algorithm: "ES256", jwks: workKeys.operatorJwks }],
    directories: directoryConnectors([{ id: "work", tenant: "company", organization: "company", groups: [], tokenFile }]),
    accounts: accounts(work.issuer),
  });
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");
  const request = (path: string, headers?: Record<string, string>, method = "GET", body?: object) =>
    https(new URL(path, origin), { redirect: "manual", headers, method, body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(5000) });

  async function signIn(sub: string, provider: typeof primary, expected = 303) {
    provider.setClaims({ sub });
    const start = await request("/auth/login/" + (provider === work ? "work" : "primary"));
    assert.equal(start.status, 303);
    const auth = await request(start.headers.get("Location")!);
    const response = await request(auth.headers.get("Location")!, { Cookie: start.headers.getSetCookie()[0]!.split(";")[0]! });
    assert.equal(response.status, expected);
    const Cookie = response.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))?.split(";")[0];
    if (expected !== 303) {
      assert.equal(Cookie, undefined);
      return;
    }
    assert.ok(Cookie);
    const { csrf } = await (await request("/v1/session", { Cookie })).json() as { csrf: string };
    return async <T = unknown>(path: string, status: number, method = "GET", body?: object, csrfToken = csrf): Promise<T> => {
      const response = await request(path, { Cookie, Origin: origin, "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        method, body);
      assert.equal(response.status, status, sub + " " + method + " " + path);
      return await response.json() as T;
    };
  }

  async function reconcile(externalId: string, revision: number, active: boolean) {
    const response = await request("/v1/directory/work/user",
      { Authorization: "Bearer " + token, "Content-Type": "application/json" }, "PUT",
      { externalId, revision, active, groups: [] });
    assert.equal(response.status, 200);
    await response.json();
  }

  return { primary, work, dbPath, request, signIn, reconcile };
}
