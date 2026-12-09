import { createHash, X509Certificate } from "node:crypto";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "./identity.ts";
import { reservePort } from "./oidc.ts";
import { createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "./oidc-issuer.ts";

export async function createDesktopVaultFixture(tenant) {
  const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
  const vault = createVaultServer({
    origin, tls, dbPath: ":memory:", oidc: issuer, jwks: keys.operatorJwks,
    accounts: [{ subject: keys.ids.operatorSubject, tenant }],
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
  });
  const spki = new X509Certificate(tls.cert).publicKey.export({ format: "der", type: "spki" });
  const fixturePin = createHash("sha256").update(spki).digest("base64");
  return { origin, port, issuer, vault, fixturePin };
}
