import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { test } from "node:test";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { activate } from "./browser-accessibility.mjs";
import { createIdentityFixture } from "./identity.ts";
import { reservePort } from "./oidc.ts";
import { unreachableWallet } from "./unreachable-wallet.mjs";
import { createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "./oidc-issuer.ts";

export function testVaultRecovery(name, options, run) {
  testWithWalletUnavailable(name, "https://desktop.example", options, run);
}

export function testWithWalletUnavailable(name, origin, options, run) {
  for (const enrolled of [false, true]) {
    const mode = enrolled ? "with an enrolled wallet offline" : "without openWallet";
    test(name + " " + mode, options, t => {
      const offline = enrolled ? unreachableWallet(origin) : undefined;
      return run(t, {
        adapter: offline?.adapter,
        website: origin + "/login",
        async verifyLookup(page) {
          if (offline) {
            await offline.verifyLookup(page);
          } else {
            const section = page.locator("#wallet-passkey");
            const summary = section.locator("summary");
            await activate(page, summary);
            await section.getByText("OpenWallet handoff is unavailable.", { exact: true }).waitFor();
            assert.equal(await page.locator("#wallet-passkey-indicator").textContent(), "");
            await activate(page, summary);
          }
          for (const action of ["use", "confirm", "link", "form"]) {
            assert.equal(await page.locator("#wallet-passkey-" + action).evaluate(button => button.hidden), true);
          }
        },
      });
    });
  }
}

export function desktopFixturePin(tls) {
  const spki = new X509Certificate(tls.cert).publicKey.export({ format: "der", type: "spki" });
  return createHash("sha256").update(spki).digest("base64");
}

export async function createVaultTestHost(tenant, outage, { family, organization } = {}) {
  const [port, tls, keys] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
  const openVault = path => createVaultServer({
    origin, tls, dbPath: path, oidc: issuer, jwks: keys.operatorJwks,
    walletLookup: outage.adapter,
    accounts: [{ subject: keys.ids.operatorSubject, tenant, family, organization }],
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
  });
  const fixturePin = desktopFixturePin(tls);
  return { origin, port, issuer, fixturePin, openVault };
}

export async function createDesktopVaultFixture(tenant, outage, memberships) {
  const { openVault, ...host } = await createVaultTestHost(tenant, outage, memberships);
  return { ...host, vault: openVault(":memory:") };
}
