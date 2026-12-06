import assert from "node:assert/strict";
import test from "node:test";
import { createWalletLookup, lookupVersion } from "../../src/human-vault/wallet-lookup.ts";
import type { WalletLookup } from "../../src/human-vault/wallet-lookup.ts";

const actor = { issuer: "https://id.example.test", tenant: "tenant", subject: "user" };
const origin = "https://login.example.test";

test("passkey lookup verifies enrolment, correlation, validity and write scope", async () => {
  let now = 5000;
  let enrolled = false;
  let response: "valid" | "expired" | "long" | "uncorrelated" | "overbroad" = "valid";
  let calls = 0;
  const provider: WalletLookup = {
    capabilities: [lookupVersion],
    enrolled: () => enrolled,
    async request(_, request) {
      calls++;
      const expiresAt = response === "expired" ? now : now + (response === "long" ? 60_001 : 60_000);
      return { version: request.version, status: "available", expiresAt,
        correlationId: response === "uncorrelated" ? "other" : request.correlationId,
        ...(response === "overbroad" && { identifier: "private-to-the-adapter" }) };
    },
    async use() { return "unavailable"; },
  };
  const lookup = createWalletLookup(provider, () => now);
  const scope = ["session", "vault", "item", 1, null, origin];
  const permit = lookup.permit(scope, "approved binding");
  assert.equal(lookup.permitted(scope, "approved binding", permit.until, permit.proof), true);
  assert.equal(lookup.permitted(["different session", ...scope.slice(1)], "approved binding", permit.until, permit.proof), false);
  assert.equal(lookup.permitted([...scope.slice(0, 2), "another item", ...scope.slice(3)], "approved binding", permit.until, permit.proof), false);
  assert.equal(lookup.permitted(scope, "substituted binding", permit.until, permit.proof), false);
  const session = {};
  const check = () => lookup.request(session, actor, { origin, operation: "lookup" });
  assert.equal((await check()).status, "unavailable");
  assert.equal(calls, 0);
  enrolled = true;
  assert.equal((await check()).status, "available");
  for (const mode of ["expired", "long", "uncorrelated", "overbroad"] as const) {
    response = mode;
    assert.equal((await check()).status, "unavailable");
  }
  now = permit.until;
  assert.equal(lookup.permitted(scope, "approved binding", permit.until, permit.proof), false);
});
