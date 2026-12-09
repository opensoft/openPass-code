import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createWalletLookup, lookupVersion } from "../../src/human-vault/wallet-lookup.ts";
import type { WalletLookup } from "../../src/human-vault/wallet-lookup.ts";

type Query = Parameters<WalletLookup["request"]>[1];
type LookupInput = Omit<Query, "version" | "correlationId">;
type Vector = {
  id: string;
  now: number;
  request: LookupInput & { version: string; correlationId: string };
  response: Record<string, unknown>;
  expectedStatus: string;
  consumerRejectsResponse?: boolean;
};

const actor = { issuer: "https://issuer.example.test", tenant: "fixture", subject: "fixture-user" };

async function replay(vector: Vector) {
  const { version, correlationId, ...input } = vector.request;
  assert.ok(["lookup", "confirm", "link"].includes(input.operation), vector.id);
  assert.ok(Number.isSafeInteger(vector.now), vector.id);
  const requests: Query[] = [];
  const provider: WalletLookup = {
    capabilities: [version],
    enrolled: () => true,
    async request(_, request) {
      requests.push(request);
      const { response } = vector;
      return response.correlationId === correlationId ? { ...response, correlationId: request.correlationId } : response;
    },
    async use() { return "unavailable"; },
  };
  const lookup = createWalletLookup(provider, () => vector.now);
  const answer = await lookup.request({}, actor, input);
  assert.equal(answer.status, vector.expectedStatus, vector.id);
  if (version !== lookupVersion) {
    assert.equal(requests.length, 0, vector.id);
    assert.deepEqual(Object.keys(answer).sort(), ["correlationId", "status", "version"], vector.id);
    assert.equal(answer.version, lookupVersion, vector.id);
    return "unsupported";
  }
  assert.equal(requests.length, 1, vector.id);
  assert.deepEqual({ ...requests[0], correlationId }, vector.request, vector.id);
  const currentId = requests[0]!.correlationId;
  assert.deepEqual(answer, vector.consumerRejectsResponse
    ? { version: lookupVersion, correlationId: currentId, status: "unavailable" }
    : { ...vector.response, correlationId: currentId }, vector.id);
  return "response";
}

const [fixturePath, digest, ...extra] = process.argv.slice(2);
assert.ok(fixturePath && digest && extra.length === 0 && /^sha256:[a-f0-9]{64}$/.test(digest),
  "Usage: node tests/qualification/wallet-lookup-conformance.ts <fixture-file> <sha256:digest>");
const bytes = readFileSync(fixturePath);
assert.equal("sha256:" + createHash("sha256").update(bytes).digest("hex"), digest, "Wallet fixture digest mismatch");
const fixture = JSON.parse(bytes.toString("utf8")) as { fixtureVersion: number; capability: string; vectors: Vector[] };
assert.equal(fixture.fixtureVersion, 1, "Unsupported wallet fixture format");
assert.equal(fixture.capability, lookupVersion, "Unsupported wallet lookup capability");
assert.ok(Array.isArray(fixture.vectors) && fixture.vectors.length > 0, "Wallet fixture has no vectors");
const seen = new Set<string>();
const outcomes = new Set<string>();
for (const vector of fixture.vectors) {
  assert.ok(typeof vector.id === "string" && vector.id.length > 0 && !seen.has(vector.id), "Invalid or duplicate vector ID");
  seen.add(vector.id);
  outcomes.add(await replay(vector));
}
assert.deepEqual(outcomes, new Set(["response", "unsupported"]), "Wallet fixture must exercise supported and unsupported versions");
const standalone = await createWalletLookup(undefined, () => 0).request({}, actor, {
  operation: "lookup",
  origin: "https://login.example.test",
});
assert.equal(standalone.status, "unavailable");
console.log(`Wallet fixture digest verified. Passed ${seen.size} vectors and the no-provider check.`);
