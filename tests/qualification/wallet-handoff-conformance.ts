import assert from "node:assert/strict";
import { walletPreview } from "../../src/human-vault/wallet-passkeys.ts";
import type { WalletPreview } from "../../src/human-vault/wallet-passkeys.ts";
import { parseWalletReference, walletPreviewVersion } from "../../src/human-vault/web/wallet-reference.mjs";
import { readPinnedWalletArtifact } from "./wallet-conformance-artifact.ts";

type ReferenceVector = { id: string; reference: unknown; consumerAccepts: boolean };
type OutcomeVector = {
  id: string;
  operation: Parameters<WalletPreview>[0]["operation"];
  providerResult: unknown;
  expected: string;
  disconnected?: boolean;
};

const [schemaPath, schemaDigest, fixturePath, fixtureDigest, ...extra] = process.argv.slice(2);
assert.ok(schemaPath && schemaDigest && fixturePath && fixtureDigest && extra.length === 0,
  "Usage: node tests/qualification/wallet-handoff-conformance.ts <schema-file> <sha256:schema> <fixture-file> <sha256:fixture>");

const schema = readPinnedWalletArtifact(schemaPath, schemaDigest) as {
  additionalProperties: boolean;
  required: string[];
  properties: { provider: { const: string }; version: { const: string } };
};
assert.equal(schema.additionalProperties, false, "Wallet reference schema must exclude additional fields");
assert.deepEqual(new Set(schema.required), new Set(["provider", "version", "credentialRef", "origin"]),
  "Unsupported wallet reference fields");
assert.equal(schema.properties.provider.const, "openWallet", "Unsupported wallet provider");
assert.equal(schema.properties.version.const, walletPreviewVersion, "Unsupported wallet reference version");

const fixture = readPinnedWalletArtifact(fixturePath, fixtureDigest) as {
  fixtureVersion: number;
  referenceVersion: string;
  referenceVectors: ReferenceVector[];
  outcomeVectors: OutcomeVector[];
};
assert.equal(fixture.fixtureVersion, 1, "Unsupported wallet fixture format");
assert.equal(fixture.referenceVersion, schema.properties.version.const, "Fixture version differs from the reference schema");
assert.ok(fixture.referenceVectors.some(vector => vector.consumerAccepts)
  && fixture.referenceVectors.some(vector => !vector.consumerAccepts), "Expected allowed and denied reference vectors");
assert.ok(fixture.outcomeVectors.some(vector => vector.disconnected)
  && fixture.outcomeVectors.some(vector => vector.operation === "link" && vector.expected === "approved")
  && fixture.outcomeVectors.some(vector => vector.operation === "use" && vector.expected === "handed-off"),
  "Expected successful link and use vectors and a disconnected provider case");

const ids = [...fixture.referenceVectors, ...fixture.outcomeVectors].map(vector => vector.id);
assert.ok(ids.every(id => typeof id === "string" && id.length > 0) && new Set(ids).size === ids.length,
  "Invalid or duplicate vector ID");
const approved = fixture.referenceVectors.find(vector => vector.consumerAccepts);
const reference = parseWalletReference(approved?.reference);
assert.ok(reference, "Expected a valid reference for the outcome tests");
for (const vector of fixture.referenceVectors) {
  assert.deepEqual(parseWalletReference(vector.reference), vector.consumerAccepts ? vector.reference : null, vector.id);
}

const actor = { issuer: "https://issuer.example.test", tenant: "fixture", subject: "fixture-user" };
await Promise.all(fixture.outcomeVectors.map(async vector => {
  assert.ok(vector.operation === "link" || vector.operation === "use", vector.id);
  const requests: Parameters<WalletPreview>[0][] = [];
  const adapter: WalletPreview | undefined = vector.disconnected ? undefined : async request => {
    requests.push(request);
    // Exercise the consumer boundary with the original, untrusted fixture value.
    return vector.providerResult as Awaited<ReturnType<WalletPreview>>;
  };
  assert.equal(await walletPreview(adapter, vector.operation, actor, reference), vector.expected, vector.id);
  assert.deepEqual(requests, vector.disconnected ? [] : [{ operation: vector.operation, actor, reference }], vector.id);
}));
console.log(`Wallet schema and fixture digests verified. Passed ${fixture.referenceVectors.length} reference and ${fixture.outcomeVectors.length} outcome vectors.`);
