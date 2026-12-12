import assert from "node:assert/strict";
import { test } from "node:test";
import { walletPreviewVersion } from "../../src/human-vault/web/wallet-reference.mjs";
import { verifyWalletReferenceSchema } from "./wallet-conformance-artifact.ts";

const properties = {
  provider: { const: "openWallet" },
  version: { const: walletPreviewVersion },
  credentialRef: { type: "string" },
  origin: { type: "string" },
};
const schema = {
  type: "object",
  additionalProperties: false,
  required: Object.keys(properties),
  properties,
};

test("wallet qualification accepts the closed reference profile regardless of ordering and documentation", () => {
  const required = [...schema.required].reverse();
  verifyWalletReferenceSchema({ ...schema, required, title: "Reference", patternProperties: {} });
  assert.deepEqual(required, ["origin", "credentialRef", "version", "provider"]);
});

test("wallet qualification rejects optional identity fields and pattern-defined fields", () => {
  const optional = { ...properties, accountName: { type: "string" } };
  assert.throws(() => verifyWalletReferenceSchema({ ...schema, properties: optional }), /declared wallet/);
  assert.throws(() => verifyWalletReferenceSchema({ ...schema, patternProperties: { "^account": {} } }), /by pattern/);
  assert.throws(() => verifyWalletReferenceSchema({ ...schema, additionalProperties: true }), /additional fields/);
});

test("wallet qualification requires exactly four declared and required properties on an object", () => {
  const { provider, version, credentialRef } = properties;
  const missing = { provider, version, credentialRef };
  assert.throws(() => verifyWalletReferenceSchema({ ...schema, type: "array" }), /object schema/);
  assert.throws(() => verifyWalletReferenceSchema({ ...schema, properties: missing }), /declared wallet/);
  for (const required of [Object.keys(missing), [...schema.required, "origin"], [...Object.keys(missing), "version"]]) {
    assert.throws(() => verifyWalletReferenceSchema({ ...schema, required }), /required wallet/);
  }
});

test("wallet qualification checks provider, version and the two string fields", () => {
  const reject = (overrides: Record<string, unknown>, reason: RegExp) =>
    assert.throws(() => verifyWalletReferenceSchema({ ...schema, properties: { ...properties, ...overrides } }), reason);
  reject({ provider: { const: "other" } }, /wallet provider/);
  reject({ version: { const: "unknown" } }, /reference version/);
  reject({ origin: { type: "object" } }, /string credential/);
  reject({ credentialRef: true }, /string credential/);
});
