import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { walletPreviewVersion } from "../../src/human-vault/web/wallet-reference.mjs";

export function readPinnedWalletArtifact(path: string, digest: string): unknown {
  assert.match(digest, /^sha256:[a-f0-9]{64}$/, "Expected a SHA-256 digest from the wallet release inventory");
  const bytes = readFileSync(path);
  assert.equal("sha256:" + createHash("sha256").update(bytes).digest("hex"), digest, "Wallet artifact digest mismatch");
  return JSON.parse(bytes.toString("utf8"));
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function verifyWalletReferenceSchema(schema: unknown) {
  assert.ok(record(schema) && schema.type === "object", "Expected a wallet reference object schema");
  assert.equal(schema.additionalProperties, false, "Wallet reference schema must exclude additional fields");

  // additionalProperties does not exclude optional properties or names covered by a pattern.
  const fields = ["credentialRef", "origin", "provider", "version"];
  assert.ok(Array.isArray(schema.required) && schema.required.every(key => typeof key === "string"),
    "Expected a list of required wallet reference fields");
  const hasExactFields = (keys: readonly string[]) =>
    keys.length === fields.length && fields.every(field => keys.includes(field));
  assert.ok(hasExactFields(schema.required), "Unsupported required wallet reference fields");
  const { properties, patternProperties } = schema;
  assert.ok(record(properties), "Expected wallet reference property definitions");
  assert.ok(hasExactFields(Object.keys(properties)), "Unsupported declared wallet reference fields");
  assert.ok(patternProperties === undefined || (record(patternProperties) && !Object.keys(patternProperties).length),
    "Wallet reference schema must not allow fields by pattern");

  assert.ok(record(properties.provider) && properties.provider.const === "openWallet", "Unsupported wallet provider");
  assert.ok(record(properties.version) && properties.version.const === walletPreviewVersion,
    "Unsupported wallet reference version");
  for (const field of [properties.credentialRef, properties.origin]) {
    assert.ok(record(field) && field.type === "string", "Expected a string credential reference and origin");
  }
}
