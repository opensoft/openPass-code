import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export function readPinnedWalletArtifact(path: string, digest: string): unknown {
  assert.match(digest, /^sha256:[a-f0-9]{64}$/, "Expected a SHA-256 digest from the wallet release inventory");
  const bytes = readFileSync(path);
  assert.equal("sha256:" + createHash("sha256").update(bytes).digest("hex"), digest, "Wallet artifact digest mismatch");
  return JSON.parse(bytes.toString("utf8"));
}
