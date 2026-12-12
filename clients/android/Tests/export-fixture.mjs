import { createAndroidAutoFillCopy } from "../../../src/human-vault/web/crypto.mjs";

const issuedAt = Number(process.argv[2]);
if (!Number.isSafeInteger(issuedAt) || issuedAt <= 0) throw new Error("Supply a synthetic issue time in milliseconds.");
Date.now = () => issuedAt;

const copy = await createAndroidAutoFillCopy("café-only-synthetic-transfer", {
  packageName: "one.opensoft.openpass.fixture",
  signerSha256: "31".repeat(32),
  revision: 2,
  username: "android-qa@example.test",
  password: "synthetic-transfer-password",
});
process.stdout.write(JSON.stringify(copy));
