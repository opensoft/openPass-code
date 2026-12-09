import { createIPhoneAutoFillCopy } from "../../../src/human-vault/web/crypto.mjs";

const fixture = await createIPhoneAutoFillCopy("synthetic-transfer-passphrase", {
  origin: new URL(process.argv[2] ?? "https://bücher.example:8443").origin,
  username: "demo@example.test",
  password: "synthetic-login-password",
});
process.stdout.write(JSON.stringify(fixture));
