import { createIPhoneAutoFillCopy } from "../../../src/human-vault/web/crypto.mjs";

const fixture = await createIPhoneAutoFillCopy("synthetic-transfer-passphrase", {
  origin: "https://login.example.test:8443", username: "demo@example.test", password: "synthetic-login-password",
});
process.stdout.write(JSON.stringify(fixture));
