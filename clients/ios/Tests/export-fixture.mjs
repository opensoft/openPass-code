import { createIPhoneAutoFillCopy } from "../../../src/human-vault/web/crypto.mjs";

const expires = process.argv[3] ? Number(process.argv[3]) : undefined;
const clock = Date.now;
if (expires !== undefined) {
  const remaining = expires - clock();
  if (!Number.isSafeInteger(expires) || remaining <= 0 || remaining > 600_000) {
    throw new Error("Expected a near-term expiry in milliseconds for a disposable fixture");
  }
  // Set the fixture's authenticated issue time without changing either OS clock.
  Date.now = () => expires - 3_600_000;
}
try {
  const fixture = await createIPhoneAutoFillCopy("synthetic-transfer-passphrase", {
    origin: new URL(process.argv[2] ?? "https://bücher.example:8443").origin,
    username: "demo@example.test",
    password: "synthetic-login-password",
  });
  process.stdout.write(JSON.stringify(fixture));
} finally {
  Date.now = clock;
}
