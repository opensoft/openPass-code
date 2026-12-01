
import assert from "node:assert/strict";
import { test } from "node:test";

type Setup = { setupKey: string; algorithm: string; digits: string; period: string };
type Step = { code: string; startsAt: number; expiresAt: number };

const { createTotp, validateTotpSetup } = await import(new URL("../../src/human-vault/web/totp.mjs", import.meta.url).href) as {
  createTotp: (setup: Setup) => Promise<(timeMs: number) => Promise<Step>>;
  validateTotpSetup: (setup: Setup) => void;
};

// RFC 6238 Appendix B uses the ASCII sequence 1234567890 repeated to each digest's key length.
const sha1 = { setupKey: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algorithm: "SHA-1", digits: "8", period: "30" };
const sha256 = { ...sha1, setupKey: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", algorithm: "SHA-256" };
const sha512 = { ...sha1, setupKey: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA", algorithm: "SHA-512" };

test("TOTP matches all RFC 6238 vectors, including times after 2038", async () => {
  const generators = await Promise.all([sha1, sha256, sha512].map(setup => createTotp(setup)));
  const vectors = [
    { seconds: 59, codes: ["94287082", "46119246", "90693936"] },
    { seconds: 1111111109, codes: ["07081804", "68084774", "25091201"] },
    { seconds: 1111111111, codes: ["14050471", "67062674", "99943326"] },
    { seconds: 1234567890, codes: ["89005924", "91819424", "93441116"] },
    { seconds: 2000000000, codes: ["69279037", "90698825", "38618901"] },
    { seconds: 20000000000, codes: ["65353130", "77737706", "47863826"] },
  ];
  for (const { seconds, codes } of vectors) {
    const steps = await Promise.all(generators.map(generate => generate(seconds * 1000)));
    assert.deepEqual(steps.map(step => step.code), codes);
  }
});

test("TOTP uses the selected interval and digit count at a rollover", async () => {
  const generate = await createTotp({ ...sha1, digits: "6" });
  assert.deepEqual(await generate(59_999), { code: "287082", startsAt: 30_000, expiresAt: 60_000 });
  assert.deepEqual(await generate(60_000), { code: "359152", startsAt: 60_000, expiresAt: 90_000 });
  const shorter = await createTotp({ ...sha1, digits: "6", period: "15" });
  assert.deepEqual(await shorter(15_000), { code: "287082", startsAt: 15_000, expiresAt: 30_000 });
  await assert.rejects(shorter(-1), /Invalid time/);
  await assert.rejects(shorter(0.1), /Invalid time/);
});

test("TOTP accepts canonical grouped or padded Base32 and rejects malformed setups", async () => {
  const padded = sha256.setupKey + "====";
  const grouped = padded.toLowerCase().match(/.{1,4}/g)!.join(" - ");
  const generate = await createTotp({ ...sha256, setupKey: grouped });
  assert.equal((await generate(59_000)).code, "46119246");

  const invalid = [
    { setupKey: "invalid0" },
    { setupKey: "A".repeat(15) },
    { setupKey: "A".repeat(17) },
    { setupKey: "A".repeat(257) },
    { setupKey: sha256.setupKey + "=" },
    { setupKey: sha256.setupKey.slice(0, -1) + "B" },
    { setupKey: "ſ" + sha1.setupKey.slice(1) },
    { algorithm: "SHA-384" },
    { digits: "7" },
    { period: "0" },
    { period: "301" },
    { period: "3e1" },
  ];
  for (const change of invalid) {
    const setup = { ...sha1, ...change };
    assert.throws(() => validateTotpSetup(setup), /Invalid one-time code setup/);
    await assert.rejects(createTotp(setup), /Invalid one-time code setup/);
  }
});
