
import assert from "node:assert/strict";
import { test } from "node:test";

const moduleUrl = (asset: string) => new URL("../../src/human-vault/web/" + asset, import.meta.url).href;

test("password generation keeps length and selected character classes within bounds", async () => {
  const { generatePassword } = await import(moduleUrl("password-generator.mjs"));
  for (const length of [8, 24, 128]) {
    for (const symbols of [false, true]) {
      const value = generatePassword(length, symbols);
      assert.equal(value.length, length);
      assert.ok(/[a-z]/.test(value) && /[A-Z]/.test(value) && /[0-9]/.test(value));
      assert.equal(/[^a-zA-Z0-9]/.test(value), symbols);
    }
  }
  for (const value of [7, 129, 8.5, "24", NaN]) {
    assert.throws(() => generatePassword(value), RangeError);
  }
});

test("saved logins match only an exact HTTPS origin with no embedded credentials", async () => {
  const { matchesLoginOrigin } = await import(moduleUrl("checkout-client.mjs"));
  const origin = "https://example.test";
  assert.equal(matchesLoginOrigin("https://EXAMPLE.test:443/login", origin), true);
  for (const website of [
    "https://example.test:444/login", "https://sub.example.test", "https://example.test.fake.test",
    "https://someone@example.test", "http://example.test", "example.test", "",
  ]) {
    assert.equal(matchesLoginOrigin(website, origin), false, website);
  }
});
