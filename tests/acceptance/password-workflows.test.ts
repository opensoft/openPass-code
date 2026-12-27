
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

test("site password generation uses a verified maximum or the strong owner default", async () => {
  const { generatePasswordForSite } = await import(moduleUrl("password-generator.mjs"));
  const allowedCharacters = "abcdefghijklmnopABCDEFGHIJKLMNOP0123456789!?";
  const requiredGroups = ["abcdefghijklmnop", "ABCDEFGHIJKLMNOP", "0123456789", "!?"];
  for (const [rules, length] of [
    [{ maximumLength: 64 }, 64],
    [{}, 32],
    [{ minimumLength: 40 }, 40],
    [{ defaultLength: 48 }, 48],
  ] as const) {
    const value = generatePasswordForSite({ ...rules, allowedCharacters, requiredGroups });
    assert.equal(value.length, length);
    assert.match(value, /^[a-pA-P0-9!?]+$/);
    for (const group of requiredGroups) assert.ok([...value].some(char => group.includes(char)));
  }
});

test("site password generation refuses weak, ambiguous and contradictory rules", async () => {
  const { generatePasswordForSite } = await import(moduleUrl("password-generator.mjs"));
  for (const rules of [
    { maximumLength: 15 }, { maximumLength: 20, minimumLength: 21 },
    { maximumLength: 129 }, { defaultLength: 8 }, { minimumLength: 8 },
  ]) assert.throws(() => generatePasswordForSite(rules), RangeError);
  for (const rules of [
    { allowedCharacters: "abcdefghijklmnopq " },
    { allowedCharacters: "abcdefghijklmnopq\n" },
    { allowedCharacters: "abcdefghijklmnopqaa" },
    { allowedCharacters: "abcdefghijklmnopq", requiredGroups: ["X"] },
    { requiredGroups: "abc" },
  ]) assert.throws(() => generatePasswordForSite(rules), TypeError);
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
