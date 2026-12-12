import assert from "node:assert/strict";
import { lookupVersion } from "../../src/human-vault/wallet-lookup.ts";

// An enrolled adapter advertises the supported lookup contract but cannot reach its provider.
export function unreachableWallet(origin) {
  const calls = [];
  let observed = 0;
  return {
    adapter: {
      capabilities: [lookupVersion],
      enrolled: () => true,
      async request(_actor, query) {
        calls.push({ operation: query.operation, origin: query.origin, fields: new Set(Object.keys(query)) });
        throw new Error("Disposable wallet is offline");
      },
      async use() {
        calls.push({ operation: "use" });
        throw new Error("Unexpected wallet handoff");
      },
    },
    async verifyLookup(page) {
      await page.locator("#wallet-passkey-indicator").getByText("OpenWallet unavailable", { exact: true }).waitFor();
      assert.ok(calls.length > observed, "Expected a fresh lookup for the selected item");
      for (const call of calls.slice(observed)) {
        assert.deepEqual(call, {
          operation: "lookup", origin, fields: new Set(["correlationId", "operation", "origin", "version"]),
        });
      }
      observed = calls.length;
    },
  };
}
