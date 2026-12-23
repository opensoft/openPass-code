// Instrumentation APK only. All replies are synthetic, including the OIDC result.
if (location.origin !== "https://vault.invalid") throw Error("Unexpected fixture origin");
const jsonReply = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { "Content-Type": "application/json" },
});
const vaultId = "1e7c7155-d4dc-4a69-9f1e-12d222ad79d5";
// The fixture generates its own disposable encrypted item inside the test WebView.
async function sample() {
  const { createKey, enrollVaultRotation, sealLogin } = await import("/assets/crypto.mjs");
  const phrase = crypto.randomUUID();
  const { key, ...wrapped } = await createKey(vaultId, phrase);
  const rotation = await enrollVaultRotation(key, vaultId);
  const id = crypto.randomUUID();
  const envelope = await sealLogin(key, vaultId, id, 1, {
    title: "Synthetic example", username: "phone-test", website: "https://example.invalid",
    password: crypto.randomUUID(),
  });
  window.fillFixture = () => {
    document.getElementById("passphrase").value = phrase;
  };
  return {
    vault: { id: vaultId, key: { ...wrapped, rotation: { ...rotation, generation: 1 } } },
    items: [{ id, version: 1, envelope }],
  };
}
let generated;
window.fetch = async (path, options) => {
  if (path === "/auth/android/redeem") {
    sessionStorage.attempts = String(Number(sessionStorage.attempts ?? 0) + 1);
    if (window.holdReturn) await new Promise(resolve => { window.finishReturn = resolve; });
    const { code, verifier } = JSON.parse(options.body);
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const challenge = btoa(String.fromCharCode(...new Uint8Array(bytes)))
      .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    if (options.method !== "POST" || code !== "r".repeat(43) ||
        challenge !== window.expectedChallenge || sessionStorage.returned) return jsonReply({}, 401);
    sessionStorage.returned = "yes";
    return jsonReply({});
  }
  if (!sessionStorage.returned) return jsonReply({}, 401);
  if (path === "/v1/session") return jsonReply({
    csrf: "synthetic", expires: Date.now() + 300000, trustedDevices: true,
    account: { subject: "phone-test", username: "Jordan Lee", tenant: "synthetic" },
  });
  if (path === "/v1/travel") return jsonReply({ generation: 0, vaultId, restricted: false });
  if (path === "/v1/vault-directory") return jsonReply({ businesses: [], shared: [] });
  if (path === "/v1/recovery-requests") return jsonReply({ approvals: [] });
  if (path === "/v1/vault") {
    generated ??= sample();
    return jsonReply((await generated).vault);
  }
  if (path === "/v1/vault/" + vaultId + "/items") return jsonReply((await generated).items);
  if (path === "/v1/vault/" + vaultId + "/collections") return jsonReply(null);
  if (path === "/v1/trusted-devices/account_list") return jsonReply({ scope: "a".repeat(43), devices: [] });
  if (path === "/v1/trusted-devices/list") {
    window.enumerated = true;
    return jsonReply({ scope: "s".repeat(43), devices: [] });
  }
  if (path === "/v1/sign-out") {
    sessionStorage.removeItem("returned");
    return jsonReply({});
  }
  return jsonReply({}, 403);
};
