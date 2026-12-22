// Instrumentation-only UI fixture. No native bridge, user session or external requests.
if (location.href !== "https://vault.invalid/approval.html" || "openPassDevice" in window) {
  throw new Error("Expected the offline approval WebView");
}
const state = window.approvalFixture = { approved: false, reads: 0, unexpected: 0 };
const scope = "s".repeat(43);
const phone = { id: crypto.randomUUID(), signing: "test-signing", agreement: "test-agreement", verifyOnly: true };
const other = { id: crypto.randomUUID(), label: "Other phone", eligible: true };
let pair;
let proven = false;
window.openPassDevice = {
  postMessage(message) {
    const { request, action, id } = JSON.parse(message);
    let value;
    if (action === "lookup" || action === "create") value = phone;
    else if (action === "verify" && pair && !proven && id === phone.id) {
      value = { proof: "fixture", shared: "A".repeat(43) };
    } else state.unexpected++;
    this.onmessage({ data: JSON.stringify({ request, value }) });
  },
};
const jsonReply = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { "Content-Type": "application/json" },
});
const vaultId = crypto.randomUUID();
function listDevices() {
  state.reads++;
  const devices = [other];
  if (proven && state.approved) devices.push({ id: pair.id, label: pair.label, eligible: true });
  return jsonReply({ scope, devices });
}
window.fetch = async (path, options) => {
  if (path === "/v1/session") return jsonReply({
    csrf: "synthetic", expires: Date.now() + 300000, trustedDevices: true,
    account: { subject: "phone-test", username: "Jordan Lee", tenant: "synthetic" },
  });
  if (path === "/v1/travel") return jsonReply({ generation: 0, vaultId, restricted: false });
  if (path === "/v1/vault-directory") return jsonReply({ businesses: [], shared: [] });
  if (path === "/v1/recovery-requests") return jsonReply({ approvals: [] });
  if (path === "/v1/vault") return jsonReply({
    id: vaultId, key: { wrapped: "unused", rotation: { generation: 1 } },
  });
  if (options?.method === "POST") {
    const body = JSON.parse(options.body);
    if (path === "/v1/trusted-devices/list") return listDevices();
    if (path === "/v1/trusted-devices/enroll" && !pair && body.id === phone.id) {
      pair = { ...body, scope, ticket: crypto.randomUUID(), expires: Date.now() + 180000 };
      return jsonReply({ pair, nonce: "sample", peer: "sample" });
    }
    if (path === "/v1/trusted-devices/prove" && pair && !proven && body.ticket === pair.ticket) {
      proven = true;
      return jsonReply({ pair });
    }
  }
  // Any unlock, verification, item read, cancellation or second enrollment fails the test.
  state.unexpected++;
  return jsonReply({}, 403);
};
