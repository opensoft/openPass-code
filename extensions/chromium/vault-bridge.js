(() => {
  const extensionApi = globalThis.browser?.runtime?.getBrowserInfo ? globalThis.browser : globalThis.chrome;
  const origin = "https://127.0.0.1:8443";
  if (window !== window.top || location.origin !== origin || !["/", "/employee/"].includes(location.pathname)) return;

  let port;
  let reconnect;
  const pending = new Set();

  function post(message) {
    if (!port) return;
    try { port.postMessage(message); } catch { /* Disconnection clears the relay. */ }
  }

  function connect() {
    if (port) return;
    try { port = extensionApi.runtime.connect({ name: "openpass-vault" }); } catch { return; }
    port.onMessage.addListener(message => {
      pending.add(message.id);
      setTimeout(() => pending.delete(message.id), 11000);
      window.postMessage({ channel: "openpass-extension-request", ...message }, origin);
    });
    port.onDisconnect.addListener(() => {
      port = undefined;
      pending.clear();
      reconnect = setTimeout(connect, 1500);
    });
  }

  window.addEventListener("message", event => {
    if (event.source !== window || event.origin !== origin) return;
    const message = event.data;
    if (message?.channel === "openpass-vault-state") {
      connect();
      post({ state: message.state, selected: document.visibilityState === "visible" });
    }
    if (message?.channel === "openpass-vault-response" && pending.delete(message.id)) {
      post({ id: message.id, result: message.result });
    }
  });

  window.addEventListener("pagehide", () => {
    clearTimeout(reconnect);
    port?.disconnect();
    port = undefined;
    pending.clear();
  });
  window.addEventListener("pageshow", connect);
  connect();
})();
