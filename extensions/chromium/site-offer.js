(() => {
  if (window !== window.top || globalThis.openPassOfferInstalled) return;
  globalThis.openPassOfferInstalled = true;
  let hint;
  let hide;
  let nextSignal = 0;

  function removeHint() {
    hint?.remove();
    clearTimeout(hide);
  }

  function showHint() {
    removeHint();
    hint = document.createElement("div");
    const shadow = hint.attachShadow({ mode: "closed" });
    const notice = document.createElement("p");
    notice.setAttribute("role", "status");
    notice.textContent = "Review this login from the openPass toolbar icon.";
    notice.style.cssText = "all:initial;display:block;background:#173627;color:white;border-radius:8px;padding:12px 16px;font:14px system-ui;box-shadow:0 2px 12px #0005";
    hint.style.cssText = "all:initial;position:fixed;right:16px;top:16px;z-index:2147483647;pointer-events:none";
    shadow.append(notice);
    document.body.append(hint);
    hide = setTimeout(removeHint, 9000);
  }

  document.addEventListener("input", event => {
    if (!event.isTrusted || !(event.target instanceof HTMLInputElement)) return;
    const field = event.target;
    const previous = globalThis.openPassEditedLogin;
    if (field.type !== "password" || !field.form) return;
    if (location.protocol !== "https:") return;
    const edit = previous?.field === field && previous.form === field.form
      ? previous : { field, form: field.form, id: crypto.randomUUID() };
    edit.editedAt = Date.now();
    globalThis.openPassEditedLogin = edit;
    if (Date.now() < nextSignal) return;
    nextSignal = Date.now() + 1000;
    void chrome.runtime.sendMessage({ type: "login-edited" }).then(result => {
      if (result === true) showHint();
    }, () => {});
  }, { capture: true });

  chrome.runtime.onMessage.addListener(message => {
    if (message?.type === "hide-login-offer") removeHint();
  });
  window.addEventListener("pagehide", removeHint);
})();
