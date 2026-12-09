(() => {
  const extensionApi = globalThis.browser?.runtime?.getBrowserInfo ? globalThis.browser : globalThis.chrome;
  if (window !== window.top || globalThis.openPassOfferInstalled) return;
  globalThis.openPassOfferInstalled = true;
  let hint;
  let hide;
  let nextSignal = 0;
  let signalTimer;
  let signalGeneration = 0;
  let unlocked = false;
  let field;
  let port;
  let reconnect;
  let mutationRefresh;
  let pageActive = true;
  const icon = document.createElement("span");
  icon.dataset.openpassFill = "";
  const shadow = icon.attachShadow({ mode: "closed" });
  const button = document.createElement("button");
  button.type = "button";
  button.title = "Choose a saved login with openPass";
  button.setAttribute("aria-label", button.title);
  button.textContent = "🔑";
  button.style.cssText = "box-sizing:border-box;width:28px;height:28px;padding:0;border:1px solid #146c43;" +
    "border-radius:6px;background:#fff;color:#146c43;font:15px/1 system-ui;cursor:pointer";
  shadow.append(button);

  function showPicker() {
    const fields = unlocked ? [...document.querySelectorAll('input[type="password"][autocomplete="current-password" i]')]
      .filter(input => input.form && !input.matches(":disabled, [readonly]") && input.getClientRects().length &&
        getComputedStyle(input).visibility === "visible") : [];
    const next = unlocked && fields.length === 1 ? fields[0] : undefined;
    if (field !== next) {
      if (field) size.unobserve(field);
      if (next) size.observe(next);
      field = next;
    }
    const box = field?.getBoundingClientRect();
    if (!box || box.right + 34 > document.documentElement.clientWidth || box.bottom <= 0 || box.top >= innerHeight) {
      icon.remove();
      return;
    }
    icon.style.cssText = "all:initial;position:fixed;z-index:2147483646;left:" + (box.right + 6) +
      "px;top:" + Math.max(0, box.top + (box.height - 28) / 2) + "px";
    if (!icon.isConnected) document.body.append(icon);
  }

  const size = new ResizeObserver(showPicker);
  button.addEventListener("click", event => {
    if (!event.isTrusted) return;
    void extensionApi.runtime.sendMessage({ type: "choose-login-inline" }).then(opened => {
      if (opened !== true) showHint("Open the openPass toolbar popup and choose a saved login there.");
    }, () => {});
  });

  function refreshPicker() {
    clearTimeout(mutationRefresh);
    mutationRefresh = undefined;
    if (!pageActive) return;
    if (!port) {
      clearTimeout(reconnect);
      try {
        port = extensionApi.runtime.connect({ name: "openpass-picker" });
      } catch {
        return;
      }
      const connection = port;
      connection.onMessage.addListener(message => {
        if (port !== connection) return;
        unlocked = message?.unlocked === true;
        showPicker();
      });
      connection.onDisconnect.addListener(() => {
        if (port !== connection) return;
        port = undefined;
        unlocked = false;
        showPicker();
        if (pageActive) reconnect = setTimeout(refreshPicker, 1500);
      });
    }
    try { port.postMessage({ type: "refresh" }); }
    catch { /* The disconnect event clears the icon and reconnects. */ }
  }

  const formElements = "form,input,button[formaction]";
  const touchesForm = node => node instanceof Element &&
    (node.matches(formElements) || node.querySelector(formElements));
  const changes = new MutationObserver(records => {
    if (!records.some(record => record.type === "attributes"
      ? touchesForm(record.target) || record.target.closest("form")
      : [...record.addedNodes, ...record.removedNodes].some(touchesForm))) return;
    if (mutationRefresh) return;
    mutationRefresh = setTimeout(() => {
      mutationRefresh = undefined;
      refreshPicker();
    }, 60);
  });

  function activatePicker() {
    pageActive = true;
    changes.observe(document.documentElement, {
      subtree: true, childList: true, attributes: true,
      attributeFilter: ["action", "formaction", "form", "type", "autocomplete", "disabled", "readonly",
        "hidden", "style", "class"],
    });
    refreshPicker();
  }

  function removeHint() {
    hint?.remove();
    clearTimeout(hide);
  }

  function showHint(message = "Open the openPass toolbar to save or update this login.") {
    removeHint();
    hint = document.createElement("div");
    const shadow = hint.attachShadow({ mode: "closed" });
    const notice = document.createElement("p");
    notice.setAttribute("role", "status");
    notice.textContent = message;
    notice.style.cssText = "all:initial;display:block;background:#173627;color:white;border-radius:8px;padding:12px 16px;font:14px system-ui;box-shadow:0 2px 12px #0005";
    hint.style.cssText = "all:initial;position:fixed;right:16px;top:16px;z-index:2147483647;pointer-events:none";
    shadow.append(notice);
    document.body.append(hint);
    hide = setTimeout(removeHint, 9000);
  }

  function clearSignalTimer() {
    clearTimeout(signalTimer);
    signalTimer = undefined;
  }

  function signalEdit() {
    clearSignalTimer();
    if (!pageActive) return;
    nextSignal = Date.now() + 1000;
    const generation = signalGeneration;
    void extensionApi.runtime.sendMessage({ type: "login-edited" }).then(result => {
      if (result === true && pageActive && generation === signalGeneration) {
        clearSignalTimer();
        showHint();
      }
    }, () => {});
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
    const delay = nextSignal - Date.now();
    if (delay <= 0) signalEdit();
    else if (signalTimer === undefined) signalTimer = setTimeout(signalEdit, delay);
  }, { capture: true });

  extensionApi.runtime.onMessage.addListener(message => {
    if (message?.type === "hide-login-offer") {
      signalGeneration++;
      clearSignalTimer();
      removeHint();
    }
    if (pageActive && message?.type === "login-picker-state") {
      unlocked = message.unlocked === true;
      showPicker();
    }
  });
  window.addEventListener("pagehide", () => {
    pageActive = false;
    signalGeneration++;
    clearSignalTimer();
    changes.disconnect();
    clearTimeout(reconnect);
    clearTimeout(mutationRefresh);
    mutationRefresh = undefined;
    port?.disconnect();
    port = undefined;
    unlocked = false;
    removeHint();
    icon.remove();
  });
  window.addEventListener("pageshow", activatePicker);
  window.addEventListener("resize", showPicker);
  window.addEventListener("scroll", showPicker, { capture: true, passive: true });
  document.addEventListener("focusin", refreshPicker);
  activatePicker();
})();
