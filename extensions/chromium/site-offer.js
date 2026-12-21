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

  let generation = 0;
  let expiry;
  let anchor;
  const panel = document.createElement("div");
  panel.dataset.openpassSuggestions = "";
  const menu = panel.attachShadow({ mode: "closed" });
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(`
    :host { color-scheme: light dark; }
    section { background: #fff; color: #182d29; border: 1px solid #bdcdc7;
      border-radius: 12px; box-shadow: 0 5px 20px #0002;
      font: 14px/1.4 system-ui,sans-serif; padding: 5px; }
    header { padding: 6px 9px; font-weight: bold; font-size: 12px; }
    div { overflow-y: auto; max-height: 175px; }
    button { display: block; width: 100%; text-align: left; border: 0; padding: 7px 9px; border-radius: 7px;
      font: inherit; font-weight: 600; color: inherit; background: transparent; cursor: pointer; }
    button:hover, button:focus { background: #ddede4; outline: 2px solid currentColor; outline-offset: -2px; }
    @media (prefers-color-scheme: dark) {
      section { background: #20332d; color: #f0f9f1; border-color: #577366; }
      button:hover, button:focus { background: #335548; }
    }
    span { display: block; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    span + span { font-size: 12px; font-weight: 400; }
  `);
  menu.adoptedStyleSheets = [sheet];

  function dismiss() {
    generation++;
    clearTimeout(expiry);
    anchor = undefined;
    menu.replaceChildren();
    panel.remove();
  }

  function choose(handle) {
    dismiss();
    void extensionApi.runtime.sendMessage({ type: "choose-login-inline", handle }).then(opened => {
      if (opened !== true) showHint("Open the openPass toolbar popup and choose a saved login there.");
    }, () => {});
  }

  function suggestionButton(row) {
    const option = document.createElement("button");
    option.type = "button";
    for (const text of [row.title, row.username]) {
      if (!text) continue;
      const line = document.createElement("span");
      line.dir = "auto";
      line.textContent = text;
      option.append(line);
    }
    option.addEventListener("click", event => {
      if (event.isTrusted) choose(row.handle);
    });
    return option;
  }

  function showSuggestions(input, rows) {
    const box = input.getBoundingClientRect();
    const bottom = Math.max(box.bottom, field.getBoundingClientRect().bottom) + 5;
    const width = Math.min(Math.max(box.width, 265), 380, innerWidth - 16);
    const below = innerHeight - bottom;
    if (width < 170 || Math.max(below, box.top) < 115) return;
    const position = below >= 150 || below >= box.top ? "top:" + bottom : "bottom:" + (innerHeight - box.top + 5);
    panel.style.cssText = "all:initial;position:fixed;z-index:2147483647;width:" + width +
      "px;left:" + Math.max(8, Math.min(box.left, innerWidth - width - 8)) + "px;" + position + "px";
    const region = document.createElement("section");
    region.setAttribute("aria-label", "Saved logins from openPass");
    const header = document.createElement("header");
    header.textContent = "openPass · Personal";
    const choices = document.createElement("div");
    choices.style.maxHeight = Math.min(175, (position.startsWith("top") ? below : box.top) - 58) + "px";
    choices.append(...rows.map(suggestionButton));
    region.append(header, choices);
    menu.replaceChildren(region);
    anchor = input;
    document.body.append(panel);
    expiry = setTimeout(dismiss, 30000);
  }

  async function suggest(event) {
    const input = event.target;
    if (!event.isTrusted || !(input instanceof HTMLInputElement)) return;
    dismiss();
    if (!unlocked || !field || field.value || !field.form || field.form !== input.form ||
        (input !== field && input.autocomplete.toLowerCase() !== "username")) return;
    const request = generation;
    const rows = await extensionApi.runtime.sendMessage({ type: "login-suggestions" }).catch(() => []);
    if (request !== generation || !unlocked || !pageActive || document.activeElement !== input ||
        !field?.isConnected || field.value || !rows?.length) return;
    showSuggestions(input, rows);
  }

  document.addEventListener("click", suggest, true);
  document.addEventListener("keyup", event => {
    if (event.key === "Tab" && !anchor) void suggest(event);
  }, true);
  document.addEventListener("keydown", event => {
    if (!anchor || !event.isTrusted) return;
    const focused = menu.activeElement;
    if (event.key === "Escape") {
      event.preventDefault();
      anchor.focus({ preventScroll: true });
      dismiss();
    } else if (["ArrowDown", "ArrowUp"].includes(event.key)) {
      event.preventDefault();
      const buttons = [...menu.querySelectorAll("button")];
      const down = event.key === "ArrowDown";
      const index = focused ? buttons.indexOf(focused) + (down ? 1 : -1) : (down ? 0 : -1);
      buttons[(index + buttons.length) % buttons.length].focus();
    }
  }, true);
  document.addEventListener("focusin", event => {
    if (anchor && event.target !== anchor && event.target !== panel) dismiss();
  }, true);
  document.addEventListener("pointerdown", event => {
    if (event.target !== panel && event.target !== anchor) dismiss();
  }, true);
  document.addEventListener("input", dismiss, true);
  window.addEventListener("blur", dismiss);
  window.addEventListener("resize", dismiss);
  window.addEventListener("scroll", dismiss, { passive: true });

  function showPicker() {
    const fields = unlocked ? [...document.querySelectorAll('input[type="password"][autocomplete="current-password" i]')]
      .filter(input => input.form && !input.matches(":disabled, [readonly]") && input.getClientRects().length &&
        getComputedStyle(input).visibility === "visible") : [];
    const next = unlocked && fields.length === 1 ? fields[0] : undefined;
    if (field !== next) {
      dismiss();
      if (field) size.unobserve(field);
      if (next) size.observe(next);
      field = next;
    }
    const box = field?.getBoundingClientRect();
    if (!box || box.right + 34 > document.documentElement.clientWidth || box.bottom <= 0 || box.top >= innerHeight) {
      icon.remove();
      return;
    }
    const top = Math.max(0, box.top + (box.height - 28) / 2);
    let left = box.right + 6;
    // Compact forms can put a submit button immediately after the password.
    const adjacentControl = () => document.elementsFromPoint(left + 14, top + 14)
      .find(node => node.matches("button, input, select, a, [role=button]"));
    const neighbor = adjacentControl();
    if (neighbor) left = neighbor.getBoundingClientRect().right + 6;
    if (left + 28 > document.documentElement.clientWidth || (neighbor && adjacentControl())) {
      icon.remove();
      return;
    }
    icon.style.cssText = "all:initial;position:fixed;z-index:2147483646;left:" + left +
      "px;top:" + top + "px";
    if (!icon.isConnected) document.body.append(icon);
  }

  const size = new ResizeObserver(showPicker);
  button.addEventListener("click", event => {
    if (event.isTrusted) choose();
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
        if (message?.clear) dismiss();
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
    dismiss();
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
    dismiss();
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
  window.addEventListener("hashchange", dismiss);
  window.addEventListener("popstate", dismiss);
  window.addEventListener("resize", showPicker);
  window.addEventListener("scroll", showPicker, { capture: true, passive: true });
  document.addEventListener("focusin", refreshPicker);
  activatePicker();
})();
