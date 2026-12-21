
export function loginFieldsInPage(origin, request = null) {
  if (window.top !== window || location.protocol !== "https:" || location.origin !== origin) return null;

  function onOrigin(url) {
    try {
      const candidate = new URL(url);
      return candidate.origin === origin && !candidate.username && !candidate.password;
    } catch {
      return false;
    }
  }

  function eligible(input) {
    return !input.hidden &&
      input.getClientRects().length > 0 && getComputedStyle(input).visibility === "visible";
  }

  function fieldsFor(form) {
    const action = Reflect.get(HTMLFormElement.prototype, "action", form);
    const elements = Array.from(Reflect.get(HTMLFormElement.prototype, "elements", form));
    if (!onOrigin(action) || elements.some(element => element.hasAttribute("formaction") &&
        !onOrigin(element.formAction))) return null;

    const passwords = elements.filter(input => input instanceof HTMLInputElement &&
      input.type === "password" && eligible(input) && !input.matches(":disabled, [readonly]"));
    if (passwords.length !== 1) return null;
    const [password] = passwords;
    const mode = password.autocomplete.trim().toLowerCase();
    if (mode !== "current-password" && mode !== "new-password") return null;

    const usernames = elements.filter(input => input instanceof HTMLInputElement &&
      ["text", "email", "tel"].includes(input.type) && eligible(input) &&
      input.autocomplete.trim().toLowerCase() === "username");
    if (usernames.length > 1) return null;
    return { password, username: usernames[0], kind: mode === "current-password" ? "login" : mode };
  }

  function passwordRules(input) {
    return {
      min: Math.max(1, input.minLength),
      max: input.maxLength < 0 ? 400 : Math.min(400, input.maxLength),
    };
  }

  function accepts(input, value, { min, max }) {
    if (typeof value !== "string" || value.length < min || value.length > max) return false;
    const probe = input.cloneNode(false);
    probe.value = value;
    return probe.value === value && !probe.validity.patternMismatch && !probe.validity.typeMismatch;
  }

  function capture({ password, username }) {
    if (!password.value || password.value.length > 400 || (username?.value.length ?? 0) > 240) return null;
    return { password: password.value, username: username?.value ?? null };
  }

  function fill({ kind, password, username }, values, rules) {
    if (password.value || !accepts(password, values.password, rules)) return null;
    const changes = [[password, values.password]];
    if (kind === "login" && username) {
      if (username.value && username.value !== values.username) return null;
      if (!username.value && values.username) {

        if (username.matches(":disabled, [readonly]")) return null;
        const max = username.maxLength < 0 ? 240 : username.maxLength;
        if (!accepts(username, values.username, { min: 1, max })) return null;
        changes.unshift([username, values.username]);
      }
    }
    for (const [input, value] of changes) input.value = value;
    for (const [input] of changes) {
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.dispatchEvent(new Event("change", { bubbles: true }));
    }
    return { filled: changes.map(([input]) => input === password ? "password" : "username") };
  }

  const forms = Array.from(document.forms, fieldsFor).filter(Boolean);
  // Avoid guessing which account or form the user intended.
  if (forms.length !== 1) return null;
  const [fields] = forms;
  const { kind, password, username } = fields;
  const rules = passwordRules(password);

  if (!request) {
    return { kind, fields: kind === "login" && username ? ["username", "password"] : ["password"], rules };
  }
  if (request.type === "offer" || request.type === "review") {
    const edit = globalThis.openPassEditedLogin;
    if (edit?.field !== password || edit.form !== password.form ||
        Math.abs(Date.now() - edit.editedAt) > 90_000) return null;
    const action = Reflect.get(HTMLFormElement.prototype, "action", edit.form);
    if (request.type === "offer") {
      edit.description = { username, kind, action, url: location.href };
      return edit.id;
    }
    const saved = edit.description;
    if (request.offerId !== edit.id || !saved || saved.username !== username || saved.kind !== kind ||
        saved.action !== action || saved.url !== location.href) return null;
    return capture(fields);
  }
  if (request.type === "picker-eligible") return kind === "login";
  if (["suggest", "check-suggestion", "pick-target", "fill-target", "fill-selected"].includes(request.type)) {
    const form = password.form;
    const action = Reflect.get(HTMLFormElement.prototype, "action", form);
    const inline = request.type === "suggest" || request.type === "check-suggestion";
    const slot = inline ? "openPassSuggestionTarget" : "openPassFillTarget";
    if (request.type === "suggest" && (password.value ||
        ![username, password].includes(document.activeElement))) return null;
    if (request.type === "pick-target" || request.type === "suggest") {
      if (kind !== "login") return null;
      const id = crypto.randomUUID();
      globalThis[slot] = { id, form, password, username, action, url: location.href };
      return id;
    }
    const target = globalThis[slot];
    if (kind !== "login" || !target || target.id !== request.offerId || target.form !== form ||
        target.password !== password || target.username !== username || target.action !== action ||
        target.url !== location.href) return null;
    if (request.type === "check-suggestion") return !password.value;
    if (request.type === "fill-target") return true;
    delete globalThis.openPassFillTarget;
    return fill(fields, request.values, rules);
  }
  if (request.kind !== kind) return null;
  if (request.type === "capture") return capture(fields);
  if (request.type === "fill") return fill(fields, request.values, rules);
  return null;
}
