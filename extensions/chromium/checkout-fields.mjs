export const checkoutFields = {
  "shipping-address": {
    name: "recipient", organization: "organization",
    "address-line1": "line1", "address-line2": "line2",
    "address-level2": "city", "address-level1": "region",
    "postal-code": "postalCode", country: "country", tel: "phone",
  },
  "payment-card": {
    "cc-name": "cardholder", "cc-number": "number",
    "cc-exp-month": "expiryMonth", "cc-exp-year": "expiryYear",
  },
};

// Chrome serializes this function for the selected top-level document.
export function checkoutFieldsInPage(origin, maps, fill) {
  if (window !== window.top || location.origin !== origin) return null;
  const inputTypes = new Set(["text", "tel", "email", "password"]);
  const prefixTokens = /^(section-\S+|shipping|billing)$/;

  function supportedField(field, map, excludedScope) {
    const isInput = field instanceof HTMLInputElement && inputTypes.has(field.type);
    const isSelect = field instanceof HTMLSelectElement && !field.multiple;
    if ((!isInput && !isSelect) || field.value || field.disabled || field.readOnly ||
        field.matches(":disabled") || !field.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return;
    const tokens = (field.getAttribute("autocomplete") ?? "").toLowerCase().trim().split(/\s+/);
    const token = tokens.pop();
    if (!Object.hasOwn(map, token) || tokens.includes(excludedScope) ||
        !tokens.every(part => prefixTokens.test(part))) return;
    return { name: map[token], section: tokens.find(part => part.startsWith("section-")) ?? "" };
  }

  function fieldsForForm(form, map, excludedScope) {
    const fields = new Map();
    const duplicates = new Set();
    let section;
    // A form input named "elements" can shadow the instance property.
    const controls = Reflect.get(HTMLFormElement.prototype, "elements", form);
    for (const field of controls) {
      const match = supportedField(field, map, excludedScope);
      if (!match) continue;
      if (section !== undefined && section !== match.section) return new Map();
      section = match.section;
      if (fields.has(match.name)) duplicates.add(match.name);
      fields.set(match.name, field);
    }
    for (const name of duplicates) fields.delete(name);
    return fields;
  }

  function targetsSelectedOrigin(form) {
    try {
      const action = Reflect.get(HTMLFormElement.prototype, "action", form);
      return new URL(action).origin === origin;
    } catch {
      return false;
    }
  }

  function findFields(kind) {
    const excludedScope = kind === "shipping-address" ? "billing" : "shipping";
    const forms = Reflect.get(Document.prototype, "forms", document);
    const candidates = Array.from(forms)
      .filter(targetsSelectedOrigin)
      .map(form => fieldsForForm(form, maps[kind], excludedScope))
      .filter(fields => fields.size > 0);
    return candidates.length === 1 ? candidates[0] : new Map();
  }

  if (!fill) {
    const fields = Object.fromEntries(Object.keys(maps).map(kind => [kind, [...findFields(kind).keys()]]));
    return { fields };
  }

  function matchesOption(name, saved, option) {
    if (name === "expiryMonth" && /^(?:0?[1-9]|1[0-2])$/.test(option)) {
      return Number(saved) === Number(option);
    }
    if (name === "expiryYear" && /^\d{2}$/.test(option)) return saved.endsWith(option);
    return option.toLowerCase() === saved.toLowerCase();
  }

  function valueForField(field, name, value) {
    if (name === "number") value = value.replace(/[ -]/g, "");
    if (field instanceof HTMLSelectElement) {
      const options = Array.from(field.options).filter(option => !option.matches(":disabled") &&
        matchesOption(name, value, option.value));
      return options.length === 1 ? options[0].value : "";
    }
    return field.maxLength >= 0 && value.length > field.maxLength ? "" : value;
  }

  const fields = findFields(fill.kind);
  const updates = [];
  for (const [name, raw] of Object.entries(fill.values)) {
    const field = fields.get(name);
    if (!field) return null;
    const value = valueForField(field, name, raw);
    if (!value) return null;
    updates.push({ field, value });
  }
  for (const { field, value } of updates) field.value = value;
  for (const { field } of updates) {
    field.dispatchEvent(new Event("input", { bubbles: true }));
    field.dispatchEvent(new Event("change", { bubbles: true }));
  }
  return { filled: updates.length };
}
