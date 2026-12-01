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
  const inputTypes = ["text", "tel", "email", "password"];
  const prefixTokens = /^(section-\S+|shipping|billing)$/;

  function supportedField(field, map, excludedScope) {
    const isInput = field instanceof HTMLInputElement && inputTypes.includes(field.type);
    const isSelect = field instanceof HTMLSelectElement && !field.multiple;
    if ((!isInput && !isSelect) || field.value || field.disabled || field.readOnly ||
        field.matches(":disabled") || !field.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return;
    const tokens = (field.getAttribute("autocomplete") ?? "").toLowerCase().trim().split(/\s+/);
    const token = tokens.pop();
    if (!Object.hasOwn(map, token) || tokens.includes(excludedScope) ||
        !tokens.every(part => prefixTokens.test(part))) return;
    return map[token];
  }

  function findFields(kind) {
    const map = maps[kind];
    const excludedScope = kind === "shipping-address" ? "billing" : "shipping";
    const candidates = [];
    for (const form of document.forms) {
      if (new URL(form.action).origin !== origin) continue;
      const fields = new Map();
      const duplicates = new Set();
      for (const field of form.elements) {
        const name = supportedField(field, map, excludedScope);
        if (!name) continue;
        if (fields.has(name)) duplicates.add(name);
        fields.set(name, field);
      }
      for (const name of duplicates) fields.delete(name);
      if (fields.size) candidates.push(fields);
    }
    return candidates.length === 1 ? candidates[0] : new Map();
  }

  if (!fill) {
    return Object.fromEntries(Object.keys(maps).map(kind => [kind, [...findFields(kind).keys()]]));
  }

  function valueForField(field, name, value) {
    if (name === "number") value = value.replace(/[ -]/g, "");
    if (field instanceof HTMLSelectElement) {
      const options = Array.from(field.options).filter(option => !option.disabled &&
        option.value.toLowerCase() === value.toLowerCase());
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
  return updates.length;
}
