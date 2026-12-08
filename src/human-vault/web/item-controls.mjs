export function createItemControl(field) {
  if (field.choices) {
    const select = document.createElement("select");
    for (const choice of field.choices) select.add(new Option(choice, choice));
    return select;
  }
  if (field.control === "textarea") {
    const textarea = document.createElement("textarea");
    textarea.maxLength = field.limit;
    textarea.rows = 7;
    return textarea;
  }
  const input = document.createElement("input");
  input.maxLength = field.limit;
  input.type = field.control ?? "text";
  if (field.pattern) input.pattern = field.pattern.source;
  if (field.inputMode) input.inputMode = field.inputMode;
  return input;
}
