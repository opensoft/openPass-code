import { itemTypes } from "./item-types.mjs";

const tagLimit = 8;
const tagLength = 32;
const collectionLimit = 16;
const modes = new Set(["items", "favorites", "archive", "trash"]);

export class OrganizationError extends Error {}

const fold = value => value.normalize("NFC").toLowerCase().normalize("NFC");

function label(value, limit) {
  return typeof value === "string" && value.length > 0 && value.length <= limit &&
    value === value.trim() && !/[\p{Cc}\p{Bidi_Control}]/u.test(value);
}

function validTag(tag) {
  return label(tag, tagLength) && !tag.includes(",");
}

export function tagsFromInput(value) {
  const tags = new Map();
  for (const input of value.split(",")) {
    const tag = input.trim().normalize("NFC");
    if (!tag) continue;
    const key = fold(tag);
    if (!tags.has(key)) tags.set(key, tag);
  }
  const result = [...tags.values()];
  checkOrganization(result, false);
  return result;
}

export function checkOrganization(tags, favorite) {
  if (typeof favorite !== "boolean") throw new OrganizationError("Invalid favorite value.");
  if (!Array.isArray(tags) || tags.length > tagLimit || !tags.every(validTag) ||
      new Set(tags.map(fold)).size !== tags.length) {
    throw new OrganizationError("Use up to eight distinct tags of 32 characters each.");
  }
}

export function checkCollections(collections) {
  if (!Array.isArray(collections) || collections.length > collectionLimit) {
    throw new OrganizationError("You can save up to 16 collections.");
  }
  const names = new Set();
  for (const collection of collections) {
    checkCollection(collection);
    const name = fold(collection.name);
    if (names.has(name)) throw new OrganizationError("Choose a unique collection name.");
    names.add(name);
  }
}

function checkCollection(value) {
  if (!value || Object.keys(value).length !== 4 || !label(value.name, 60) ||
      typeof value.query !== "string" || value.query.length > 120 ||
      (value.tag !== "" && !validTag(value.tag)) || !modes.has(value.mode)) {
    throw new OrganizationError("Enter a collection name of up to 60 characters and choose valid filters.");
  }
}

export function availableTags(entries, selectedTag) {
  const choices = new Map();
  for (const { summary } of entries) {
    for (const tag of summary?.tags ?? []) {
      if (!choices.has(fold(tag))) choices.set(fold(tag), tag);
    }
  }
  if (selectedTag) choices.set(fold(selectedTag), selectedTag);
  return [...choices.values()].sort((left, right) => left.localeCompare(right));
}

export function filterEntries(entries, { query, tag, mode }) {
  const terms = fold(query).trim().split(/\s+/).filter(Boolean);
  const tagKey = fold(tag);
  return entries.filter(({ summary, archived }) => {
    if (!summary) return mode === "trash" && terms.every(term => "deleted item".includes(term));
    if (mode === "trash" || Boolean(archived) !== (mode === "archive")) return false;
    if (mode === "favorites" && !summary.favorite) return false;
    const tags = summary.tags ?? [];
    if (tagKey && !tags.some(value => fold(value) === tagKey)) return false;
    const type = itemTypes[summary.type];
    const visible = type.visible.filter(field => field.searchable !== false);
    const searchable = [summary.title, type.label, ...tags, ...visible.map(field => summary[field.name])];
    const fields = searchable.map(fold);
    return terms.every(term => fields.some(field => field.includes(term)));
  });
}
