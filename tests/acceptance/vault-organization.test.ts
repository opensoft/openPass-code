import assert from "node:assert/strict";
import { test } from "node:test";

type Summary = { type: string; title: string; tags?: string[]; favorite?: boolean };
type Entry = { id: string; summary: Summary | null; archived?: boolean };
type Filters = { query: string; tag: string; mode: string };

const { availableTags, checkCollections, filterEntries, tagsFromInput } =
  await import(new URL("../../src/human-vault/web/organization.mjs", import.meta.url).href) as {
    availableTags: (entries: Entry[], selectedTag: string) => string[];
    checkCollections: (collections: unknown) => void;
    filterEntries: (entries: Entry[], filters: Filters) => Entry[];
    tagsFromInput: (value: string) => string[];
  };

test("local search combines visible metadata, tag and favorite filters while keeping trash separate", () => {
  const entries = [
    { id: "1", summary: { type: "login", title: "Hosting", tags: ["Café", "Personal"], favorite: true,
      username: "Synthetic staff", website: "https://hosting.invalid" }, password: "hidden value" },
    { id: "2", summary: { type: "secure-note", title: "Hosting memo", tags: ["CAFÉ"] }, note: "hidden value" },
    { id: "3", summary: null },
    { id: "4", archived: true, summary: { type: "login", title: "Retired", tags: ["Café"], favorite: true,
      username: "Synthetic staff", website: "https://hosting.invalid" } },
  ];
  const all = { query: "", tag: "", mode: "items" };
  const match = (filters: Partial<Filters>) => filterEntries(entries, { ...all, ...filters }).map(entry => entry.id);
  assert.deepEqual(match({}), ["1", "2"]);
  assert.deepEqual(match({ query: "HOSTING staff cafe\u0301" }), ["1"]);
  assert.deepEqual(match({ query: "hosting.invalid login" }), ["1"]);
  assert.deepEqual(match({ query: "secure memo" }), ["2"]);
  assert.deepEqual(match({ query: "hidden value" }), []);
  assert.deepEqual(match({ tag: "CAFÉ" }), ["1", "2"]);
  assert.deepEqual(match({ tag: "café", mode: "favorites" }), ["1"]);
  assert.deepEqual(match({ mode: "trash" }), ["3"]);
  assert.deepEqual(match({ query: "hosting", mode: "archive", tag: "CAFÉ" }), ["4"]);
  assert.deepEqual(match({ query: "retired" }), []);
  assert.deepEqual(availableTags(entries, "CAFÉ"), ["CAFÉ", "Personal"]);
});

test("tag and collection input enforce normalized uniqueness and bounded values", () => {
  assert.deepEqual(tagsFromInput(" Café, cafe\u0301, , Work , WORK "), ["Café", "Work"]);
  assert.throws(() => tagsFromInput("a,b,c,d,e,f,g,h,i"), /eight distinct tags/);
  assert.throws(() => tagsFromInput("x".repeat(33)), /eight distinct tags/);
  assert.throws(() => tagsFromInput("tag\u202Ename"), /eight distinct tags/);
  const saved = { name: "Work", query: "", tag: "", mode: "items" };
  assert.doesNotThrow(() => checkCollections([saved]));
  assert.throws(() => checkCollections([saved, { ...saved, name: "WORK" }]), /unique collection name/);
  assert.throws(() => checkCollections([{ ...saved, mode: "incorrect" }]), /valid filters/);
});
