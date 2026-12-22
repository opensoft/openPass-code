import { matchesLoginOrigin } from "./checkout-client.mjs";
import { openWork, sealWork } from "./employee-crypto.mjs";
import { vaultOrigin } from "./extension-binding.mjs";

const writable = row => row.role === "custodian" || row.role === "editor";
const exact = (value, origin, username) => matchesLoginOrigin(value.website, origin) &&
  (!username || value.username === username.trim());
const pointer = row => ({ item: row.id, generation: row.generation });
const current = (row, selected) => row.id === selected?.id && row.generation === selected.version &&
  row.audience === selected.audience;

function summarize(row, value, review) {
  const entry = {
    id: row.id, version: row.generation, audience: row.audience, readers: row.readers,
    title: value.title, kind: "Login", username: value.username,
  };
  if (review && row.grants?.length) {
    entry.targets = [row.holder, ...row.grants.map(grant => grant.recipient)].filter(Boolean).join(", ");
  }
  if (matchesLoginOrigin(value.website, value.website)) entry.site = value.website;
  return entry;
}

// Keep the Employee handle, recovery descriptor and decrypted records inside the
// selected vault tab. The extension receives an unrelated per-unlock token.
export function employeeExtension({ snapshot, call, invalidate, navigate, reveal, saved, lock }) {
  let token;
  let context = crypto.randomUUID();
  const bound = location.origin === vaultOrigin && window === window.top;
  function state() {
    const { company, account, access } = snapshot();
    if (!company || !account) return { mode: "signedOut" };
    return { company, account, context, ...(access && token ? { mode: "unlocked", token } : { mode: "locked" }) };
  }

  function announce() {
    if (bound) window.postMessage({ channel: "openpass-vault-state", state: state() }, vaultOrigin);
  }

  async function read(access, row) {
    const { sealed, key } = await call("read", { ...pointer(row), revision: row.revision });
    return openWork(access.scope, row.id, row.revision, sealed, key);
  }

  async function perform(request, start, active) {
    const { type, item, origin, username, credential } = request;
    const { access, listing } = start;
    const check = async () => {
      if (!active()) return false;
      const { items } = await call("list");
      if (!active()) return false;
      if (JSON.stringify(items) !== listing) throw new Error("409");
      return true;
    };
    if (!await check()) return null;
    if (type === "verify" || type === "state") return true;
    const rows = JSON.parse(listing);
    const row = rows.find(entry => current(entry, item));
    if (type === "show-item") return Boolean(row && reveal(row));
    if (type === "directory" || type === "matches") {
      const results = [];
      for (const entry of rows) {
        if (!active()) return null;
        // A view-only grant can be searched but cannot fill or update a login.
        if (type === "matches" && !writable(entry)) continue;
        const value = await call("summary", pointer(entry));
        if (type === "directory" || exact(value, origin, username)) results.push(summarize(entry, value, request.review));
      }
      return await check() ? results : null;
    }
    if (!matchesLoginOrigin(origin, origin) || (item && (!row || !writable(row)))) return null;
    const value = row && await read(access, row);
    if (type === "fill") {
      if (!value || !exact(value, origin) || !await check()) return null;
      return { username: value.username, password: value.password };
    }
    if (type !== "save" || typeof credential?.password !== "string" || !credential.password ||
        credential.password.length > 4096 || (credential.username !== null &&
        (typeof credential.username !== "string" || credential.username.length > 512)) ||
        (value && !exact(value, origin, credential.username))) return null;
    const target = row ? pointer(row) : { item: crypto.randomUUID(), generation: 0 };
    const summary = value ?? { title: new URL(origin).hostname, username: credential.username?.trim() ?? "",
      website: origin, attachment: null };
    const revision = (row?.revision ?? 0) + 1;
    const sealed = await sealWork(access, target.item, revision, { ...summary, password: credential.password });
    if (!await check()) return null;
    const result = await call("confirm", { ...target, audience: row?.audience ?? null, sealed });
    if (result.revision !== revision) return null;
    if (active()) await saved(active);
    return true;
  }

  async function dispatch(request) {
    if (request.type === "lock") { lock("Employee locked."); return true; }
    if (request.type === "navigate" || request.type === "choose-vault") return navigate(request);
    const start = snapshot();
    if (request.type !== "state" && (!token || request.token !== token)) return null;
    if (!token || !start.access) return request.type === "state" ? state() : null;
    const expected = token;
    const deadline = performance.now() + (request.type === "state" ? 1100 : 9500);
    const active = () => {
      const now = snapshot();
      return token === expected && now.access === start.access && now.listing === start.listing &&
        performance.now() < deadline;
    };
    try {
      const result = await perform(request, start, active);
      if (request.type === "state") return result && active() ? state() : null;
      return result;
    } catch (error) {
      if (token === expected) invalidate(error);
      return null;
    }
  }

  if (bound) {
    window.addEventListener("message", async event => {
      if (event.source !== window || event.origin !== vaultOrigin ||
          event.data?.channel !== "openpass-extension-request") return;
      const result = await dispatch(event.data);
      window.postMessage({ channel: "openpass-vault-response", id: event.data.id, result }, vaultOrigin);
    });
    window.addEventListener("pageshow", announce);
    document.addEventListener("visibilitychange", announce);
  }
  return {
    reset(enabled = false) {
      if (!enabled) context = crypto.randomUUID();
      token = enabled ? crypto.randomUUID() : undefined;
      announce();
    },
  };
}
