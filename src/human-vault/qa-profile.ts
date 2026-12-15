import { isIP } from "node:net";
import { exact, record, string } from "../config/protected-file.ts";

export interface QaProfile {
  extensionId: string;
  renew: boolean;
}

function host(value: unknown) {
  const url = new URL(string(value));
  const labels = url.hostname.split(".");
  if (url.protocol !== "https:" || url.username || url.password || url.port || url.search || url.hash ||
      url.hostname.length > 253 || labels.length < 2 || isIP(url.hostname) ||
      labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new TypeError("Expected an exact HTTPS QA hostname");
  }
  return url;
}

export function approvedQaBinding(approved: unknown) {
  const policy = record(approved);
  exact(policy, ["origin", "listenAddress", "listenPort", "extensionId", "issuer", "clientId", "renew"]);
  const origin = host(policy.origin).origin;
  const extensionId = string(policy.extensionId);
  if (policy.origin !== origin || !/^[a-p]{32}$/.test(extensionId)) {
    throw new TypeError("Invalid QA extension binding");
  }
  return { origin, extensionId };
}

// The second document is supplied separately by the deployment operator.
// A vault configuration alone cannot enable a remote listener or renewal.
export function vaultListener(config: Record<string, unknown>, approved: unknown, mode?: string) {
  const origin = hostOrLoopback(config.origin);
  if (approved === undefined) {
    if (mode !== undefined || origin.hostname !== "127.0.0.1" ||
        ["listenAddress", "listenPort", "extensionId"].some(key => Object.hasOwn(config, key))) {
      throw new TypeError("Unexpected QA settings in standalone mode");
    }
    return { address: "127.0.0.1", port: Number(origin.port || 443), origin: origin.origin, qa: undefined };
  }
  const policy = record(approved);
  const { origin: approvedOrigin, extensionId } = approvedQaBinding(policy);
  const address = policy.listenAddress;
  const port = policy.listenPort;
  const issuer = string(policy.issuer);
  const client = string(policy.clientId);
  const provider = record(config.oidc);
  const idp = host(issuer);
  if (origin.origin !== approvedOrigin || idp.origin + idp.pathname !== issuer || !/^\/realms\/[a-zA-Z0-9._-]+$/.test(idp.pathname) ||
      provider.issuer !== issuer || provider.clientId !== client || !/^[a-zA-Z0-9._-]+$/.test(client) ||
      provider.authorizationEndpoint !== issuer + "/protocol/openid-connect/auth" ||
      provider.tokenEndpoint !== issuer + "/protocol/openid-connect/token" ||
      config.extensionId !== extensionId ||
      (address !== "127.0.0.1" && address !== "0.0.0.0") || config.listenAddress !== address ||
      typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535 || config.listenPort !== port ||
      typeof policy.renew !== "boolean" || (policy.renew ? mode !== "1" : mode !== undefined) ||
      (policy.renew && config.providers !== undefined)) {
    throw new TypeError("Vault configuration does not match approved QA settings");
  }
  return { address, port, origin: origin.origin, qa: { extensionId, renew: policy.renew } };
}

function hostOrLoopback(value: unknown) {
  const url = new URL(string(value));
  if (url.protocol !== "https:" || url.origin !== value || url.port === "0") {
    throw new TypeError("Expected a canonical HTTPS vault origin");
  }
  return url;
}
