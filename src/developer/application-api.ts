import { environmentName } from "./environment.ts";

export const applicationSecretPath = "/v1/application-secrets/";
export const secretResponseLimit = 64 * 1024;

export function loopbackOrigin(value: string) {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.hostname !== "127.0.0.1" || url.origin !== value) {
    throw new TypeError("Expected a canonical HTTPS IPv4 loopback origin");
  }
  return url;
}

export function secretAddress(value: string, prefix: string) {
  const [environment, alias, extra] = value.slice(prefix.length).split("/");
  if (!value.startsWith(prefix) || !environment || !alias || extra !== undefined ||
      !environmentName(environment) || !environmentName(alias)) throw new TypeError("Invalid application secret reference");
  return { environment, alias };
}
