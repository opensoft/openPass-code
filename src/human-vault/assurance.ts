
import type { JWTPayload } from "jose";
import { Problem } from "../api/problems.ts";

export const vaultAuthenticationMaxAgeSeconds = 300;

export function requiredAcrValues(raw: unknown): readonly string[] | undefined {
  if (raw === undefined) return;
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 8 ||
      !raw.every(value => typeof value === "string" && /^[\x21-\x7e]{1,128}$/.test(value)) ||
      new Set(raw).size !== raw.length) {
    throw new TypeError("Expected distinct provider assurance values");
  }
  return [...raw];
}

export function requireVaultAssurance(payload: JWTPayload, allowed: readonly string[] | undefined, now: number): void {
  if (!allowed) return;
  const { acr, auth_time: authenticatedAt, iat } = payload;
  const nowSeconds = Math.floor(now / 1000);
  if (typeof acr !== "string" || !allowed.includes(acr) || typeof authenticatedAt !== "number" ||
      !Number.isSafeInteger(authenticatedAt) || authenticatedAt < 0 ||
      authenticatedAt < nowSeconds - vaultAuthenticationMaxAgeSeconds || authenticatedAt > nowSeconds ||
      typeof iat !== "number" || authenticatedAt > iat) {
    throw new Problem(401);
  }
}
