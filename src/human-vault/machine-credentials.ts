import { createHash, timingSafeEqual } from "node:crypto";
import { configuredPath, readBounded } from "../config/protected-file.ts";

export function isMachineToken(value: unknown): value is string {
  return typeof value === "string" && value.length === 43 && Buffer.from(value, "base64url").toString("base64url") === value;
}

export const machineTokenDigest = (token: string) => createHash("sha256").update(token).digest();

export function matchesBearer(headers: string[] | undefined, digest: Buffer): boolean {
  const token = headers?.length === 1 && /^Bearer /i.test(headers[0]!) ? headers[0]!.slice(7) : undefined;
  return isMachineToken(token) && timingSafeEqual(digest, machineTokenDigest(token));
}

export function readMachineToken(path: unknown) {
  return new TextDecoder("utf-8", { fatal: true }).decode(readBounded(configuredPath(path))).replace(/\r?\n$/, "");
}
