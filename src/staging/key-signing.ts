import { createHash } from "node:crypto";
import { ManagedIdentityCredential } from "@azure/identity";
import type { JWTPayload } from "jose";
import { readBoundedResponse } from "./bounded-response.ts";

export interface StagingSigningKey {
  readonly kid: string;
  sign(input: Uint8Array): Promise<Uint8Array>;
}

// ES256 compact JWS uses a SHA-256 digest and a raw 64-byte ECDSA signature.
export async function signStagingJwt(key: StagingSigningKey, payload: JWTPayload, typ = "JWT") {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const input = part({ alg: "ES256", kid: key.kid, typ }) + "." + part(payload);
  const signature = await key.sign(Buffer.from(input, "ascii"));
  if (signature.length !== 64) throw new Error("Invalid signing response");
  return input + "." + Buffer.from(signature).toString("base64url");
}

export function createKeyVaultSigningKey(
  keyId: string, kid: string, clientId: string,
  overrides?: { credential?: Pick<ManagedIdentityCredential, "getToken">; fetcher?: typeof fetch },
): StagingSigningKey {
  if (!/^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/keys\/[a-zA-Z0-9-]{1,127}\/[a-f0-9]{32}$/.test(keyId)
    || !/^[A-Za-z0-9_-]{1,128}$/.test(kid)
    || !/^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(clientId)) {
    throw new TypeError("Invalid pinned signing key configuration");
  }
  const credential = overrides?.credential ?? new ManagedIdentityCredential({ clientId });
  const fetcher = overrides?.fetcher ?? fetch;
  return {
    kid,
    async sign(input) {
      const digest = createHash("sha256").update(input).digest();
      const signal = AbortSignal.timeout(2000);
      try {
        const access = await credential.getToken("https://vault.azure.net/.default", { abortSignal: signal });
        if (!access?.token) throw new Error("Missing signing credential");
        const response = await fetcher(keyId + "/sign?api-version=2025-07-01", {
          method: "POST", redirect: "manual", signal,
          headers: { Authorization: `Bearer ${access.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ alg: "ES256", value: Buffer.from(digest).toString("base64url") }),
        });
        const result = JSON.parse(await readBoundedResponse(response, 4096));
        if (result?.kid !== keyId || typeof result.value !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(result.value)) {
          throw new Error("Unexpected signing key or response");
        }
        const bytes = Buffer.from(result.value, "base64url");
        if (bytes.length !== 64 || bytes.toString("base64url") !== result.value) throw new Error("Invalid signature");
        return bytes;
      } catch {
        throw new Error("Signing service unavailable");
      }
    },
  };
}
