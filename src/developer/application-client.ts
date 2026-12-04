import { exact, record } from "../config/protected-file.ts";
import { isMachineToken } from "../human-vault/machine-credentials.ts";
import { readBoundedResponse } from "../staging/bounded-response.ts";
import { applicationSecretPath, loopbackOrigin, secretAddress, secretResponseLimit } from "./application-api.ts";

export class ApplicationReadError extends Error {
  readonly status?: number;

  constructor(message: string, status?: number) {
    super(message);
    this.status = status;
  }
}

export function createApplicationClient(options: { origin: string; token: string; fetch?: typeof fetch }) {
  const origin = loopbackOrigin(options.origin).origin;
  const { token, fetch: request = fetch } = options;
  if (!isMachineToken(token)) throw new TypeError("Invalid application token");

  async function readSecret(reference: string): Promise<string> {
    const { environment, alias } = secretAddress(reference, "openpass://");
    let response: Response;
    try {
      response = await request(origin + applicationSecretPath + environment + "/" + alias, {
        headers: { Authorization: "Bearer " + token },
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(5000),
      });
    } catch {
      throw new ApplicationReadError("Application API request failed");
    }
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => {});
      throw new ApplicationReadError("Application API refused the secret request", response.status);
    }
    try {
      const result = record(JSON.parse(await readBoundedResponse(response, secretResponseLimit)));
      exact(result, ["value"]);
      if (typeof result.value !== "string" || !result.value.length || !result.value.isWellFormed() ||
          result.value.includes("\0") || Buffer.byteLength(result.value) > 8192) throw new TypeError("Invalid secret response");
      return result.value;
    } catch {
      throw new ApplicationReadError("Application API returned an invalid secret response");
    }
  }

  return { readSecret };
}
