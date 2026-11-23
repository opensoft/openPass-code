import { createRemoteJWKSet, customFetch, jwtVerify } from "jose";
import type { JWTVerifyGetKey } from "jose";
import { readBoundedResponse } from "../staging/bounded-response.ts";
import { STAGING_ENVIRONMENT } from "../staging/profile.ts";

export const GITHUB_WORKLOAD_ISSUER = "https://token.actions.githubusercontent.com";
const WORKFLOW_REF = "opensoft/openPass-code/.github/workflows/phase2-staging.yml@refs/heads/main";

export interface GitHubWorkloadPins {
  subject: string;
  workflowSha: string;
  executionSha: string;
}

function remoteKeys() {
  return createRemoteJWKSet(new URL(GITHUB_WORKLOAD_ISSUER + "/.well-known/jwks"), {
    timeoutDuration: 1500,
    cooldownDuration: 5000,
    cacheMaxAge: 60_000,
    async [customFetch](url, options) {
      const response = await fetch(url, { ...options, redirect: "manual" });
      return new Response(await readBoundedResponse(response, 32_768));
    },
  });
}

export function createGitHubWorkloadVerifier(
  pins: GitHubWorkloadPins, audience: string, clock = Date.now, key: JWTVerifyGetKey = remoteKeys(),
) {
  if (!/^[0-9a-f]{40}$/.test(pins.workflowSha) || !/^[0-9a-f]{40}$/.test(pins.executionSha)
    || typeof pins.subject !== "string" || !pins.subject || pins.subject.length > 512 || !audience) {
    throw new TypeError("Invalid staging workload enrollment");
  }
  const expected = {
    repository_owner_id: "638385",
    repository_id: "1464967780",
    repository: "opensoft/openPass-code",
    ref: "refs/heads/main",
    workflow_ref: WORKFLOW_REF,
    workflow_sha: pins.workflowSha,
    sha: pins.executionSha,
    environment: STAGING_ENVIRONMENT,
    event_name: "workflow_dispatch",
    runner_environment: "self-hosted",
  };
  const subject = pins.subject;
  return async (token: string): Promise<number> => {
    if (typeof token !== "string" || !token || token.length > 8192) throw new Error("Invalid workload");
    const now = clock();
    if (!Number.isSafeInteger(now) || now < 0) throw new Error("Invalid workload clock");
    const { payload } = await jwtVerify(token, key, {
      algorithms: ["RS256"], issuer: GITHUB_WORKLOAD_ISSUER, audience, subject,
      requiredClaims: ["iat", "nbf", "exp"], currentDate: new Date(now),
    });
    const { iat, exp } = payload;
    if (payload.aud !== audience || typeof iat !== "number" || typeof exp !== "number"
      || !Number.isSafeInteger(iat * 1000) || !Number.isSafeInteger(exp * 1000)
      || !Number.isInteger(iat) || !Number.isInteger(exp) || iat < 0 || iat * 1000 > now
      || exp <= iat || exp - iat > 600
      || Object.entries(expected).some(([claim, value]) => payload[claim] !== value)) throw new Error("Invalid workload");
    return exp * 1000;
  };
}
