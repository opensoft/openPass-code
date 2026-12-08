import { createRemoteJWKSet, customFetch, jwtVerify } from "jose";
import type { JWTVerifyGetKey } from "jose";
import { readBoundedResponse } from "../staging/bounded-response.ts";
import { PILOT_TRUST, QA_TRUST } from "../staging/profile.ts";
import type { MetadataTrustProfile } from "../staging/profile.ts";

export const GITHUB_WORKLOAD_ISSUER = "https://token.actions.githubusercontent.com";

const codeRepository = "opensoft/openPass-code";
const codeRepositoryId = "1464967780";
const ownerId = "638385";
const pilotDispatcherId = "1513478";
const mainRef = "refs/heads/main";
const pilotSubject = new RegExp(
  "^repo:opensoft@" + ownerId + "/([A-Za-z0-9_-][A-Za-z0-9_.-]{0,99})@([1-9][0-9]{0,19}):environment:" +
    PILOT_TRUST.environment + "$",
);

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

function repositoryClaims(subject: string, trust: MetadataTrustProfile) {
  if (trust !== PILOT_TRUST) return { repository: codeRepository, repository_id: codeRepositoryId };
  const match = pilotSubject.exec(subject);
  if (!match || match[0] !== subject || match[2] === codeRepositoryId
    || ("opensoft/" + match[1]).toLowerCase() === codeRepository.toLowerCase()) {
    throw new TypeError("Invalid pilot workload enrollment");
  }
  return {
    repository: "opensoft/" + match[1],
    repository_id: match[2],
    repository_visibility: "private",
    actor_id: pilotDispatcherId,
    run_attempt: "1",
  };
}

export function createGitHubWorkloadVerifier(
  pins: GitHubWorkloadPins, audience: string, clock = Date.now, key: JWTVerifyGetKey = remoteKeys(), trust = QA_TRUST,
) {
  if (!/^[0-9a-f]{40}$/.test(pins.workflowSha) || !/^[0-9a-f]{40}$/.test(pins.executionSha)
    || typeof pins.subject !== "string" || !pins.subject || pins.subject.length > 512 || !audience) {
    throw new TypeError("Invalid staging workload enrollment");
  }
  const repository = repositoryClaims(pins.subject, trust);
  const expected = {
    ...repository, repository_owner_id: ownerId,
    ref: mainRef,
    workflow_ref: repository.repository + "/" + trust.workflowPath + "@" + mainRef,
    workflow_sha: pins.workflowSha,
    sha: pins.executionSha,
    environment: trust.environment,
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
