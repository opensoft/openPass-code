import { Problem } from "../api/problems.ts";
import { readBoundedResponse } from "../staging/bounded-response.ts";
import { QA_TRUST, STAGING_DESTINATION, STAGING_OPERATION } from "../staging/profile.ts";
import type { StatusConnector } from "./status.ts";

export function createGitHubRepositoryConnector(
  fetcher: typeof fetch = fetch, { repositoryPrivate } = QA_TRUST,
): StatusConnector {
  return {
    operation: STAGING_OPERATION,
    destination: STAGING_DESTINATION,
    async read(secret) {
      if (!/^[A-Za-z0-9._~+/=-]{1,4096}$/.test(secret)) throw new Problem(502);
      try {
        const response = await fetcher(STAGING_DESTINATION, {
          method: "GET",
          redirect: "manual",
          signal: AbortSignal.timeout(2000),
          headers: {
            Authorization: `Bearer ${secret}`,
            Accept: "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
            "User-Agent": "openPass",
          },
        });
        const body = await readBoundedResponse(response, 32_768);
        const repo = JSON.parse(body);
        if (repo?.id !== 1464967714 || repo.private !== repositoryPrivate || repo.archived !== false || repo.disabled !== false
          || repo.full_name !== "opensoft/openPass-spec" || body.includes(secret)) throw new Problem(502);
        return "ready";
      } catch {
        throw new Problem(502);
      }
    },
  };
}
