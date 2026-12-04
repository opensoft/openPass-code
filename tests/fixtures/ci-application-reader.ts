import { createHash } from "node:crypto";
import { ApplicationReadError, createApplicationClient } from "../../src/developer/application-client.ts";

async function main() {
  const { OPENPASS_CI_ORIGIN: origin, OPENPASS_CI_TOKEN: token, OPENPASS_CI_EXPECTED: expected } = process.env;
  if (!origin || !token || !expected) return 1;
  const client = createApplicationClient({ origin, token });
  try {
    const value = await client.readSecret("openpass://fixture/api");
    if (createHash("sha256").update(value).digest("hex") !== expected) return 1;
  } catch (error) {
    return error instanceof ApplicationReadError && error.status === 401 ? 2 : 1;
  }
  try {
    await client.readSecret("openpass://fixture/private");
    return 1;
  } catch (error) {
    return error instanceof ApplicationReadError && error.status === 403 ? 0 : 1;
  }
}

try {
  process.exitCode = await main();
} catch {
  process.exitCode = 1;
}
