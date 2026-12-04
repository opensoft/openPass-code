import { readFileSync } from "node:fs";
import { configuredPath, exact, readBounded, record, string } from "../config/protected-file.ts";
import { createVaultServer } from "./server.ts";
import { requiredAcrValues } from "./assurance.ts";
import { organizationScope } from "./organizations.ts";
import { familyScope } from "./families.ts";
import { recoveryScope } from "./recovery-scope.ts";
import { managedTravelMembership } from "./travel.ts";
import { RestoreHoldError } from "./restore-hold.ts";

try {
  const config = record(JSON.parse(readBounded(configuredPath(process.env.OPENPASS_VAULT_CONFIG_FILE)).toString("utf-8")));
  exact(config, ["origin", "certificatePath", "privateKeyPath", "dbPath", "oidc", "accounts"]);
  const url = new URL(string(config.origin));
  if (url.hostname !== "127.0.0.1" || url.origin !== config.origin) throw new TypeError("Expected a canonical IPv4 loopback origin");
  const port = url.port ? Number(url.port) : 443;
  const oidc = record(config.oidc);

  exact(oidc, ["issuer", "clientId", "authorizationEndpoint", "tokenEndpoint", "jwks",
    ...(Object.hasOwn(oidc, "requiredAcrValues") ? ["requiredAcrValues"] : [])]);
  const jwks = record(oidc.jwks);
  exact(jwks, ["keys"]);
  if (!Array.isArray(jwks.keys) || !jwks.keys.length || jwks.keys.length > 8) throw new TypeError("Invalid public keys");
  const keys = jwks.keys.map(raw => {
    const key = record(raw);
    exact(key, ["kty", "crv", "x", "y", "kid"]);
    if (key.kty !== "EC" || key.crv !== "P-256") throw new TypeError("Expected public ES256 JWK");
    return { kty: "EC", crv: "P-256", x: string(key.x), y: string(key.y), kid: string(key.kid) };
  });
  if (!Array.isArray(config.accounts) || !config.accounts.length || config.accounts.length > 128) {
    throw new TypeError("Expected explicit human vault account mappings");
  }
  const accounts = config.accounts.map(raw => {
    const account = record(raw);
    const optional = ["recoveryScope", "managedTravel", "sharedGuest", "family", "organization"].filter(key => Object.hasOwn(account, key));
    exact(account, ["subject", "tenant", ...optional]);
    if (account.sharedGuest !== undefined && typeof account.sharedGuest !== "boolean") throw new TypeError("Invalid shared guest");
    return { subject: string(account.subject), tenant: string(account.tenant), sharedGuest: account.sharedGuest,
      recoveryScope: recoveryScope(account.recoveryScope), managedTravel: managedTravelMembership(account.managedTravel),
      family: familyScope(account.family), organization: organizationScope(account.organization) };
  });
  const server = createVaultServer({
    dbPath: configuredPath(config.dbPath), origin: url.origin,
    tls: {
      cert: readFileSync(configuredPath(config.certificatePath)),
      key: readFileSync(configuredPath(config.privateKeyPath)),
    },
    oidc: {
      issuer: string(oidc.issuer), clientId: string(oidc.clientId),
      authorizationEndpoint: string(oidc.authorizationEndpoint), tokenEndpoint: string(oidc.tokenEndpoint),
      requiredAcrValues: requiredAcrValues(oidc.requiredAcrValues),
    },
    jwks: { keys }, accounts,
  });
  server.on("error", () => {
    console.error("Standalone vault listener failed");
    process.exitCode = 1;
    server.close();
  });
  server.listen(port, "127.0.0.1", () => console.log("Standalone vault listening at " + url.origin));
} catch (error) {
  console.error(error instanceof RestoreHoldError ? error.message : "Standalone vault configuration could not be loaded");
  process.exitCode = 1;
}
