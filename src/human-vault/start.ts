import { readFileSync } from "node:fs";
import { configuredPath, exact, readBounded, record, string } from "../config/protected-file.ts";
import { vaultListener } from "./qa-profile.ts";
import { createVaultServer } from "./server.ts";
import { configuredPartnerIntegrations } from "./partner-integrations.ts";
import { configuredBrowserHandoffs } from "./browser-handoff.ts";
import { familyBenefitConfig } from "./family-benefits.ts";
import { configuredEventSubscribers } from "./reporting-config.ts";
import { directoryBinding } from "./directory.ts";
import { directoryConnectors } from "./directory-config.ts";
import { additionalProviders, primaryOidc } from "./sign-in-config.ts";
import { parseSignInPolicy } from "./sign-in.ts";
import { organizationScope } from "./organizations.ts";
import { familyScope } from "./families.ts";
import { recoveryScope } from "./recovery-scope.ts";
import { managedTravelMembership } from "./travel.ts";
import { RestoreHoldError } from "./restore-hold.ts";

try {
  const config = record(JSON.parse(readBounded(configuredPath(process.env.OPENPASS_VAULT_CONFIG_FILE)).toString("utf-8")));
  const qaFile = process.env.OPENPASS_QA_PROFILE_FILE;
  const profile = qaFile === undefined ? undefined
    : JSON.parse(readBounded(configuredPath(qaFile)).toString("utf8"));
  const listener = vaultListener(config, profile, process.env.OPENPASS_QA_SESSION_RENEWAL);
  exact(config, [...(listener.qa ? ["listenAddress", "listenPort", "extensionId"] : []), "origin", "certificatePath", "privateKeyPath", "dbPath", "oidc", "accounts",
    ...["companyVaults", "providers", "directories", "eventSubscribers", "browserHandoffs", "partnerIntegrations", "iphoneAutoFill", "androidAutoFill", "browserOfflineAccess", "personalRegistration", "trustedAndroidCertificate"]
      .filter(key => Object.hasOwn(config, key))]);
  if (config.iphoneAutoFill !== undefined && typeof config.iphoneAutoFill !== "boolean") {
    throw new TypeError("Invalid iPhone AutoFill setting");
  }
  if (config.androidAutoFill !== undefined && typeof config.androidAutoFill !== "boolean") {
    throw new TypeError("Invalid Android AutoFill setting");
  }
  if (config.browserOfflineAccess !== undefined && typeof config.browserOfflineAccess !== "boolean") {
    throw new TypeError("Invalid browser offline access setting");
  }
  if (config.personalRegistration !== undefined && typeof config.personalRegistration !== "boolean") {
    throw new TypeError("Invalid Personal registration setting");
  }
  const { jwks, ...oidc } = primaryOidc(config.oidc);
  const providers = additionalProviders(config.providers);
  const directories = directoryConnectors(config.directories);
  const eventSubscribers = configuredEventSubscribers(config.eventSubscribers);
  const browserHandoffGrants = configuredBrowserHandoffs(config.browserHandoffs);
  const partnerIntegrations = configuredPartnerIntegrations(config.partnerIntegrations);
  if (!Array.isArray(config.accounts) || config.accounts.length > 128) {
    throw new TypeError("Expected explicit human vault account mappings");
  }
  const accounts = config.accounts.map(raw => {
    const account = record(raw);
    const optional = ["recoveryScope", "managedTravel", "sharedGuest", "family", "organization", "signIn", "directory", "familyBenefit"].filter(key => Object.hasOwn(account, key));
    exact(account, ["subject", "tenant", ...optional]);
    if (account.sharedGuest !== undefined && typeof account.sharedGuest !== "boolean") throw new TypeError("Invalid shared guest");
    return { subject: string(account.subject), tenant: string(account.tenant), sharedGuest: account.sharedGuest,
      recoveryScope: recoveryScope(account.recoveryScope), managedTravel: managedTravelMembership(account.managedTravel),
      family: familyScope(account.family), organization: organizationScope(account.organization), signIn: parseSignInPolicy(account.signIn),
      directory: directoryBinding(account.directory), familyBenefit: familyBenefitConfig(account.familyBenefit) };
  });
  const server = createVaultServer({
    dbPath: configuredPath(config.dbPath), origin: listener.origin, qa: listener.qa,
    tls: {
      cert: readFileSync(configuredPath(config.certificatePath)),
      key: readFileSync(configuredPath(config.privateKeyPath)),
    },
    companyVaults: config.companyVaults,
    oidc, jwks, providers, directories, eventSubscribers, browserHandoffGrants, partnerIntegrations, accounts,
    iphoneAutoFill: config.iphoneAutoFill === true, androidAutoFill: config.androidAutoFill === true,
    browserOfflineAccess: config.browserOfflineAccess,
    personalRegistration: config.personalRegistration,
    trustedAndroidCertificate: config.trustedAndroidCertificate === undefined ? undefined : string(config.trustedAndroidCertificate),
  });
  server.on("error", () => {
    console.error("Standalone vault listener failed");
    process.exitCode = 1;
    server.close();
  });
  server.listen(listener.port, listener.address, () => console.log("Standalone vault listening at " + listener.origin));
} catch (error) {
  console.error(error instanceof RestoreHoldError ? error.message : "Standalone vault configuration could not be loaded");
  process.exitCode = 1;
}
