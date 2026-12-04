import { lstatSync, readFileSync } from "node:fs";
import { configuredPath, exact, readBounded, record, string } from "../config/protected-file.ts";
import { loopbackOrigin } from "./application-api.ts";
import { applicationPolicy } from "./application-policy.ts";
import { createApplicationServer } from "./application-server.ts";
import { openEnvironment } from "./environment.ts";
import { privateInput } from "./private-input.ts";

try {
  const config = record(JSON.parse(readBounded(configuredPath(process.argv[2])).toString("utf-8")));
  exact(config, ["origin", "certificatePath", "privateKeyPath", "environmentFile", "policyFile"]);
  const url = loopbackOrigin(string(config.origin));
  const environmentFile = configuredPath(config.environmentFile);
  const policyFile = configuredPath(config.policyFile);
  if (!lstatSync(environmentFile).isFile()) throw new TypeError("Expected an encrypted environment file");
  const loadPolicy = () => {
    if (!lstatSync(policyFile).isFile()) throw new TypeError("Expected a regular application policy file");
    return applicationPolicy(JSON.parse(readBounded(policyFile).toString("utf-8")));
  };
  loadPolicy();
  const tls = {
    cert: readFileSync(configuredPath(config.certificatePath)),
    key: readFileSync(configuredPath(config.privateKeyPath)),
  };
  const passphrase = (await privateInput("Environment passphrase (hidden): ")).replace(/\r?\n$/, "");
  const opened = openEnvironment(readBounded(environmentFile), passphrase);
  const server = createApplicationServer({
    origin: url.origin, tls, ...opened, loadPolicy,
    audit: event => process.stderr.write(JSON.stringify({ at: new Date().toISOString(), action: "application_secret_read", ...event }) + "\n"),
  });
  server.on("error", () => {
    process.stderr.write("Application API listener failed.\n");
    process.exitCode = 1;
    server.close();
  });
  server.listen(url.port ? Number(url.port) : 443, url.hostname, () => {
    process.stderr.write("Application API listening at " + url.origin + "\n");
  });
} catch {
  process.stderr.write("Application API setup failed. Check the protected configuration and environment passphrase.\n");
  process.exitCode = 1;
}
