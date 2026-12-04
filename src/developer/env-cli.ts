import { spawn } from "node:child_process";
import { lstatSync, writeFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { readBounded } from "../config/protected-file.ts";
import { environmentName, EnvironmentError, openEnvironment, requestedSecrets, sealEnvironment } from "./environment.ts";
import { privateInput } from "./private-input.ts";

const usage = [
  "node src/developer/env-cli.ts seal <file> <environment>",
  "node src/developer/env-cli.ts run <file> <environment> NAME=openpass://<environment>/<secret> [...] -- <absolute-executable> [args...]",
].join("\n");

function launch(executable: string, args: string[], env: NodeJS.ProcessEnv) {
  return new Promise<number>(resolve => {
    const child = spawn(executable, args, { env, shell: false, stdio: "ignore", windowsHide: true });
    child.once("error", () => resolve(1));
    child.once("exit", code => resolve(code ?? 1));
  });
}

async function main([action, file, environment, ...rest]: string[]) {
  if (action === "--help" && file === undefined) {
    process.stdout.write(usage + "\n");
    return 0;
  }
  if (!file || !environment || !environmentName(environment)) throw new EnvironmentError("Choose a file and a valid environment.");
  if (action === "seal" && !rest.length) {
    const input = await privateInput("Enter the environment JSON (hidden): ");
    const sealed = sealEnvironment(environment, JSON.parse(input));
    writeFileSync(file, sealed, { flag: "wx", mode: 0o600 });
    process.stderr.write("openPass environment sealed.\n");
    return 0;
  }
  if (action !== "run") throw new EnvironmentError("Choose seal or run. See --help.");

  const separator = rest.indexOf("--");
  const executable = rest[separator + 1];
  if (separator < 1 || !executable || !isAbsolute(executable)) {
    throw new EnvironmentError("Provide scoped references and an absolute executable after --.");
  }
  const references = requestedSecrets(environment, rest.slice(0, separator));
  const passphrase = (await privateInput("Environment passphrase (hidden): ")).replace(/\r?\n$/, "");
  if (!lstatSync(file).isFile()) throw new EnvironmentError("Choose a regular encrypted environment file.");
  const opened = openEnvironment(readBounded(file), passphrase);
  if (opened.environment !== environment) throw new EnvironmentError("The encrypted file belongs to another environment.");

  const env: NodeJS.ProcessEnv = Object.create(null);
  for (const [variable, name] of references) {
    const value = opened.secrets.get(name);
    if (value === undefined) throw new EnvironmentError("A requested secret is unavailable.");
    env[variable] = value;
  }
  const code = await launch(executable, rest.slice(separator + 2), env);
  process.stderr.write(code === 0 ? "openPass child completed.\n" : "openPass child failed.\n");
  return code;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  process.stderr.write(error instanceof EnvironmentError ? error.message + "\n" : "openPass environment operation failed.\n");
  process.exitCode = 1;
}
