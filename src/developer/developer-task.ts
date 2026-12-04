import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { appendFileSync, lstatSync } from "node:fs";
import { resolve } from "node:path";
import { configuredPath, exact, readBounded, record } from "../config/protected-file.ts";
import { decodeInput, environmentName, EnvironmentError, openEnvironment, requestedSecrets, resolveEnvironmentSecrets } from "./environment.ts";

function regularFile(path: string) {
  if (!lstatSync(path).isFile()) throw new EnvironmentError("Choose a regular file for this task.");
  return readBounded(path);
}

export function loadDeveloperTask(file: string) {
  const path = configuredPath(file);
  const value = record(JSON.parse(decodeInput(regularFile(path))));
  exact(value, ["task", "environment", "environmentFile", "script", "scriptSha256", "workingDirectory", "bindings", "auditFile"]);
  const { task, environment, scriptSha256, bindings } = value;
  if (typeof task !== "string" || !environmentName(task) || typeof environment !== "string" || !environmentName(environment) ||
      typeof scriptSha256 !== "string" || !/^[a-f0-9]{64}$/.test(scriptSha256) ||
      !Array.isArray(bindings) || !bindings.every(value => typeof value === "string")) {
    throw new EnvironmentError("Invalid developer task configuration.");
  }
  const references = requestedSecrets(environment, bindings);
  if ([...references.keys()].some(name => !/^OPENPASS_SECRET_[A-Z][A-Z0-9_]*$/.test(name))) {
    throw new EnvironmentError("Task variables must begin with OPENPASS_SECRET_.");
  }
  const auditFile = configuredPath(value.auditFile);
  const script = configuredPath(value.script);
  const environmentFile = configuredPath(value.environmentFile);
  const workingDirectory = configuredPath(value.workingDirectory);
  const paths = [path, auditFile, script, environmentFile].map(candidate => resolve(candidate));
  const distinct = process.platform === "win32" ? paths.map(candidate => candidate.toLowerCase()) : paths;
  if (new Set(distinct).size !== paths.length) throw new EnvironmentError("Task input and audit paths must be distinct.");

  return { task, environment, environmentFile, script, scriptSha256, workingDirectory, references, auditFile };
}

type Task = ReturnType<typeof loadDeveloperTask>;

export function taskScope(task: Task) {
  return { task: task.task, environment: task.environment, variables: Object.fromEntries(task.references),
    scriptSha256: task.scriptSha256 };
}

function launchScript(script: Buffer, cwd: string, env: NodeJS.ProcessEnv) {
  return new Promise<number>(resolve => {
    const child = spawn(process.execPath, ["--input-type=module", "-"], {
      cwd, env, shell: false, stdio: ["pipe", "ignore", "ignore"], windowsHide: true,
    });
    child.once("error", () => resolve(1));
    child.once("exit", code => resolve(code ?? 1));
    child.stdin.on("error", () => child.kill());
    child.stdin.end(script);
  });
}

export async function runDeveloperTask(task: Task, approve: (scope: ReturnType<typeof taskScope>) => Promise<string>) {
  const { auditFile, environment, environmentFile, references, scriptSha256 } = task;
  const requestId = randomUUID();
  const scope = taskScope(task);
  function audit(status: "denied" | "approved" | "completed", exitCode?: number) {
    const existing = lstatSync(auditFile, { throwIfNoEntry: false });
    if (existing && !existing.isFile()) throw new EnvironmentError("Choose a regular audit file.");
    appendFileSync(auditFile, JSON.stringify({ requestId, at: new Date().toISOString(), ...scope, status,
      ...(exitCode !== undefined && { exitCode }) }) + "\n", { encoding: "utf8", mode: 0o600 });
  }

  let script: Buffer;
  let env: NodeJS.ProcessEnv;
  try {
    script = regularFile(task.script);
    if (!script.length || createHash("sha256").update(script).digest("hex") !== scriptSha256) {
      throw new EnvironmentError("The task script does not match its approved SHA-256.");
    }
    const passphrase = await approve(scope);
    if (!passphrase) throw new EnvironmentError("Task canceled.");
    const opened = openEnvironment(regularFile(environmentFile), passphrase);
    env = resolveEnvironmentSecrets(opened, environment, references);
  } catch (error) {
    audit("denied");
    throw error;
  }

  audit("approved");
  const exitCode = await launchScript(script, task.workingDirectory, env);
  audit("completed", exitCode);
  return exitCode;
}
