import { loadDeveloperTask, runDeveloperTask, taskScope } from "./developer-task.ts";
import { EnvironmentError } from "./environment.ts";
import { privateInput } from "./private-input.ts";

const usage = "node src/developer/task-cli.ts <plan|run> <absolute-task-profile>";

try {
  const [action, file, ...extra] = process.argv.slice(2);
  if (action === "--help" && !file) {
    process.stdout.write(usage + "\n");
  } else {
    if (!file || extra.length || (action !== "plan" && action !== "run")) throw new EnvironmentError(usage);
    if (action === "run" && (!process.stdin.isTTY || !process.stderr.isTTY)) {
      throw new EnvironmentError("Run requires an attended terminal. Use plan to inspect its scope.");
    }
    const task = loadDeveloperTask(file);
    if (action === "plan") {
      process.stdout.write(JSON.stringify(taskScope(task)) + "\n");
    } else {
      process.exitCode = await runDeveloperTask(task, async scope => {
        process.stderr.write(JSON.stringify({ ...scope, script: task.script, workingDirectory: task.workingDirectory }, null, 2) + "\n");
        return privateInput("To approve this scope, enter the environment passphrase (hidden). Press Enter to cancel: ");
      });
      process.stderr.write(process.exitCode === 0 ? "openPass task completed.\n" : "openPass task failed.\n");
    }
  }
} catch (error) {
  process.stderr.write(error instanceof EnvironmentError ? error.message + "\n" : "openPass task could not be run.\n");
  process.exitCode = 1;
}
