# Attended developer tasks

Use an openPass task when a developer needs to approve a specific script and its access to an encrypted [developer environment](developer-environments.md). The shell and the VS Code process task use the same launcher. A coding agent can inspect the task plan and request that the operator run it.

## Prepare the profile

Keep the launcher, its runtime, the reviewed script and its dependencies, the working directory, the encrypted environment, and the audit destination under operator control. Keep the task profile outside the agent’s writable workspace. A script runs with the operator’s OS permissions and can handle the values it receives, so review its code and dependencies. Use a trusted terminal and keep the environment passphrase outside the agent session.

Compute the SHA-256 of the reviewed script file using `Get-FileHash -Algorithm SHA256` on Windows or `sha256sum` on Linux. Use the lowercase digest. Create a profile using absolute paths:

```json
{
  "task": "local-check",
  "environment": "dev",
  "environmentFile": "/absolute/private/dev.opdev",
  "script": "/absolute/private/check.mjs",
  "scriptSha256": "REPLACE_WITH_THE_LOWERCASE_SCRIPT_SHA256",
  "workingDirectory": "/absolute/private",
  "bindings": ["OPENPASS_SECRET_API_TOKEN=openpass://dev/api-token"],
  "auditFile": "/absolute/private/decisions.jsonl"
}
```

The launcher provides the named `OPENPASS_SECRET_` variables to the reviewed Node script. The platform may supply ordinary system runtime variables. The script is passed as an ES module on standard input. The launcher reports only the exit status and discards child stdout and stderr. The protected JSON Lines audit pairs the task, aliases, script digest, and decision with a request ID. Keep the audit in its own file. Change the digest only after reviewing the replacement script.

## Run from a shell

```text
node src/developer/task-cli.ts plan /absolute/private/task.json
node src/developer/task-cli.ts run /absolute/private/task.json
```

Review the task name, environment, bindings, script location and digest in the terminal. Enter the environment passphrase to approve that run, or press Enter to cancel. The launcher verifies the script before prompting and passes the already verified bytes to the child after approval.

## Run from VS Code

Add a process task to your user tasks or a trusted workspace. Set the absolute paths to the Node executable, trusted launcher, and operator-owned profile. Use **Tasks: Run Task → openPass approved local check** to review and approve through the integrated terminal.

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "openPass approved local check",
      "type": "process",
      "command": "/absolute/path/to/node",
      "args": ["/absolute/trusted/openPass-code/src/developer/task-cli.ts", "run", "/absolute/private/task.json"],
      "presentation": { "reveal": "always", "focus": true, "panel": "dedicated" },
      "problemMatcher": []
    }
  ]
}
```

## Hand off from a coding-agent sandbox

Give the sandbox read access to the task profile or share the `plan` output. The plan exposes names and the reviewed digest. It works without access to the script, encrypted environment, or audit destination. Have the agent request the named task and use a separate trusted terminal to approve it; share only the result needed by the agent. Operating-system isolation of the operator's files and processes is part of the deployment setup. The launch feature works standalone and openWallet retains passkey custody.
