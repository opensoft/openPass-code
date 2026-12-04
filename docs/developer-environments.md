# Standalone developer environments

Use the openPass terminal CLI to pass selected secrets to a local executable. Each environment has its own encrypted file and passphrase. Store the file in a directory you control. Protect its permissions on POSIX or its ACL on Windows. Keep the passphrase separate from the file and distinct from your personal vault passphrase. The environment is available to a holder of both the file and its passphrase. Each invocation decides which values the launched process receives.

## Seal an environment

From the code checkout with the repository’s Node version, run:

```text
node src/developer/env-cli.ts seal path/to/dev.opdev dev
```

At the hidden prompt, enter one line of JSON containing `passphrase` and a `secrets` object. The following values are examples.

```json
{"passphrase":"example-use-a-unique-long-passphrase","secrets":{"api-token":"synthetic-token","database-password":"synthetic-password"}}
```

Use lowercase aliases beginning with a letter. The file is created once and never overwritten by `seal`. To replace values, seal a new file with the same environment name, verify it with the intended process, then switch the path used by your launcher. For a protected input producer, `seal` also accepts the same JSON through standard input. Avoid temporary plaintext files, shell literals with actual secrets, and command-line secret values.

## Run a process

Use `NAME=openpass://environment/alias` for each variable, followed by `--`, the absolute executable path, and any arguments. This example supplies only `API_TOKEN` to the process. Replace the executable and script with yours.

```text
node src/developer/env-cli.ts run path/to/dev.opdev dev API_TOKEN=openpass://dev/api-token -- /absolute/path/to/node your-app.mjs
```

Enter the environment passphrase at the hidden prompt. A protected input producer can supply the passphrase through standard input instead. The CLI starts the application directly and passes it only the variables you select. Use the absolute path to `node.exe` on Windows. Place child arguments after the executable and avoid any expansion of secret values by the calling shell.

The CLI keeps child stdout and stderr out of the terminal and returns the child exit code. A trusted executable can still read, persist, or forward its environment and pass values to descendants. This workflow is intended for attended local development with a process you control. Shared project environments, hosted workload identity, centralized audit, and IDE integration each require separate qualification.

The standalone developer environment runs independently of the browser vault and workload broker. openWallet retains passkey custody.
