# openPass-code

This repository contains the openPass credential broker, operator console, and
standalone human vault. The [openPass assembly](https://github.com/opensoft/openPass) pins this
repository alongside its [specification](https://github.com/opensoft/openPass-spec).

```sh
git clone --recurse-submodules https://github.com/opensoft/openPass.git
cd openPass
make bootstrap
cd code
```

## Develop and verify locally

Use Node.js 24.21.0 from `.node-version`, npm 11.19.0 and OpenSSL 3 on your
path. The service and tests run TypeScript directly on Node.js. Use explicit
`.ts` extensions for relative imports.

```sh
npm ci
npm run typecheck
npm test
```

The tests create separate operator, workload, grant issuer and wallet signing
keys, an in-memory versioned custody adapter, and a loopback HTTPS status
service on an OS-assigned port. The fixture passes its temporary certificate to
clients as the trust anchor and records request counts and header names. The
test suite uses disposable tokens and can run without Azure or an upstream
account.

For local process settings, copy `.env.example` to `.env` and supply any
required values outside Git. `OPENPASS_HOST`, `OPENPASS_PORT`, and
`OPENPASS_DB_PATH` configure the listener and metadata storage. The synthetic
suite wires its own isolated dependencies. See the feature [acceptance
quickstart](https://github.com/opensoft/openPass-spec/blob/main/specs/001-agent-credential-broker/quickstart.md)
for the scenario matrix and the dedicated Key Vault qualification.

Topic: `xf-project-openpass`.

## Implementation status

The synthetic feature can be exercised with `npm test`. The operator vault
uses an authenticated same-origin session. The test harness creates that
session with a disposable signed assertion, enrolls the test token, and
exercises the configured read through the Key Vault adapter with local
clients. See [pilot operations](docs/pilot-operations.md) for the workflow
and the separate environment qualification.

## Standalone personal vault

Run `npm run vault` with a disposable HTTPS identity provider and a separate
SQLite database. The first development slice supports a personal vault for
encrypted login records, search, reveal, edit, trash, and version restore
without openWallet. See [standalone vault setup](docs/standalone-vault.md) and
[onboarding and support](docs/standalone-support.md). Open the standalone desktop vault on [Windows](docs/windows-desktop.md) or [Linux](docs/linux-desktop.md). For the Home Screen web app, see [mobile vault setup](docs/mobile-vault.md). Use the
[release assurance runbook](docs/release-assurance.md) to prepare evidence
for an independent reviewer. See the [alpha upgrade rehearsal and client
matrix](docs/standalone-vault.md#upgrade-from-v020-alpha) before changing an existing installation.

On macOS, build and open the [standalone desktop app bundle](docs/macos-desktop.md).

## Standalone developer environments

Use [the developer environment CLI](docs/developer-environments.md) to seal a
local environment and give a process only its selected secret references.
For scoped reads from an approved local Node application, use the
[standalone application API](docs/application-api.md). To review and
approve a script from an IDE or shell, use an
[attended developer task](docs/developer-tasks.md). Use
[standalone Git signing](docs/git-signing.md) for attended SSH signatures on Linux.

## Workflow log data

The [public workflow log export](https://github.com/opensoft/openPass-code-public/blob/main/docs/workflow-log-data.json)
records run outcomes, test counts, and the observed response codes for the
three attended Phase 2 QA cases.


## Run the configured synthetic pilot

```sh
node tests/qualification/run-pilot.ts
```

The command boots the configured HTTPS broker with a disposable issuer,
in-memory Key Vault SDK fixtures, one signed openWallet grant, a temporary
SQLite store, and the fixed local HTTPS status API. It exercises the OIDC
callback, write-only enrollment, grant assignment, signed agent read, and
matching audit outcome before shutting down. It requires Node and OpenSSL only.

Pass `--serve` to leave the seeded operator vault available for up to four
minutes. Use a disposable browser profile in the same network namespace and
trust the temporary certificate printed by the command in that profile.
Open the displayed vault URL and follow **Sign in to the vault**, then
**Continue as disposable operator**. Ctrl+C stops the pilot and removes its
temporary configuration, keys and database.

## Configured runtime

Set `OPENPASS_CONFIG_FILE` to an absolute protected JSON file to enable
the HTTPS operator login and managed Key Vault adapters. When omitted,
startup remains a loopback service with agent and operator actions disabled.
See [pilot operations](docs/pilot-operations.md) for the configuration fields,
public OIDC client restrictions, grant source, and qualification boundary.

## Optional openWallet passkey availability

An enrolled adapter passed as `walletLookup` to `createVaultServer` can
advertise `passkey-lookup.v1`. The adapter must authenticate the connected
wallet and map the signed-in openPass actor to the enrolled connection. The
server passes one exact HTTPS site and the selected item's opaque wallet
metadata. It validates response fields and expiry. Lookup, account confirmation
and linking are separate operations. Wallet confirmations can be saved only
for the session, site, item and revisions that requested them.

Open a login detail to see a wallet-confirmed match, a verified absence, or
an unavailable wallet. When prompted, use **Check in openWallet** to confirm
the site account before deciding whether to link. The item stores only
encrypted wallet metadata. Ordinary vault sign-in, password access and
recovery work without the adapter, and the existing manual-link preview
continues to work with legacy providers.

The browser regression runs with a synthetic enrolled adapter by default.
Set `OPENWALLET_FIXTURE_PYTHON` and `OPENWALLET_FIXTURE_ROOT` to a Python
environment and the openWallet lookup branch checkout to exercise the actual
wallet implementation. This test configuration does not register a native
provider or enroll a live wallet.
