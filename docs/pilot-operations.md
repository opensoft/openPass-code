# openPass pilot operations

## Run the synthetic workflow

Use Node 24.21.0 and npm 11.19.0. In the code feature worktree, run `npm ci`, `npm run typecheck`, and `npm test`. To run the end-to-end case alone, use `node --test tests/acceptance/pilot.test.ts`.

The fixture generates disposable keys, starts one HTTPS status service on loopback, and creates a temporary SQLite store. It opens an operator session from a nonce-bound signed assertion through the trusted application seam. It injects local clients into the production Key Vault adapter. The fixture needs OpenSSL for an ephemeral TLS certificate. No Azure authentication or external service is required. `npm start` without `OPENPASS_CONFIG_FILE` starts a loopback service with its connector and identity integrations disabled. The configured HTTPS runtime has distinct OIDC, workload, grant and Key Vault dependencies. Those dependencies are qualified separately from synthetic tests.


## Configure an approved runtime

Use absolute protected file paths and keep all environment data outside
the worktree. `OPENPASS_DB_PATH` selects the single-instance SQLite file.
`OPENPASS_PORT` selects the loopback listener. `OPENPASS_CONFIG_FILE`
names a JSON object with exactly these top-level fields.

| Field | Contents |
|---|---|
| `operatorOrigin` | The exact HTTPS browser origin. The HTTP Host must match it, and the configured browser origin must reach the loopback TLS listener. |
| `tlsCertFile`, `tlsKeyFile` | Protected PEM file paths for the HTTPS listener. |
| `identity` | The enrolled identity and separate trusted public key sets from `IdentityConfig` in `src/auth/index.ts`. Deploy the configuration and issuer signing key changes together. |
| `oidc` | `issuer`, `clientId`, `authorizationEndpoint`, and `tokenEndpoint`. Issuer and client must match the operator enrollment. Endpoints are fixed HTTPS URLs at the trusted issuer origin. |
| `keyVault` | `vaultUrl`, `readerClientId`, `writerClientId`, and optional `timeoutMs`. The two client IDs select different Azure managed identities. |
| `enrollmentSecretName` | Optional canonical lowercase name of the pre-created disposable Key Vault secret. When set, one enrolled item may use that name in the store. Omit it to generate an independent name for each item. |
| `upstreamOrigin` | The one trusted HTTPS upstream. The operation remains `GET /v1/status`. |
| `upstreamCaFile` | Optional absolute path to a protected PEM CA bundle used only by the status connector for a test upstream with private trust. Omit it to use the runtime’s default CA trust. |
| `grantsFile` | Path to a protected JSON object with `publishedAt` in Unix milliseconds and `grants` mapping issuer IDs to active signed records. The issuer adapter replaces the file atomically, removes revoked grants, and publishes a fresh snapshot even when nothing changes. The broker rereads it and rejects future timestamps or snapshots aged 30 seconds or more. Admission and assignment recheck the snapshot deadline within their transaction. Use synchronized clocks and account for the issuer-to-snapshot propagation interval. |

Register a public OIDC client for the authorization code flow with S256 PKCE
and the exact `operatorOrigin + /auth/callback` redirect. A confidential
client is outside the current adapter's scope. Verify the provider's
ES256 signing configuration, exact client audience and issuer, configured
operator subject, tenant and role before the environment check. Start
sign-in from `/auth/login` or the vault sign-in link.

The process constructs separate Key Vault SDK clients. The Azure environment
must already provide the identities and their approved data-plane roles.
The runtime does not assign roles or create resources. An issuer, runtime
configuration, or vault backed by live services requires separate approved
qualification. To run the local T023 suites, use
`node --test tests/qualification/*.test.ts`.

## Revoke and rotate

Revoke the grant or disable the item through the operator vault. A committed change blocks subsequent admissions. An operation already admitted can finish. Use the request UUID to reconcile a recorded outcome before taking another action.

Supply the replacement via the masked rotation form. openPass writes a staged version, retrieves that exact version, and validates it against the fixed status operation. Activation compares the expected active version and leaves only the winner active. Arrange issuer-side retirement of the prior token once the replacement works. For providers that allow only one token, agree on the issuer-side transition separately.

## Recover interrupted work

After restart, admission records without terminal results become outcomes marked unknown. Reusing the same request UUID will not dispatch again. An interrupted or unconfirmed version write leaves a pending reconciliation record with an opaque version ID. The audit groups its staging and outcome by that ID. A recovery operator must reconcile the store and vault before removing a staged version or activating a replacement. Never use the vault's latest version as a substitute for the active pointer.

Restore metadata and audit together. Reconcile grants and revocation state against their current authoritative source before reopening agent use. Re-establish environment permissions separately from restoring data.

## Qualify Key Vault

Use a non-production vault with soft delete and purge protection. For a shared QA vault, scope the two managed identities to the single disposable secret object and set `enrollmentSecretName` to its name. Use one broker store and one runner for that fixture. A confirmed first validation failure leaves the staged item available for retry with a corrected value. Retry uses the same item and preserves the failed version in the audit. Concurrent attempts and enrollment of an active item return a conflict before writing. If the first write is unconfirmed, reconcile its staged record and the vault before attempting recovery.

Give distinct user-assigned managed identities the necessary exact-version read and secret-write permissions. Give the agent and operator clients no vault data-plane roles. Run the separate checks in [Key Vault qualification](key-vault-qualification.md) before considering a real-account pilot.

## Phase 2 private QA service profile

Run the issuer, wallet signer, broker and ephemeral runner under separate host
and service identities. The workflow on protected `main` offers a hosted
rehearsal, a private OIDC preflight and an exercise. The two private modes
require Brett's approval and the dedicated runner group. Preflight displays
the opaque workload subject and exact revisions. Start a fresh single-job
runner for the later exercise.

Set `OPENPASS_QA_SERVICE_CONFIG` to an absolute protected JSON file for each
issuer and signer. Common fields are `role`, `host`, `port`, `tlsCertFile`,
`tlsKeyFile`, `keyId`, `keyKid`, and `clientId`. Use a versioned Azure
signing key URI and the client ID of that service's dedicated sign-only
identity. Keep configuration, trust, and credentials outside the repo.

- For `role: issuer`, use `dbFile`, `grantBindingFile`, and `clientCaFile`.
  The binding has `tenantId`, `holderRef`, `walletRef`, `compositionId`,
  `itemId`, `grantId`, and `issuedBy`. Run
  `node src/staging/service.ts serve` to provide a fresh signed snapshot per
  broker lookup over mutual TLS. Use a dedicated client CA or pin the broker
  client certificate. The authorized local issuer operator can run
  `node src/staging/service.ts issue <expiry-epoch-ms>` and
  `node src/staging/service.ts revoke` against the same persistent state.
- For `role: signer`, use `workloadPins` with the exact `subject`,
  `workflowSha`, and `executionSha`, plus `assignmentBindingFile`. The file
  has the same tenant, holder, wallet, composition and item fields and the
  live `assignmentId`. Run `node src/staging/service.ts serve`. Remove the
  binding from the signer during teardown.
- For the broker, add `staging.workflowSha`, `staging.executionSha`, and
  `staging.snapshotFeed` with `origin`, `caFile`, `clientCertFile`, and
  `clientKeyFile`. Omit `grantsFile` when using the feed. Pin the issuer
  endpoint certificate trust and retain ES256 snapshot and grant verification
  on every lookup. Provision a distinct staging database and scoped secret.

Provide the runner's local QA CA file and set the approved endpoint and
assignment references as variables on the live GitHub environment. Verify
TLS, GitHub OIDC pins, Key Vault scope, and the operator route before anyone
dispatches an exercise. The run uses one provisioned assignment and returns
the request ID for the independently observed QA receipt.

## Reproduce the D05 federation checks

Use the existing disposable acceptance suites to verify the broker and standalone vault boundaries:

```sh
node --test tests/qualification/phase2.test.ts tests/security/grant-admission.test.ts tests/acceptance/standalone-vault.test.ts
```

The broker fixture uses the GitHub Actions claim verifier with synthetic signing keys, the separately signed grant snapshot and wallet proof, a stubbed exact-version custody client, and a fixture Metadata read. It expects one custody read and one fixed upstream call for the accepted request. A concurrent duplicate returns 409 with zero additional reads or calls. A controlled clock exercises the workload and request-bound proof cutoffs. The audit correlates the admitted and successful events with the same request, assignment, and active version. The standalone HTTPS vault checks that a workload assertion and proof cannot substitute for a human session or invoke broker use through the vault listener. The signed-in vault owner still reads and unlocks the item.

Hosted runs exercise these fixtures without a live account or pilot runner. Use the [live pilot runbook](phase3-pilot-operations.md) for the separately approved target and closeout evidence. Keep passkey custody in openWallet.
