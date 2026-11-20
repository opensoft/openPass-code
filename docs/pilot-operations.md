# openPass pilot operations

## Run the synthetic workflow

Use Node 24.21.0 and npm 11.19.0. In the code feature worktree, run `npm ci`, `npm run typecheck`, and `npm test`. To run the end-to-end case alone, use `node --test tests/acceptance/pilot.test.ts`.

The fixture generates disposable keys, starts one HTTPS status service on loopback, and creates a temporary SQLite store. It opens an operator session from a nonce-bound signed assertion through the trusted application seam. It injects local clients into the production Key Vault adapter. The fixture needs OpenSSL for an ephemeral TLS certificate. No Azure authentication or external service is required. `npm start` starts an unconfigured loopback service with its connector and identity integrations disabled. The production operator OIDC callback, workload issuer, and current grant resolver still need environment integration.

## Revoke and rotate

Revoke the grant or disable the item through the operator vault. A committed change blocks subsequent admissions. An operation already admitted can finish. Use the request UUID to reconcile a recorded outcome before taking another action.

Supply the replacement via the masked rotation form. openPass writes a staged version, retrieves that exact version, and validates it against the fixed status operation. Activation compares the expected active version and leaves only the winner active. Arrange issuer-side retirement of the prior token once the replacement works. For providers that allow only one token, agree on the issuer-side transition separately.

## Recover interrupted work

After restart, admission records without terminal results become outcomes marked unknown. Reusing the same request UUID will not dispatch again. An interrupted or unconfirmed version write leaves a pending reconciliation record with an opaque version ID. The audit groups its staging and outcome by that ID. A recovery operator must reconcile the store and vault before removing a staged version or activating a replacement. Never use the vault's latest version as a substitute for the active pointer.

Restore metadata and audit together. Reconcile grants and revocation state against their current authoritative source before reopening agent use. Re-establish environment permissions separately from restoring data.

## Qualify Key Vault

Use a dedicated non-production vault with soft delete and purge protection. Give distinct user-assigned managed identities the necessary exact-version read and secret-write permissions. Give the agent and operator clients no vault data-plane roles. Run the separate checks in [Key Vault qualification](key-vault-qualification.md) before considering a real-account pilot.
