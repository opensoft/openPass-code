# openPass pilot Azure deployment plan

**Status** Closed foundation deployed. Host commissioning and target qualification pending.

## Placement and ownership

Use the Opensoft platform QA subscription in West US for a dedicated `rg-opensoft-openpass-pilot` resource group. Brett Heap owns sponsorship, runtime on-call, security review, endpoint scope approval, and stop authority. The single account is the approved dedicated GitHub App installation on `opensoft/openPass-spec` with Metadata read.

## Service mapping

- Single Linux broker service with encrypted managed data disk and SQLite WAL. Terminate TLS on the broker and provide private VPN and workload routes. Use a separate encrypted backup destination with access limited to recovery operators.
- Separate issuer and signer hosts or equivalent workload identity isolation. Use dedicated versioned signing keys and sign-only identities, an authenticated mTLS snapshot feed, and protected service configuration.
- Dedicated secret with separate Key Vault exact-version read and write identities. Provide private access and send custody diagnostics to the authorized QA audit destination. Restrict outbound network access to the approved endpoint origins. Verify private routing, DNS, source paths and negative egress on the target.
- Dedicated protected Actions environment and private single-job runner. Permit dispatch only on protected main with exact workflow and execution pins. Keep the live workload route closed during commissioning.
- Use the existing Azure platform and native Azure CLI and Bicep with organization-owned network controls. Use infra/phase3-foundation.bicep for the sealed vault and identities, and infra/phase3-pilot-network.bicep for a new pilot-only deny-by-default subnet and NSG. These templates represent the closed state. Use controlled changes to open only the approved routes during commissioning. Select the smallest suitable service sizes after checking regional availability and existing limits.

## Execution and validation

1. Reserve the dedicated resource group. Confirm approved network attachment, outbound controls, DNS, identity and CA paths before placing services.
2. Prepare, validate and deploy the isolated environment. Exercise private start, exact-version and negative custody, independent audit data correlation, recovery, and stop with a disposable fixture.
3. After target checks, record Brett's approval for the live window and rollback criteria. Qualify the approved dedicated installation and pin the exact assembly. Run the single account exercise and publish the sanitized closeout receipt.

## Validation proof

Foundation checks on November 28, 2026 passed. Bicep compiled, ARM group validation succeeded, and ARM what-if showed five creates in the dedicated group, consisting of the closed vault and four unprivileged identities. The deployment succeeded. The vault has public network access disabled, default deny, no trusted-service bypass, RBAC, and purge protection. A second Bicep compile and ARM validation and what-if confirmed only a pilot NSG and a new pilot subnet in the selected QA VNet. This deployment also succeeded. The subnet has no hosts and has default outbound disabled. Service routes, hosts, diagnostic destination and account activation are pending.
