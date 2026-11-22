# Key Vault qualification

The approved disposable QA qualification passed on [code commit 7066284](https://github.com/opensoft/openPass-code/commit/70662846fe082c0f169d8cc0666d2213b34041ec). The [qualification receipt](https://github.com/opensoft/openPass-spec/blob/41afa325aced828ee2804bda8a6f3ba63db8d611/specs/001-agent-credential-broker/receipts/key-vault-test.md#kv-05-disposable-azure-audit-correlation-after-ingestion-resumed) records the Key Vault audit correlation and links it to the live operator and custody evidence.

Qualify each target environment separately before a real-account pilot.

In an explicitly approved non-production environment with disposable credentials, verify:

1. The connector reader can retrieve the pinned active version and is denied write and deletion.
2. The enrollment writer can create a version and is denied value retrieval and deletion. The operator and agent identities cannot access the vault directly.
3. A new staged version does not affect exact-version reads until its metadata pointer activates. Missing, disabled, and stale identifiers fail closed.
4. The connector cannot accidentally send a credential to a destination outside its single configured path. Confirm intended network restrictions and operation bounds in that environment.
5. Application audit and Key Vault diagnostics can be correlated by time and operation without revealing secret values. Recovery restores metadata and reconciles current grant state.

Record the exact source commit, authorized environment reference, tested role results, exact-version observations, and any unresolved boundary. Keep subscription identifiers and other non-public environment details in the operator's protected record. The local synthetic suite uses injected SDK clients and does not satisfy this gate.
