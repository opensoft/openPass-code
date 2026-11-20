# Key Vault qualification

Status: pending environment acceptance.

In an explicitly approved non-production environment with disposable credentials, verify:

1. The connector reader can retrieve the pinned active version and is denied write and deletion.
2. The enrollment writer can create a version and is denied value retrieval and deletion. The operator and agent identities cannot access the vault directly.
3. A new staged version does not affect exact-version reads until its metadata pointer activates. Missing, disabled, and stale identifiers fail closed.
4. The connector cannot accidentally send a credential to a destination outside its single configured path. Confirm intended network restrictions and operation bounds in that environment.
5. Application audit and Key Vault diagnostics can be correlated by time and operation without revealing secret values. Recovery restores metadata and reconciles current grant state.

Record the exact source commit, authorized environment reference, tested role results, exact-version observations, and any unresolved boundary. Keep subscription identifiers and other non-public environment details in the operator's protected record. The local synthetic suite uses injected SDK clients and does not satisfy this gate.
