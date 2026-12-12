# Phase 3 single-account pilot operations

The pilot performs only `GET https://api.github.com/repos/opensoft/openPass-spec` using a fresh GitHub App installation with Metadata read on that repository only. Phase 3 expects the current public visibility of that repository. The isolated Phase 2 profile retains its private-repository expectation. Independently verify the pilot App installation and its exact permissions before opening admissions. Brett Heap owns the pilot, runtime on-call, security review, repository scope approval, and stop decision. Follow the placement and prerequisites in the [Azure plan](../.azure/plan.md).

## Prepare the private dispatch workflow

- Use a dedicated private repository in the Opensoft organization. Read back its canonical name, immutable repository ID, and private visibility before enrolling it. Record the approved dispatcher and environment reviewer separately. Confirm the selected review policy permits the intended approval flow while the runner and broker routes are closed.
- Copy the [workflow template](../infra/phase3-pilot-workflow.yml) to `.github/workflows/phase3-pilot.yml` on the dispatch repository's protected `main`. Replace `__DISPATCH_REPOSITORY__` with the exact `opensoft/NAME`, `__DISPATCH_REPOSITORY_ID__` with its repository ID, and `__OPENPASS_CODE_SHA__` with the merged 40-character openPass-code revision from the qualified assembly. Have the operator read back the rendered workflow and all three pins before opening the runner group. The code checkout remains pinned to the assembly-tested revision.
- Under the protected broker `identity.workloadSubject` and signer `workloadPins.subject`, enroll the same immutable subject `repo:opensoft@638385/NAME@ID:environment:openpass-phase3-pilot`. Use the reviewed dispatch commit for both `workflowSha` and `executionSha` in this directly dispatched workflow. The broker and signer require that exact workflow on `main`, private repository visibility, Brett's existing GitHub account ID, and the first attempt on a self-hosted runner. [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc#oidc-token-claims)

After the configuration is installed, read it back using a GitHub CLI session
with read access to the private repository and the organization runner group.
From the openPass code checkout, run this with the approved dispatch and code
revisions and the environment reviewer's numeric GitHub ID.

```sh
python3 scripts/check-phase3-dispatch.py REPOSITORY REPOSITORY_ID DISPATCH_SHA CODE_SHA REVIEWER_ID
```

The command verifies the exact rendered workflow against the template in the
pinned code revision. It checks that the private repository is active and
defaults to protected `main`, that GitHub Actions reports the workflow as
active, and that the deployment approval rule disallows administrator bypass.
It also checks the reviewer, deployment branch, required variable names, and
the runner group's exact scope.
It issues only GitHub GET requests and prints no variable values. A passing
readback covers GitHub configuration. Continue with the private target and
runner qualification before any live dispatch.

### Compare the private target before dispatch

The configuration check also reads GitHub's [OIDC subject settings](https://docs.github.com/en/rest/actions/oidc).
It requires the [default immutable subject](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims)
with the exact owner and repository IDs used by the pilot. An actual signed Actions identity still requires
a protected run.

For preflight, run the same command with `--target-stdin`. Pipe a protected JSON object from the
operator's independent readback. Keep the values out of Git, shell arguments and CI logs.

- `bindings` contains exactly `OPENPASS_BROKER_ORIGIN` and `OPENPASS_SIGNER_ORIGIN` from the
  approved private services, and `OPENPASS_ITEM_ID` and `OPENPASS_ASSIGNMENT_ID` from the broker.
  Check the running signer independently. Do not use the GitHub variables as the comparison source.
- `grant_expires_at` is the assignment deadline from the broker. `token_expires_at` comes from the
  issuance receipt for the exact active version. Supply UTC timestamps ending in `Z`. Never include
  the token, grant assertion or App key.

The preflight checks the same origin and identifier formats as the pilot client before comparing
all four values. Each service needs a distinct canonical HTTPS origin with a private address in
the 10.0.0.0/8 network and an explicit port. Both deadlines must extend past the full job
timeout in the pinned workflow. Recheck before approval if dispatch waits in the queue.
This check cannot detect an early revocation. Verify the current issuer and provider state independently
and keep the approved window, readiness, operator and stop checks in force.

## Commission closed

1. Pin the assembly, broker source, protected workflow and execution revisions. Prepare a private Linux broker with one process, an encrypted persistent data mount and a restart policy. Make the service depend on the mount so it cannot start against an empty fallback directory. Use a private route to its loopback TLS endpoint. Restrict the workload route to the separate pilot single-job runner. Keep it closed until the target is qualified.
2. Provision one dedicated credential secret and separate managed identities for version reads and writes. Give the enrolled operator, GitHub runner, issuer and wallet signer no credential-vault role. Give the issuer and signer different sign-only identities and pinned Key Vault key versions. Do not share host identity endpoints across those roles.
3. Provide protected runtime files on the broker. Set `OPENPASS_DB_PATH` to the absolute path on the mounted disk and `OPENPASS_CONFIG_FILE` to the protected broker JSON. Use the base [runtime fields](pilot-operations.md#configure-an-approved-runtime), with a dedicated `enrollmentSecretName`, GitHub upstream origin, and no `grantsFile`. Add a `pilot` object with `workflowSha`, `executionSha`, and `snapshotFeed` containing `origin`, `caFile`, `clientCertFile`, and `clientKeyFile`. Enroll the operator's exact OIDC subject, client audience and role. Use the environment, issuer, and audiences from `PILOT_TRUST` in `src/staging/profile.ts` and the exact immutable dispatch subject above. Use an empty `workloadJwks.keys` array so GitHub OIDC keys come from the fixed issuer.
4. Start the issuer and signer with `OPENPASS_PILOT_SERVICE_CONFIG` and `node src/staging/service.ts serve`. Use the protected service JSON fields and binding files from the [service setup](pilot-operations.md#phase-2-private-qa-service-profile), with new pilot keys, CA, binding, and issuer database. Use the same immutable dispatch subject and the exact pilot workflow and execution revisions at both the broker and signer.
5. On the approved private dispatch repository, configure the protected `openpass-phase3-pilot` GitHub environment, `main` branch policy, required reviewer, and the four `OPENPASS_*` variables from the workflow after readback. Restrict the pilot runner group to that repository and protected workflow. Provision the private CA at `/etc/openpass-pilot/runner-ca.pem`. Do not place a GitHub App key, installation token, operator credential or vault credential on the runner.

## Replace an expired pilot fixture

The pilot issuer issues one root grant per database. A fresh feed can still carry an expired
assertion. Renewing the upstream token alone cannot extend the grant. The broker records the
issuer revision and digest on durable storage. A second grant at revision 1 conflicts with the
recorded grant, and revision 1 cannot supersede a recorded revocation at revision 2.

1. Keep the workload route closed and the runner offline. Reconcile any outstanding reads.
   Preserve the original broker and issuer databases, credential version identifiers, protected
   logs and backup digests. Never reset the recorded revision or edit the grant in place.
2. Revoke the local assignment and disable the item through the operator controls. If this is the
   recovery drill, complete the [local stop and replay comparison](#check-the-independently-recorded-stop-against-the-replay) first,
   while the signed feed is at revision 1. Record which evidence predates expiry. A denial caused
   by expiry alone cannot prove that the stop blocked an otherwise eligible read.
3. Revoke the old issuer grant and verify a signed revision 2 with no active grant. Only after
   confirming the assignment is revoked and the item is disabled, verify that assigning the
   retired reference to that same disabled item through the authenticated operator route is
   refused. Keep workload ingress closed. Check for HTTP 403, an assignment denial with
   `grant_invalid`, a persisted revision 2 with an empty digest and no new assignment. A 403
   alone does not prove the broker observed the revocation. Reconcile zero new custody reads
   and upstream requests. Independently verify provider retirement, including the exact old
   secret version. Preserve the stopped state and all audit evidence.
4. For the next approved fixture, repeat [closed commissioning](#commission-closed) with separate
   protected storage paths, a fresh issuer signing key and pinned verifier, and fresh item,
   grant and assignment bindings. Keep a single writer. Verify both directions of isolation
   between the earlier and replacement feeds before enabling any workload route.
5. Confirm the signer binding, record the replacement token's exact custody version and compare
   all four dispatch settings against the independent readback. Recheck both expiry deadlines
   before requesting approval. Keep the live run subject to security and window approval.

## Qualify readiness and audit delivery

- Verify the service boots only with the mounted data disk, reaches its private `/healthz` endpoint, and restarts with the same database and stored connector binding. Treat the health response as liveness. Sign in via the actual OIDC callback, check an unauthorized operator is denied, verify issuer mTLS and current signed state, check the signer audiences, and exercise separate exact-version reader and writer permissions with a disposable credential. Test that unauthenticated and wrong-profile uses make no custody read or connector call and verify egress rejects an unapproved destination.
- Before each qualification run, capture an expected custody operation record with UTC interval, managed identity, operation, and object/version in protected evidence. Map the broker's request and opaque version ID to the exact Key Vault version in the protected store. A successful use needs one admitted and one terminal event and one exact-version read by the reader identity. Validation, rotation, and probes produce distinct events. Compare broker sequence, protected journal and cloud diagnostics. For a denial, check there is no admission, custody read or connector call for the request. Use the protected journal for an unattributed refusal.
- Confirm the audit destination is ingesting and has capacity. Measure normal lag and agree on a maximum with the on-call owner before the run. From a separate monitoring path, alert if an expected custody event is missing at that deadline, query access fails, or the source-to-sink checkpoint stops moving. Rehearse by withholding an expected event from the comparison or using an approved isolated collector interruption. Restore normal delivery and reconcile every expected event by identity, operation, exact resource and version, and recorded UTC interval. Retain both the gap detection and recovery records. If any expected event is permanently missing, keep admissions closed and repeat qualification once the evidence path is healthy.

### Reconcile a successful Metadata read

Use the read-only checker with a consistent protected broker snapshot containing the request and its terminal record. Preserve the approved tenant, request, item, assignment, holder, Key Vault origin, reader managed identity client ID, and bounded UTC interval independently of the workload output. Use the historical version bound to the recorded use. A later credential rotation may move the active pointer.

From the independent Key Vault audit query, project the `SecretGet` records in the agreed interval for the selected credential object or the expected reader in the target vault. Retain duplicates and unsuccessful reads. For each record, project its occurrence time in UTC with milliseconds, the caller's application client ID, the request URI with its query removed, and whether the provider recorded success. Preserve the version in the URI and do not infer it from the latest version or the result body. Keep the projection and raw diagnostics in the protected evidence location. [Key Vault audit fields](https://learn.microsoft.com/azure/key-vault/general/logging)

```json
{
  "tenantId": "example-tenant",
  "requestId": "8f9b5d6c-8ef6-477a-9c97-e3fa037f0d6e",
  "itemId": "example-item",
  "grantId": "example-assignment",
  "holderRef": "example-holder",
  "vaultOrigin": "https://openpass-fixture.vault.azure.net",
  "readerClientId": "8483b268-9435-4ce4-b54a-af18adb0834f",
  "windowStart": "2026-12-08T18:00:00.000Z",
  "windowEnd": "2026-12-08T18:00:05.000Z",
  "operatingWindow": { "start": "2026-12-08T18:00:00.000Z", "end": "2026-12-08T18:05:00.000Z" },
  "secretGets": [{
    "at": "2026-12-08T18:00:02.000Z",
    "callerClientId": "8483b268-9435-4ce4-b54a-af18adb0834f",
    "secretId": "https://openpass-fixture.vault.azure.net/secrets/example-item/77777777777777777777777777777777",
    "succeeded": true
  }]
}
```

```text
node scripts/reconcile-phase3-audit.ts /absolute/protected/broker.sqlite /absolute/protected/custody-projection.json
```

The checker emits only a status and, on refusal, a reason. Exit code 0 means one matching broker admission, successful terminal outcome, and successful exact-version read matched. The provider event must fall between the broker admission and terminal times. Exit code 2 means a required record is missing, including when audit delivery is incomplete. Exit code 1 means conflicting or invalid evidence. Run the checker against the withheld projection at the agreed alert deadline and retain the exit code 2 result. After delivery recovers, repeat the same query and retain the matching result and independently verified source-to-sink checkpoint. For live closeout, include `operatingWindow` from the independently approved start and end times. Capture the
whole dedicated broker database after admissions close and in-flight uses reconcile. The checker confirms that
the named request is the only admission in that window, including admissions with failed or unresolved outcomes.
The closeout requires `status: reconciled` and `singleAdmission: true` in the result.
A refused retry remains in the audit and does not count as an admission. The narrower `windowStart` and
`windowEnd` continue to bound the provider evidence for the named operation. For focused rehearsals that omit
`operatingWindow`, a matching result covers the named request.
Continue to use the separate target qualification and operator approvals before opening admissions.

### Watch a protected projection for delivery and recovery

Run the watch from the separate monitoring path. Use the consistent read-only broker snapshot for the approved
request. Write the independently verified scope to the projection before starting. Include the approved
`operatingWindow` for live closeout. Refresh only the custody reads by atomically replacing the projection.
The first wait is the agreed delivery deadline, and the second is the total wait. Both are in milliseconds.

```text
node scripts/reconcile-phase3-audit.ts /absolute/protected/broker.sqlite /absolute/protected/custody-projection.json --watch 600000 900000
```

Retain the incomplete result at the delivery deadline as the gap alert. The watch exits 0 on reconciliation,
including on its final poll. It exits 2 when evidence is still incomplete at the final poll and 1 when the files
become unavailable, the expected scope changes, or the evidence conflicts. Retain the gap and recovery records
and verify the collector's source-to-sink checkpoint separately.

## Back up, restore, and replay

1. Preserve the independent protected revocation and disable record, including the last reconciled broker audit sequence. Reconcile in-flight uses and take a consistent SQLite backup to a newly created directory on protected storage. For example, with the host SQLite CLI installed and the broker database on its mounted disk:

   ```sh
   umask 077
   mkdir -m 700 -- "$NEW_BACKUP_DIR"
   sqlite3 -readonly "$OPENPASS_DB_PATH" ".backup '$NEW_BACKUP_DIR/broker.sqlite'"
   sqlite3 -readonly "$NEW_BACKUP_DIR/broker.sqlite" 'PRAGMA integrity_check; PRAGMA foreign_key_check;'
   sha256sum -- "$NEW_BACKUP_DIR/broker.sqlite"
   ```

   Use operator-controlled paths without quotes or newlines. Require the integrity check to return exactly `ok` and the foreign key check to return no rows. Preserve the backup and checksum together under approved access. Copying only the live main SQLite file while WAL is active can miss committed changes.

2. Block the workload route and stop the broker. Verify the backup digest and integrity. Restore into a fresh protected database path on the durable mount. Retain the prior database and its sidecars for incident evidence. Start the broker with operator access only, then replay every post-backup revoke or disable through the operator controls and reconcile current issuer state.
3. Confirm the active opaque version maps to the expected enabled provider version. Reconcile all unconfirmed writes and interrupted admissions. Use the authoritative issuer state and provider records to resolve ambiguity. An admission marked unknown can have reached the upstream. Never rerun it as a new use without reconciling its recorded request ID.
4. From a designated protected route, prove the revoked assignment is denied with zero custody reads and connector calls. Restore live workload routing only after the checks pass and the open pilot window is recorded.

### Check the independently recorded stop against the replay

Before revoking the issuer grant, take three consistent SQLite backups with the procedure above.
Use the last active backup before the stop, a backup of the original stopped broker after all
in-flight requests finish, and a backup of the restored broker after replay. Retain their SHA-256
digests in the protected operations record as each backup is created. Keep each original and its
SQLite sidecars intact. Run this comparison on standalone backup copies with absolute paths.

```sh
node scripts/verify-phase3-replay.ts \
  "$ACTIVE_BACKUP" "$ACTIVE_SHA256" \
  "$STOPPED_BACKUP" "$STOPPED_SHA256" \
  "$REPLAYED_BACKUP" "$REPLAYED_SHA256"
```

Use this check for the single-assignment pilot with the issuer still at revision 1. The same operator
must revoke the assignment and then disable the item on each broker. The verifier checks the backup
history, exact version mapping, issuer watermark, terminal records and independent stop events.
Each admission must name the assigned holder and the version active at that audit sequence.
It must follow assignment and precede grant expiry and the stop. A previously admitted read can
finish after rotation or the original stop. The restored broker must admit no new
uses. Keep admissions closed if the verifier exits nonzero or any input is uncertain.

The `stop-replayed` receipt covers the local broker records. Independently verify a fresh signed feed,
the exact version at the provider, denied use with zero custody or upstream calls, and retirement at
the issuer and provider. The receipt gives no permission to open the workload route.

## Rotate, stop, and close

- Issue a replacement installation token with the same exact repository and Metadata permission. Use the masked operator rotation form. Enroll before the current token expires. Confirm the active pointer changed only after validation, assert one successful request used the replacement exact version, and explicitly revoke the previous token at GitHub. Verify provider rejection of the retired token and retire its vault version. Apply the same provider-side retirement to the last token at close.
- Roll back for wrong scope, identity, or version, unexpected upstream traffic, unavailable audit or grant source, unreconciled restored state, or inability to stop. Revoke the broker assignment and disable the item, close the workload route, revoke the issuer grant and retire the GitHub token, and remove temporary credentials, signing access, and runner access. Check broker audit for zero admissions after the committed revoke and reconcile all pre-existing admissions to terminal results or documented unknowns with protected corroboration. Escalate an unresolved unknown before reopening.
- Keep a sanitized receipt with the exact assembly and leg revisions, workflow run and job, provider scope and protected evidence references, readiness and gap-recovery outcomes, backup and replay result, rotation and retirement result, operating window, stop result, and Brett's decision. Keep tokens, keys, raw cloud events and endpoint configuration in protected storage.
