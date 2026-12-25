# Standalone vault backup and recovery

This runbook covers the standalone SQLite vault initialized by the current openPass service. It backs up personal and shared vault ciphertext, wrapped keys, revision history, attachments, collections, and the database audit. Keep the provider configuration, TLS material, recovery private key, and operations receipts in their approved stores. Passkey storage remains in openWallet.

## Establish recovery key custody

Create a dedicated RSA recovery key pair on the protected recovery host. For example, on a POSIX host with OpenSSL:

```sh
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out /protected/recovery/vault-private.pem
openssl pkey -in /protected/recovery/vault-private.pem -pubout -out /protected/transfer/vault-public.pem
```

Give the backup operator the public PEM and access to the vault database and private staging directory. Keep the private PEM with the recovery operator under the host's file access controls. Use an RSA key of 3072 to 4096 bits. Retain the private key for as long as its backups are retained. The backup key unlocks the outer archive. Vault users still need their own matching passphrase or shared unlock code for content.

## Create a consistent backup

Run from the code checkout with the repository's Node version. Use existing protected directories, absolute paths, and a filesystem that supports hard links. On Windows, use an NTFS directory with the appropriate access control list. On POSIX, use a directory restricted to the operator. The command creates and cleans up a private staging directory beside the target.

```sh
npm run vault:backup -- create /protected/vault/live.sqlite /protected/backups/vault-2026-12-03.opb /protected/transfer/vault-public.pem
```

The command uses SQLite's online backup API, validates the consistent snapshot, and encrypts it with a fresh AES-256-GCM key wrapped to the recovery public key with RSA-OAEP-SHA-256. It prints the SHA-256 of the exact encrypted file. Record that digest, the database identity, time, and code version in the protected backup inventory. Keep the receipt in a trusted location separate from the archive. The expected digest identifies the chosen backup even though any holder of the public key can create another encrypted file.

## Stage and release a recovery

1. Select the backup and its SHA-256 from the protected inventory. Create the restore on a fresh path. Preserve the original database and its journal or WAL files for recovery evidence.
2. Confirm that the restore receipt says `pending`. Review the retired-access counts. Match the restored issuer, tenant, and subject mappings to the current approved configuration. Reconcile post-snapshot changes and the current travel, family, organization, directory, partner, sharing, and recovery access decisions before directing clients to the restored service.
3. Release the restore using the same protected digest. Start the service with its approved configuration pointing to the recovered database. Use the existing loopback service to verify access with eligible owners. Each restored vault owner starts in personal travel mode. Apply the current managed restrictions before owners turn off the personal hold.
4. Verify the expected revisions, attachment, and collection with an eligible account and its snapshot-era passphrase. Enroll new offline devices, issue new links, reconnect wallet passkey references, reassign approved members, approve partner integrations again, and activate new recovery kits as needed. Record the verification and cutover decision with the backup receipt.

```sh
npm run vault:backup -- restore /protected/backups/vault-2026-12-03.opb /protected/recovery/recovered.sqlite /protected/recovery/vault-private.pem <trusted-sha256>
npm run vault:backup -- release /protected/recovery/recovered.sqlite <trusted-sha256>
```

Replace `<trusted-sha256>` with the lowercase digest. Restore requires the authenticated archive and a matching receipt. It refuses existing destinations and SQLite sidecars. The service refuses to open a staged database until the operator releases its recorded hold. Repeating release with the original digest keeps the first release time.

### If a restore stays on hold

- If the digest does not match, check the archive and the receipt in your protected inventory. Use the receipt for the exact archive you staged.
- If the recovery host clock is behind the recorded staging time, check the clock before retrying release.
- If openPass reports a missing or invalid receipt, preserve the affected database for review. Stage the verified archive at a fresh path and repeat the access checks before release. Never edit the receipt or the database header to clear a hold.

New restores carry a SQLite file identifier so openPass can detect a lost receipt table. Older restores depend on the table alone. If an older copy has lost the entire table, openPass cannot distinguish it from an ordinary database. Use a fresh restore from the verified archive in that case. Keep database write access restricted and retain the independent backup inventory.

### Access to reconcile after recovery

Restore retires recorded offline enrollments, shared memberships, family memberships, invitations, and benefit links, organization group memberships, item links, and emergency kits and requests before publishing the recovered database. Organization group definitions and vault policies stay in force. The snapshot retains its redacted event history and the protected family benefit audit. Obtain a fresh offer and personal acceptance to restore sponsorship. A subscriber cursor for an event created after the snapshot is unavailable on the restored database. Directory-managed accounts start suspended. Use a higher directory revision to reconcile approved access before service cutover. It assigns a fresh rotation generation to invalidate signed key updates from before recovery. Current client sessions are established again through the configured provider. Restored owners unlock using the passphrase or shared code that matched the snapshot. A disconnected or copied client can retain material it obtained previously. This workflow covers a standalone service recovery drill. Scheduling, off-site copy management, external key service integration, and production cutover qualification remain separate.

## Recover after suspected personal vault data-key exposure

Use the [emergency kit](standalone-vault.md#set-up-and-use-an-emergency-kit) for a lost passphrase. Suspected data-key exposure requires a separate cutover with the vault owner and recovery operator.

1. Isolate the old service and retire its active sessions. Reconcile directory and identity-provider access, including any suspected provider sessions. Select the latest trusted encrypted backup and its separately recorded digest. Account for changes after the backup and preserve the old database, journals, and backups in protected incident storage.
2. On the protected recovery host, confirm the full personal vault ID against the issuer, tenant, and owner in the incident record. Have the owner enter the snapshot passphrase and a new, unique passphrase at the attended terminal when prompted. Save the new passphrase securely before starting. The prompts hide input and the command's output contains a receipt with ciphertext record counts.

   ```sh
   npm run vault:backup -- incident-restore /protected/backups/incident-source.opb /protected/recovery/incident-stage.sqlite /protected/recovery/vault-private.pem <trusted-sha256> <personal-vault-id>
   ```

   The command stages a new database on a fresh path. It applies the standard restore access retirement to the snapshot and rotates only the selected personal vault's data key and rotation signer. Retained item versions, attachments, collections, and migration receipts are re-encrypted, including material in archived or trashed items where it is still retained. Before publishing, SQLite rebuilds the staged file to discard unused pages that may contain earlier ciphertext. Allow enough free space for this rebuild, which can require up to twice the database size. A failure leaves the original archive intact and publishes no restored database. The staged database remains held for recovery review.
3. Create a fresh encrypted backup from the held database and record its digest. Restore that archive to a separate verification path and release that copy only for an isolated service. With the reconciled owner account, check a retained login version, attachment, and collection using the replacement passphrase. Verify the old passphrase is rejected and the old emergency kit and offline devices are retired. Use the [incident-restore acceptance test](../tests/acceptance/standalone-vault-backup.test.ts) for the synthetic check that the previous data key also fails to decrypt the re-encrypted records.
4. On the approved replacement service, activate a new emergency kit with the owner. Save the kit outside openPass and verify the activation. Rotate affected passwords, API credentials, and recovery codes at each relying service. Save replacements in the new vault and verify each relying service rejects the retired credential before reopening access.
5. Record the source and replacement backup digests, the targeted vault, the verified recovery and relying-service results, the old-copy retention decision, and the cutover approval in the protected incident record. Treat prior backups, cached ciphertext, and copied plaintext as exposed material within the incident scope.

## Rehearse owner verification after a data-key change

From the code repository root, install the locked dependencies and the
Playwright Chromium build used by the test workflow. Run
`node --test tests/browser/incident-restore.mjs`. To use installed Edge or
Playwright Firefox, set `OPENPASS_TEST_WALLET_BROWSER` to `msedge` or
`firefox` for that command.

The [browser test](../tests/browser/incident-restore.mjs) uses temporary
databases, a loopback provider and synthetic accounts. It runs once without
openWallet and once with an enrolled adapter offline. It uses four fresh owner profiles
and one offline profile that returns after recovery.

1. The owner saves a collection, two versions of a login with distinct
   attachments and an emergency kit. A separate loopback HTTPS service
   issues a password, an API credential and two one-time recovery codes.
   The owner saves them as a login, a secure note and a recovery-codes
   item before backup. The owner enrolls a second browser and checks the
   saved login while disconnected. The test rotates the data key during
   restore, verifies retirement of that browser and the kit, backs up the
   held database and restores the new backup to a separate verification path.
2. The owner clears the personal travel hold on the verification copy.
   The previous passphrase fails and the old kit is gone. With the
   replacement passphrase the owner opens the saved collection, checks
   the current login and file, then restores the first version as a new
   revision and checks that file too. The owner activates a fresh kit.
3. After service restart, the owner recovers using the new kit and verifies
   the restored login, attachment and version number again.
   The service still accepts the original values read from the recovered
   vault. The first recovery code works once. The operator replaces the
   credentials at the service and verifies rejection of the old password,
   API credential and unused recovery code. The owner updates the vault
   items through the editor, using **Edit protected fields** for the note
   and recovery codes.
4. Restart the verification vault and unlock it in a fresh profile. The
   test checks that the service accepts the replacements read from the
   saved items, still refuses the retired values and accepts a replacement
   recovery code only once.
5. Return to the enrolled browser. After it receives a sign-in refusal
   from the restored service, disconnect and reload the offline page.
   It must keep the login hidden and offer no offline unlock. Sign in
   again and try the old passphrase. No enrollment should occur. Use
   the current passphrase to enroll explicitly and verify a different
   enrollment ID. Disconnect again and verify the restored login value.

This checks the browser after it contacts the restored service. Until a
disconnected browser learns of a change, its previous offline window can
remain valid. Treat old copies according to the incident retention policy.

The [test service](../tests/fixtures/incident-service.mjs) stays on
loopback and holds only synthetic, in-memory state. It runs independently
of the vault through both restarts. The automated test runs the backup
command to create both archives, restore the verification copy and release
it. The test checks the two archive digests and confirms that the original
receipt cannot release the verification copy. It also checks that the
incident command rejects non-terminal input before creating a database.
The automated test then uses the library for the incident step.

### Rehearse the terminal prompts

Use a terminal in the code repository, the same browser setup and a private
temporary directory on a filesystem that supports hard links. Run the file
directly so the incident command can ask for hidden input.

```sh
node tests/browser/incident-restore.mjs --terminal
```

For each of the two wallet conditions, enter two different disposable
passphrases of 16 to 256 characters. The test uses the first to create a
synthetic vault. When the incident command asks for the previous
passphrase, enter the first one again. Enter the second one at both new
passphrase prompts. Never use a real vault passphrase for this test.

Expect two passing cases. The test opens only the released verification
copy. It confirms that the incident database remains held and removes the
temporary files after each case. The exercise uses one test operator and
local fixtures. A deployed cutover still requires the owner and recovery
operator, credential rotation at the affected services and approval to
reopen access.
