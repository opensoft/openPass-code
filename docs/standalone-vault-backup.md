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

Replace `<trusted-sha256>` with the lowercase digest. Restore requires the authenticated archive and a matching receipt. It refuses existing destinations and SQLite sidecars. The service refuses to open a staged database until the operator releases its recorded hold.

Restore retires recorded offline enrollments, shared memberships, family memberships, invitations, and benefit links, organization group memberships, item links, and emergency kits and requests before publishing the recovered database. Organization group definitions and vault policies stay in force. The snapshot retains its redacted event history and the protected family benefit audit. Obtain a fresh offer and personal acceptance to restore sponsorship. A subscriber cursor for an event created after the snapshot is unavailable on the restored database. Directory-managed accounts start suspended. Use a higher directory revision to reconcile approved access before service cutover. It assigns a fresh rotation generation to invalidate signed key updates from before recovery. Current client sessions are established again through the configured provider. Restored owners unlock using the passphrase or shared code that matched the snapshot. A disconnected or copied client can retain material it obtained previously. This workflow covers a standalone service recovery drill. Scheduling, off-site copy management, external key service integration, and production cutover qualification remain separate.
