# Standalone personal vault

The first Phase 5 slice runs the human vault as a separate HTTPS service. It uses a configured OpenID Connect provider for sign-in and a local vault passphrase for decryption. Create one personal vault per allowed account. Save, search, edit, trash, and restore logins, secure notes, identities, software licenses, shipping addresses, payment cards, one-time codes, recovery codes, and documents. Reveal protected fields on request. These browser flows have no openWallet dependency. The separate openWallet provider owns passkey storage and first-party passkey ceremonies.

For first-use steps, help with sign-in and recovery, and escalation, use
[standalone onboarding and support](standalone-support.md).

## Start on a development machine

Use the Node and npm versions in this repository. Install dependencies with `npm ci`. Create a disposable public OIDC client using authorization code with PKCE S256, a single audience, and ES256 ID tokens. Register the exact callback `https://127.0.0.1:8443/auth/callback`. Use the issuer's actual HTTPS endpoints and a public ES256 key pinned by its `kid`. Use an HTTPS certificate trusted by the browser and valid for 127.0.0.1.

Save a JSON file outside the repository with these fields. Replace example values with your disposable setup and use absolute native file paths.

```json
{
  "origin": "https://127.0.0.1:8443",
  "certificatePath": "/absolute/path/vault-cert.pem",
  "privateKeyPath": "/absolute/path/vault-key.pem",
  "dbPath": "/absolute/path/standalone-vault.sqlite",
  "oidc": {
    "issuer": "https://identity.example/realms/development",
    "clientId": "openpass-personal-vault",
    "authorizationEndpoint": "https://identity.example/realms/development/protocol/openid-connect/auth",
    "tokenEndpoint": "https://identity.example/realms/development/protocol/openid-connect/token",
    "jwks": {
      "keys": [
        { "kty": "EC", "crv": "P-256", "kid": "development-key", "x": "PUBLIC_X", "y": "PUBLIC_Y" }
      ]
    }
  },
  "accounts": [{ "tenant": "development", "subject": "EXACT_OIDC_SUBJECT" }]
}
```

Set `OPENPASS_VAULT_CONFIG_FILE` to the absolute configuration path and run `npm run vault`. Visit the configured HTTPS origin in a recent browser with Web Crypto support. Use a separate database file and browser origin from the existing workload broker. Use disposable credentials until the foundation design and release acceptance are complete.

For an opt-in standalone Personal registration service, set `"personalRegistration": true` in the protected configuration. The initial `accounts` array may then be empty. A visitor must choose **Create a Personal account**, confirm on the next page, and complete primary OIDC sign-in before openPass records a new, isolated account. Ordinary sign-in does not register an account. The new account has no organization, directory, or shared-vault authority; the visitor creates its vault and passphrase separately. The registration binding uses the provider's exact issuer and subject, not an email address or domain. Back up the database before replacing the service, because it holds these bindings. To stop new registrations, set `personalRegistration` to `false`; existing registered accounts can still sign in. Keep this setting off for a deployment limited to preconfigured accounts.



## Upgrade from v0.2.0-alpha

This guide covers rehearsal of the standalone beta candidate. Use a
disposable vault first. The [alpha source](https://github.com/opensoft/openPass/releases/tag/v0.2.0-alpha)
and a local candidate were tested with the same account and database.
The paired upgrade checks used Chromium with simulated Android keys.
The table lists the clients to qualify. Release approval, signed device
checks and distribution remain open.

### Client scope and known limitations

| Client | How to open Personal | What to check after upgrading |
| --- | --- | --- |
| Web vault in Chromium, Edge or Firefox | Sign in with the configured provider, then enter the vault passphrase. | Open the saved login and check its version. A browser can approve another device when trust is enabled. |
| [Windows](windows-desktop.md) and [Linux](linux-desktop.md) desktop launchers | Use the dedicated Edge or Chromium window and the vault passphrase. | Confirm the configured HTTPS address and the expected account. |
| [Android Home Screen app](mobile-vault.md) | Use the vault passphrase in the installed web app. | Confirm the provider returns to the vault. Managed installation depends on device policy. |
| [Android Vault](../clients/android-vault/README.md) | Use a passphrase or, on an enrolled and supported device, a fresh fingerprint or device PIN. | Check the Android return link, the existing registration, cancellation, and lock behavior. |
| [Android Autofill](../clients/android/README.md) | Select a separately imported login through the system picker. | Test with a disposable login. The import does not enroll an Android Vault device. |
| Browser extension | Unlock the matching web vault, then use the extension for the current site. | Verify save, update and fill in the test package. The Chrome Web Store listing is still a draft. |

The alpha Android client lacks a separate **Verify device** option.
The older interface supported device unlock in the simulated upgrade. For independent verification use the
updated Android Vault app on hardware that supports the protected keys.
If the app reports unsupported hardware, use the passphrase. Android
version alone does not establish eligibility. Apple clients are deferred.
Standalone access works without openWallet. Passkey storage stays in openWallet.

### Rehearse an in-place upgrade

1. Record the approved source revisions, artifact checksums, HTTPS origin,
   provider and account mapping, database location and Android signing
   identity. Keep site configuration and keys outside the source tree.
   On the test account save a login, note its revision, activate an emergency
   kit and approve a phone. Check both passphrase and device access.
2. Finish pending edits and sync any offline changes. Arrange a maintenance
   window, pause writes and [create an encrypted backup](standalone-vault-backup.md#create-a-consistent-backup).
   Record the trusted digest separately. Verify recovery on a separate
   path before relying on the backup. Protect the original database and
   its SQLite side files together.
3. Stop the old service. In the candidate code directory use the repository's
   Node and npm versions and run `npm ci`. Check `OPENPASS_VAULT_CONFIG_FILE`
   against the existing configuration, especially the origin, issuer, tenant,
   subject and `dbPath`. Start one service with `npm run vault`. Keep the
   same database for an in-place upgrade.
4. Reload and sign in again. Expect **Unlock your vault** for an existing
   account. If you see **Create your personal vault**, stop before entering
   a new passphrase. Verify the account, provider, origin and database path
   with the operator. A missing vault is a reason to investigate.
5. Check the existing login and revision using the passphrase. Update the
   Android Vault app in place using the approved signing identity. Preserve
   app storage. Confirm the existing device appears once. Cancel a prompt
   and verify Personal stays locked. Verify the device, open Personal with
   a fresh prompt, then lock it. While authorized, **Device verified** should
   stay green through the next 15-second check. Repeat after the five-minute
   idle lock. Disconnecting should clear verification.
6. Record the results against the exact candidate before resuming writes.
   Use a separate rehearsal for emergency recovery. It changes the
   passphrase and retires device trust.

### If an upgrade fails

Stop writes and preserve the original files and the failed candidate for
investigation. Keep the previous service and backup available. Avoid starting
older code against a database changed by a newer build without confirming
compatibility. Follow the [restore procedure](standalone-vault-backup.md#stage-and-release-a-recovery)
on a fresh path, reconcile changes since the snapshot and review the hold
before release. Use the snapshot-era passphrase. Expect the personal travel
hold and re-enroll trusted devices after recovery. Restoring a backup and
opening the original database in place have different effects on device trust.

For a return to the service at `ef0159c`, first verify that the
account-aware build completed startup. It marks grants from the early
account preview so the older service can distinguish them from existing
vault-only approvals. Stop the service before switching versions. The older
service cannot verify account devices. Expect a fresh sign-in and use the
vault passphrase for any linked device. A prior vault-only approval can
still work under its original conditions. After upgrading again, verify
the account device before using any retained Personal approval. Removal
and emergency recovery still retire the affected grants.

Keep the account-aware backup tools. The older backup utility rejects
the additional account device table. Never drop that table to make a
backup pass. The [local rollback test](../tests/qualification/android-vault/README.md#account-device-rollback)
covers one service revision and simulated phones.

## Require provider MFA and lock the vault

Use the identity provider to configure the approved MFA or passkey sign-in flow and its authentication context class. Set the optional `oidc.requiredAcrValues` array to the exact values this issuer returns for those flows. For example, use `["urn:example:assurance:phishing-resistant"]` only when your provider is explicitly configured to return that value for the approved flow. The array accepts one to eight distinct values. Omit it to use the original OIDC sign-in policy.

With the option set, openPass requests the configured `acr_values` and a `max_age` of 300 seconds. It accepts only a verified ID token with an approved `acr` and a signed `auth_time` inside that window. Confirm the issuer maps each accepted class to the intended method before enabling it. The provider handles registration, MFA prompts, and authentication. Passkeys held by that provider can be used for account sign-in. openWallet remains the storage provider for passkeys managed through the openPass integration.

The online and offline vault views lock after five minutes without keyboard, pointer, or input activity. This clears the working key and visible sensitive fields. Unlock with the vault passphrase again. The online session still has its original absolute expiry. **Sign out** closes the current online session, clears open vault tabs in the same browser profile, and suspends its offline unlock while keeping encrypted drafts. Other profiles have independent sessions. A disconnected browser can only learn about a remote session change on reconnect.

When you choose **Sign out** in a personal or shared vault, both views lock
immediately. Wait for **Signed out of openPass** before leaving the browser.
That message confirms the service response and the offline storage check.
If either check fails, the vault stays locked and the page explains which
step failed. If the initiating tab closes before it can report the result,
the other tab offers sign-in again after 20 seconds and says that sign-out
could not be confirmed. On a shared computer, reconnect, sign in again
and repeat sign-out until you see confirmation.

## What vault storage can see

The browser creates a random AES-256 vault key. It wraps the key using AES-GCM with a key derived from the vault passphrase and a unique salt. The browser imports the working key as non-extractable. The item title, type, fields, tags, favorites, collection contents, attachment filenames, and attachment bytes are encrypted before upload. Authentication binds each ciphertext to its vault, record, revision, and field group as applicable. The configured identity provider handles sign-in, while the vault passphrase unlocks the encrypted records.

The service and its SQLite copies retain wrapped keys, ciphertext, and the metadata needed to authorize and manage stored records. This includes owner and tenant identifiers, item identifiers, revision and lifecycle state, ciphertext sizes, and audit events. The storage-only test checks the live database, its write-ahead log, and a consistent SQLite snapshot, and opens a representative snapshot with the owner passphrase as a control. The Chromium test also checks offline storage and the service worker cache. These development checks cover access to stored data. A compromised client or someone who can change the JavaScript delivered to it can observe data when the client unlocks it.


## Recover a standalone vault database

Use the [encrypted backup and recovery runbook](standalone-vault-backup.md) to take a consistent live database snapshot and stage a restore on a fresh path. Backup operators receive the recovery public key. Restore operators need the separate private key and the backup's protected SHA-256 receipt. Users unlock with the vault passphrase that matches the restored snapshot.

## Change the vault passphrase

Use a vault passphrase distinct from the password for the configured identity provider. For a newly created personal vault, unlock it and open **Change vault passphrase**. Enter the current passphrase, enter and confirm the new one, then choose **Save vault passphrase**. Sign in as usual and use the new passphrase on each browser.

The browser rewraps the existing vault key with a fresh salt and nonce. The server requires a current vault-owner session and a signed replacement for the current key generation. The browser keeps the signing key encrypted under the vault key. Item records, history, and encrypted drafts keep their existing data key.

A connected offline profile must unlock with the new passphrase after it detects the replacement. It can then sync preserved edits. Cached copies and backups made before the change can still be opened with the previous passphrase. An older vault created before rotation was available keeps its existing unlock flow. Rotation enrollment for these older vaults and full data-key replacement remain open. Changing the passphrase through this form preserves an active emergency kit.

## Work with typed items

Choose **New item** and an item type. Secure notes store up to 4,000 characters of plain text. An identity stores names, a birth date, email, and phone. A software license stores a license key and can also store the product version, registered email, and download page.

The item view shows a type and title. Select **Reveal protected fields** to read a note or the protected identity or license fields. In the editor, **Edit protected fields** loads saved values for deliberate editing. Changing the title alone preserves the protected values. Use **Version history** to recover a prior version, including after moving an item to trash.


## Share a login vault

1. Sign in with a configured account and choose **Shared vaults → Create a shared vault**. Generate the unlock code and keep it in a secure place before creating the vault.
2. Unlock the new vault with its code and open **Manage members**. Enter a configured OIDC subject from the same tenant and assign **Editor**, **Viewer**, or **Guest**. Share the unlock code with that person through a trusted channel separately from membership setup.
3. The member signs in as that subject, selects the assigned vault, and unlocks it with the code. Use the eight-character vault reference in the picker to distinguish vaults.

An owner can manage roles, read logins, and save changes. Editors can create and edit logins. Viewers and guests can read and reveal passwords. A dedicated guest account must have `"sharedGuest": true` in the protected account configuration. It can have one active guest membership and opens the Shared vaults screen after sign-in. Existing configured accounts continue as regular accounts when the setting is omitted. The guest can be subject to managed travel as a member and has no personal vault or administrative operations.

Choose **Remove** beside a member to stop their online access and pause writes. Losing access through an organization group or directory suspension also pauses writes. An open shared vault rechecks membership every 15 seconds while idle, as well as before revealing or saving a password. When access ends or the key changes, the browser clears the working key and visible values.

A shared vault locks on disconnect. If the browser misses the notification
but changes its network status to offline, interacting with the open vault
locks it before the next access check. This also clears any unsaved changes.
Reconnect and enter the shared unlock code again to continue.

With the vault unlocked, the owner opens **Rotate shared vault key**, generates a replacement code, and saves it securely before selecting **Rotate key**. Keep the previous code until the rotation is confirmed. openPass re-encrypts the current logins and resumes writes after it commits all replacements and the new key together. Share the replacement code through a trusted channel with current members only. The audit records the rotation outcome. A restored shared vault also requires rotation before writes resume. Treat copies and values retained under the previous key as potentially exposed.

Shared vaults are online and cover current login revisions. Shared item history, scoped links, recovery, offline copies, autofill and native clients remain open. Personal vault workflows continue standalone and passkeys stay in openWallet.

## Share one personal login with a link

1. Unlock your personal vault and select an active login. Open **Item links** and enter the recipient's configured account subject. Choose 5 minutes, 1 hour, 1 day, or 7 days.
2. Choose **Create item link**, copy the full link from the result, and send it privately. The browser shows the link when it is created. The item history shows its metadata after you leave the item.
3. The recipient opens the link and chooses **Reveal shared login**. If prompted, sign in with the receiving account in the new tab, then return to the original tab and reveal the login.

The link shares an encrypted copy of the current login revision. Edit the item and create a new link to share an updated copy. The recipient must be another configured regular account in the same issuer and tenant. The decryption key stays in the link fragment and the receiving page's memory. Browser storage, the service, and the identity provider receive no copy of that key.

Use **Item links → Refresh link history** to see the recipient, revision, expiry, status, and ciphertext delivery count for the selected item. Choose **Revoke link** to end future delivery. Archiving or moving the source item to trash also retires its active links. Restoring the item leaves those links revoked. A receiving page clears open values when its timer expires or it observes revocation. A recipient can keep a copy they previously saved.

This Chromium development slice covers one recipient and one login copy at a time. External recipients, other item types, shared-vault items, and native clients remain open. Passkeys stay in openWallet.

## Import and export personal records

Unlock your personal vault and open **Vault migration**. Choose a UTF-8 password CSV or openPass version 1 JSON file and select **Import vault records**. Each run shows an outcome in source row order. A successful retry skips matching items and keeps existing records and edits.

- Password CSV requires `Website` or `URL`, `Username`, and `Password` headers. It also accepts `Title` or `Name`, `Favorite`, `Archived`, and comma-separated `Tags`. Rows with a populated extra field, such as a note or one-time-password setup value, are reported for review and remain in the source file. Archived rows stay in the source until restored.
- The openPass JSON format uses `{"format":"openpass-vault-migration","version":1,"items":[...]}`. Item records use `summary` and `secret` objects. Supported records include logins, secure notes, identities, software licenses, shipping addresses, payment cards, one-time code setup, and recovery codes.
- Each import file can contain up to 1,000 records and 4 MiB. The development vault has a 100-item limit. Keep the source file until you've reviewed the outcomes.

To export, enter your current **vault passphrase** in the same panel and choose **Download plaintext JSON**. The browser writes the file locally with readable passwords and other exported secrets. Store it privately and remove it when finished with the migration. The report lists omitted records. An import into another personal vault uses the same JSON file.

If the vault changes during export, openPass cancels the download. Lock and unlock Personal to review the latest items, then enter the current vault passphrase to export again. If openPass cannot confirm the export, check your connection and retry. A file you already downloaded stays on your device even if you later change or remove an item.

This slice covers current personal records. Documents and attachment-bearing records, archived and trashed records, item history, shared vaults, 1PUX archives, and native clients require separate migration paths. Passkeys stay in openWallet.

## Check credential health

Unlock the online vault, open **Credential health**, and select **Scan logins**. The browser checks active login items for short or easily guessed passwords, exact password reuse, and dates that have passed or are coming up within 30 calendar days. To track a known password expiry, set **Password expires on** in the login editor. Earlier logins can still be scanned without a date. Select a finding's item title to review the login, then scan again after making changes.

To add website checks, select a trusted local JSON file up to 1 MiB before scanning. For example, this test catalog describes a fictitious site.

```json
{
  "version": 1,
  "asOf": "2025-12-31",
  "sites": [
    { "host": "accounts.example.test", "breachedOn": "2025-11-05", "mfa": true, "passkeys": true }
  ]
}
```

Supply an exact hostname from a saved HTTP or HTTPS website URL. Paths and ports are ignored. Hostname comparisons are case-insensitive and aliases require their own entries. Each host is unique. `breachedOn`, `mfa`, and `passkeys` are optional. The report shows the catalog date and number of covered hosts. A reported breach does not establish that the saved password was exposed. MFA and passkey findings describe site support, since openPass cannot verify which sign-in methods are enabled for the account. Passkey storage and ceremonies stay in openWallet.

The scan retrieves the current encrypted item list from the vault service. Website matches, password comparisons and findings stay in browser memory. The browser sends no catalog or credential-derived data to the service or to the sites. Locking clears the report and file selection. The development profile has no bundled or automatically refreshed catalog, alerts outside the online vault, or shared-vault and native-client reporting.

## Organize and find items

Use **Edit** to add up to eight comma-separated tags or mark an item as a favorite. Use **Show** to switch between active items, favorites, archive, and trash, and **Filter by tag** to narrow active items or favorites further. Search combines words across titles, type labels, tags, and the visible username and website fields of logins. Search runs in the unlocked browser. Protected values such as passwords, notes, one-time code setup keys, recovery codes, and attachment contents stay outside search.

Open **Collections** to save the current search and filters as a named view of this personal vault. Selecting the collection restores its filters. To update or rename it, select it, adjust its filters or name, then choose **Save collection**. Collections persist with the vault. Their names and queries, as well as item tags and favorite flags, stay encrypted on the server. Collections spanning multiple vaults require multi-vault support.

## Archive, trash, and restore items

Use **Archive item** to remove an item from the active list, normal search, Favorites, and checkout fill. Find it under **Show > Archive** and choose **Restore item** to return it to the active list. Archive keeps the item ID, versions, and attachments. Its contents remain accessible to the owner in Archive.

Use **Move to trash** to begin a 30-day window. Find the item under **Show > Trash**. **Restore item** recovers the most recent saved contents as a new active version with the same item ID. **Version history** also lets you restore a specific saved version. Older items already in trash receive a full 30-day window when upgraded.

At expiry the service refuses restoration and removes the item's revisions and attachments from the live database when it starts or next accesses that vault's items. The service retains audit records and an opaque item marker to prevent reuse of that ID. Expiry does not erase previously downloaded files or historical backups.

## Save and download a document or attachment

Choose **New item**, then **Document**, add a title, and choose a file. To attach a file to another item, use **Attachment** in its editor. Each version can hold one file up to 1 MiB. The browser encrypts the filename and bytes together and verifies the ciphertext against the exact vault, item, and version before downloading. Use **Download attachment** on the item or **Download file from version** in its history.

Editing an item keeps its file unless you choose a replacement or remove the file from the new version. Replacing or removing a file or moving the item to trash retains the older versions and their files. Restoring creates a new version with the selected historical file. All retained attachment ciphertext counts toward a 16 MiB quota per vault, including files retained in trash and duplicate versions made by edits or restores. When the quota is full, older files remain downloadable through version history. History and attachments stay available while an item is active or archived, and during its 30-day trash window. Expired trash releases its attachment storage quota.

## Set up and use an emergency kit

1. Sign in, unlock your personal vault, and open **Emergency kit**.
2. Enter your current vault passphrase and select **Generate emergency kit**.
3. Under **Save safely**, select **View recovery code** and copy it, or select **Download emergency kit**. Save the code or file somewhere private you can reach without openPass. If you switch apps to save it and the vault locks, unlock to resume activation.
4. Check **I saved this kit where I can reach it without openPass**, then select **Activate saved kit**.
5. To recover from another browser, go to the vault site and sign in to the same account. Open **Forgot your vault passphrase?**, enter the recovery code from the kit, and enter and confirm a new vault passphrase. Select **Recover vault**, then unlock with the new passphrase and generate a fresh kit.

There is one active kit per vault. Activating a replacement or selecting **Retire active kit** makes the previous file unusable for future service recovery. The browser creates and uses the recovery code locally. The service stores an encrypted capsule and a public verifier. The saved recovery code and the provider sign-in are both needed for recovery.

Recovery keeps the original encrypted items and history. It consumes the kit, revokes existing trusted offline browser enrollments, and closes other openPass sessions for this account in the running standalone service. The configured identity provider still controls its own sessions and account recovery. Previously copied ciphertext and disconnected profiles can retain their older wraps and local access windows. Full data-key replacement is a separate feature.

This development workflow covers rotation-enrolled personal vaults in Chromium. Native clients and older vaults without a rotation signer still need qualification or enrollment support. Passkeys stay in openWallet.

## Require household or organization recovery approval

A standalone deployment can assign a recovery group in the protected configuration for each enrolled account. Use the same tenant, scope kind, and scope ID for the members and approvers in one group.

```json
"accounts": [
  { "subject": "member-at-provider", "tenant": "household-demo",
    "recoveryScope": { "kind": "household", "id": "home", "role": "member" } },
  { "subject": "organizer-at-provider", "tenant": "household-demo",
    "recoveryScope": { "kind": "household", "id": "home", "role": "approver" } }
]
```

Use `organization` for a team or business scope. The scope ID may contain lowercase letters, digits, hyphens, or underscores. Begin with a letter or digit and use at most 64 characters. To support recovery for an approver's own vault, configure another approver in the same group. Accounts without a configured scope use personal emergency-kit recovery.

1. The owner signs in on the replacement browser and opens **Forgot your vault passphrase?**. Select **Request recovery approval**. The owner must already have activated a kit.
2. Another member with the approver role signs in and opens **Recovery approvals**. Confirm the requester through the group's normal process and approve the matching request.
3. The owner selects **Check recovery status**, then enters the emergency kit code and a new passphrase. The service consumes the approval with the kit.

A request lasts 24 hours. Recovery requires the same key generation and an approver who remains eligible when the owner completes recovery. The service releases the encrypted recovery material only to the owner with a current approval. It records requester, approver, material release, and completion against the same request identifier. Previously copied material follows the limits of the original encrypted vault copy. Approvers see the provider subject for requests in their scope. The role provides no ability to decrypt other members' vaults. This is a development workflow for personal vaults under static group configuration. Directory membership, shared vaults, kit-independent delegated recovery, and native clients remain open.

## Restrict your vault during travel

Sign in and open **Travel settings**, then select **Turn on personal travel**. The vault locks and the browser removes its encrypted offline copy and unsynced local edits. Other supported browser profiles remove their copy when they see the policy. Sync pending edits before enabling travel and connect each profile you need to update.

Choose **Turn off personal travel** after travel. If the organization has also enabled managed travel, vault access returns after the administrator clears that restriction. Unlock online with the existing passphrase, then explicitly enroll a fresh offline copy if needed. The server keeps the encrypted vault and its version history.

For managed travel, an administrator and the selected member must have the same tenant and organization in the protected account configuration. For example:

```json
"accounts": [
  { "subject": "member-at-provider", "tenant": "travel-demo",
    "managedTravel": { "organization": "business", "role": "member" } },
  { "subject": "administrator-at-provider", "tenant": "travel-demo",
    "managedTravel": { "organization": "business", "role": "administrator" } }
]
```

The administrator chooses the member under **Travel settings**, then **Managed travel**. The role gives no access to the member's vault. Personal travel is available without enrollment in managed travel. The server records the actor and target of each policy change. A disconnected browser can retain its existing offline window until it learns about the new policy. This Chromium development workflow covers one personal vault. Shared vaults, a safe-for-travel list, directory-managed membership, native clients, and extension qualification remain open.

## Save one-time codes and service recovery codes

Choose **New item**, then **One-time code**. Paste the site's Base32 setup key and use its algorithm, digit count, and time step. The defaults are SHA-1, six digits, and 30 seconds. The editor accepts SHA-256 and SHA-512, eight-digit codes, and intervals from 1 to 300 seconds. The setup key must contain at least 16 Base32 characters. The vault accepts lower-case, grouped, and correctly padded keys.

Choose **Show one-time code** to generate the current code locally. The displayed code updates when the time step ends. The countdown uses the browser's device clock. The setup key is available only through **Edit protected fields**, where it uses a masked input.

Use **Recovery codes** to save the backup codes issued by a service, one per line. Choose **Show recovery codes** when you need them. Both record types support version history and restoration. Concealing the item, switching items, and locking the vault clear the displayed values. Sign-in to the standalone vault continues to use the configured identity provider.




## Use the vault with a keyboard

Use **Skip to main content** to bypass the header. After unlocking, focus goes to **Search items**, or to the selected page’s origin when the extension opens the vault to approve a fill. Open a search result with Enter or Space to move to its heading. Tab from there to the item actions. Search announces the number of results. Editing, restoring, and locking move focus to the appropriate heading or passphrase field.

**Forgot your vault passphrase?** on the unlock screen offers recovery when an emergency kit is active. Restoring an item from trash requires an already unlocked vault. The identity provider handles account sign-in and its own recovery options.

Assign a shortcut for **Activate the extension** under the openPass entry in the browser extension keyboard shortcut settings. On an eligible site, the shortcut opens the toolbar picker. Use the arrow keys to select a login, then choose **Autofill**.

Run the Chromium qualification with `npm ci`, `npx playwright install --no-shell chromium`, and `npm run test:a11y`. It uses disposable loopback HTTPS, a synthetic identity provider, and a temporary browser profile. It checks keyboard flows, Chromium accessibility semantics, axe WCAG A and AA rules, and reflow at 320 CSS pixels. Testing with a screen reader, the browser toolbar command, and native clients remains part of platform qualification.

## Enable offline access and sync edits

To require online personal browser access, start the standalone vault with
`"browserOfflineAccess": false` in its protected configuration. This stops
offline browser enrollment, refresh, and sync. Startup retires existing
enrollments, so enabling offline access again requires explicit enrollment.
A browser that observes the setting locks its offline vault and preserves
encrypted drafts. Ordinary online use continues.

Choose this setting from the start where offline leases are unacceptable.
Before converting an existing deployment, sync needed drafts and reconnect
or retire previously enrolled profiles. A disconnected browser can use an
existing encrypted snapshot until it learns about the change or the 24-hour
window ends. Native password transfer is separately controlled by
`iphoneAutoFill` and `androidAutoFill`.

In a Chromium browser profile you control, sign in to the online vault and open **Offline vault**. Enter your vault passphrase and choose **Enable offline access**. Bookmark the offline page so you can reopen it when the vault service is unreachable. The browser stores its offline page and an encrypted snapshot of active personal items and their current attachments, including documents. Use **Show password** or **Show protected fields** to load saved sensitive values. Use **Download attachment** to open a copy of a cached file. Shared vaults remain online.

Select a file up to 1 MiB to add or replace an attachment while editing an item. Leave the file field blank to retain its saved attachment. Remove an attachment in the online vault.

Choose **Save local edit** to queue the encrypted update and its attachment. Reconnect, unlock the offline page, and choose **Sync with online vault**. Sync uses your normal authenticated session for the same vault. The server accepts the edit only for the expected revision and recognizes an exact retry of both the item and the attachment. A rejected revision stays under **Local edits** as a conflict. Choose **Keep as separate item** to sync the preserved edit and its attachment under a new item ID. The online item retains its own history.

The offline view locks when the browser reports that it is online again.
If the notification is missed after the vault observed the browser offline,
the next vault action or the 30-second device check detects the transition.
Unlock again before syncing. The lock preserves encrypted local edits and
does not renew the offline deadline.

### Trusted browsers

While signed in, open **Offline vault**, enter the vault passphrase, and select **Enable offline access** to enroll the current browser profile. On return, use the vault passphrase to unlock the encrypted local copy. Offline copies from before device enrollment need to enroll online once. Enrollment keeps their existing encrypted edits. The browser stores a separate random enrollment proof with its offline copy. The server stores its hash and only lists an identifier and enrollment time.

From **Trusted browsers** on the locked offline page, use a browser's identifier and enrollment time to select it for removal. The list marks the current profile. A removed enrollment immediately loses permission to refresh or submit offline edits on the server. An open offline view checks when it reconnects and periodically while connected. When the browser observes removal, it locks and preserves encrypted edits. An authorized owner can explicitly enroll the profile again with its passphrase and sync those edits. Ordinary online access is governed by the sign-in session. Removing a browser revokes its offline enrollment.

Offline unlock expires 24 hours after the last successful online snapshot refresh, using the browser clock. An open vault clears revealed values at expiry and rechecks the deadline when the page returns to view or receives user input. A disconnected browser can still unlock within that window until it observes removal, sign-out, an authentication denial, or a different vault. The passphrase protects cached ciphertext. The offline deadline and profile storage rely on the integrity of the user's browser. A copied profile or attacker-controlled client falls outside this browser policy. **Remove offline copy** clears local data and unsynced edits after confirmation. Use **Trusted browsers** to revoke its server enrollment as well.

The development browser flow uses the vault passphrase. Platform-backed unlock and desktop and mobile device qualification remain open. See [emergency kit recovery](#set-up-and-use-an-emergency-kit) for losing access to the vault passphrase. Passkey storage stays in openWallet.

This development slice covers one standalone personal vault in Chromium. Browser storage eviction can remove the snapshot and pending edits. Offline attachments, other item types, vault history, native clients, and browser-extension autofill qualification remain open. Passkey storage stays in openWallet.

## Generate, capture, and fill passwords

In a standalone vault login editor, choose a length from 8 to 128, select whether to include symbols, and click **Generate password**. The generator runs locally and includes lowercase letters, uppercase letters, and digits. The value stays masked in the editor until you save the item or discard it.

Use the matching web vault and unpacked Chromium build together. To start on an HTTPS site, click **openPass** in the toolbar. Choose **Sign in** or **Unlock** and finish in the web vault. openPass reuses an existing vault tab when available. If the site is unchanged and you stay in the vault, unlocking within five minutes returns you to the original tab in the same window. You choose when to fill and submit.

- **Personal** shows the lock state. **Lock** ends vault access. The account menu shows the signed-in name and offers **Vaults**, **Offline Mode**, **Account** and **Sign out**.
- When you select an Employee vault, check the company name before confirming. [Use Employee in the Chromium toolbar](employee-custody.md#use-employee-in-the-chromium-toolbar) explains company ownership and switching.
- **Search Personal** finds active items by title, login username or site across the personal vault, even on a page with no login form. Choose **Open in vault** to view a result. Search skips archived and deleted items. If an item changes, search again.
- On a site you trust, turn on **Save prompts** and approve the browser permission. Click or tab to an eligible username or empty password field to see matching logins for that exact HTTPS origin. Choose with a click or the arrow keys and Enter. Escape dismisses the list. Check the account and site in the popup, then press **Autofill**. If the popup does not open, use the toolbar icon. Entering a login can offer **Save login** or **Update login**. Review and confirm before saving.

For manual actions, choose **Open form tools in vault** and check the displayed destination.

- On a supported registration form, choose **New login for this site**. The editor starts with the form's supported length range. Generate the password, save the login, and choose **Fill new password**. The extension checks the form's native password pattern before filling. Adjust the generator options or enter a site-compatible password for additional requirements.
- To capture, populate the form, then choose **Capture login from page** in the unlocked vault. To update, select an active login for that origin and choose **Update login from page**. Review the editor and click **Save item** to commit a new login or version. Cancel or lock the vault to discard the draft.
- To sign in, select an active saved login whose Website has the exact HTTPS origin, including any non-default port, and choose **Fill login**. Review and submit the form from the site.

This Chromium development slice supports a single unambiguous top-level HTML form with an explicitly labeled current or new password field and an optional labeled username field. It preserves populated passwords and refuses a login fill when the form contains a different username. Cross-origin form submissions, navigated documents, and expired or reused requests are refused. Multi-step or unlabeled forms and embedded frames are outside this flow. Passkey storage belongs to openWallet.

## Fill a checkout form in Chromium

For development, load `extensions/chromium` as an unpacked extension in Chromium 120 or newer. Run the standalone vault at `https://127.0.0.1:8443` using the trusted certificate and configured OIDC provider described above. Use a disposable account and synthetic records during development.

Open the checkout page over HTTPS and choose **Open form tools in vault** in the openPass popup. The extension opens the vault. Sign in if prompted, unlock, check the destination origin shown in the vault, and select a shipping address or payment card. Use **Fill shipping address** or **Fill payment card** to confirm. The checkout request expires after two minutes and is consumed on the first accepted fill attempt.

The development client fills supported HTML autocomplete fields on a single same-origin form in the original top-level document. It leaves fields with existing values alone and sends only the requested fields from the selected record. Payment forms can use separate month and year fields. Review and submit the form on the checkout page. If the page navigates or the form changes, start again from the checkout tab. The vault can save, search, and restore the same records with the extension absent.

## Manage a standalone family

In the protected account configuration, give each eligible account a `family` object with an `id`. Use the same family ID for accounts in one tenant. Set `"bootstrapOrganizer": true` in at least one of those objects to establish organizer access through protected configuration. A shared guest cannot have family scope.

Sign in and open **Family**. A configured organizer can invite an eligible account by its exact OIDC subject. The invitation appears in that account's Family view for 48 hours. The account holder signs in through the provider and accepts it. Organizers can cancel invitations, promote or demote active members, and remove a member or delegated organizer. A configured bootstrap organizer is managed through configuration.

Removing someone revokes their online family membership and removes their organizer actions. The personal vault remains available under their own sign-in and unlock credentials. Family roles are independent of shared-vault membership and recovery approval. Successful changes are recorded with the actor, target, family, entry ID, and action in the protected SQLite audit. Restore retires saved invitations and dynamic roles.

An open Family page checks membership every 15 seconds. If you lose organizer access, the page clears any unfinished invitation and removes the management controls on the next refresh. The server checks your current role on every submission. Signing out, switching accounts or reaching session expiry clears the previous account's roster. Reload the page to check access for the current account.

This development workflow uses in-app invitations and supports one configured family per account. Email delivery, family-vault entitlement, billing, and native-client workflows are outside this slice. openWallet remains the passkey store.

### Family shared vaults

Family sharing is opt-in. In the protected account configuration, add
`"sharedGroups": ["utilities"]` inside `family` for each eligible account.
Configure up to 32 unique group IDs with the same naming rules as Family
IDs. Omit the field to keep the existing Family membership and Personal
flows alone. A group limits whom a manager can invite. Joining it gives
no automatic access to an existing vault.

1. On **Shared vaults**, expand **Create a shared vault** and choose the
   intended Family and group under **Vault destination**. Check the
   ownership notice. Changing the destination clears any generated code.
2. Generate and save the separate unlock code and create the vault.
   The Family owns its logins. The chosen group is responsible for them.
   The creator receives the first Manager grant.
3. Unlock it and use **Manage members** to grant an active group member
   Viewer, Editor or Manager access by exact subject. Give each recipient
   the vault's unlock code separately. Everyone granted access to this
   vault shares the same set of items. Use a separate vault for a different
   audience. No Family grant opens Personal.
4. Keep another trusted manager with the current code before removing a
   manager. Membership removal withdraws access and stops new grants and
   writes until a remaining manager rotates the key. Share the replacement
   code only with current recipients. Rejoining requires a fresh grant.
   Remove group eligibility consistently on every service instance.

Before saving a Family login, check the Family, group and number of
other recipients beside the login fields. Use **Cancel** and **Vaults**
to choose a different destination. Switching clears the draft. If a manager
changes access during review, openPass declines the old save. Review the
current access before entering the login again. An ordinary shared vault
keeps its existing save flow.

This is an online development feature. An organizer has no automatic
right to read or recover the vault. With no remaining manager, new writes
can stay blocked even though the encrypted items are retained. Restoring
a backup also retires all household grants, including managers. This
candidate has no procedure to reassign a manager after that loss.
Use disposable data until that recovery path is qualified.

## Choose a vault

On **My vaults**, accepting a Family invitation places Personal under
the Family name. Only you can open Personal. Your device approvals and
items stay with you if the organizer removes you. Independently shared
vaults keep their own unlock codes and permissions. If the membership
lookup fails, you can open Personal or choose **Retry memberships**.

Select **Vaults** from the account menu or the shared vault page. Opening the picker keeps the current lock state. An accepted family membership groups Personal under the family. Personal stays yours when you leave. The picker lists Family grants under Family sharing, Business grants under their configured group and independent grants separately. Switching locks the previous vault and requires the destination's own unlock. A missing destination leaves the list without a selection.

When the service enables Employee access, **Employee** includes the company
name and opens locked. Membership alone does not add this entry. Switching
companies requires a new unlock at the destination. The company owns work
logins and its authorized Super Admins can recover and transfer them.

The signed-in `GET /v1/vault-directory` response contains the active family ID, Business IDs and permitted shared vault IDs, policy groups and effective roles. It omits other members, item summaries, keys and secrets. Each service checks only its own sign-ins and grants. Accounts and data from separate installations remain independent.

The picker includes **Employee** for a Business with company custody configured. A Business policy on an existing shared vault leaves the original ownership intact. [Employee vaults and company recovery](employee-custody.md) explains how to set up a company and transfer its work.

## Manage standalone organization access

In the protected account configuration, give each eligible identity an `organization` object such as `{"id":"example","role":"member"}`. Assign `administrator` to identities authorized to manage the organization. The issuer, tenant and organization ID scope the role. A shared guest cannot have an organization role.

To grant additional membership in the same deployment and tenant, use `{"id":"example","role":"administrator","memberOf":["studio"]}`. The role applies only to `example`. Each additional ID grants member eligibility only. Use up to 16 distinct additional IDs. Only add businesses appropriate for the same account and sign-in policy. Directory provisioning, administration, reports and partner configuration retain the primary organization. An extra membership alone gives no direct vault grant.

An administrator can open **Organization**, create groups, and add or remove configured accounts by their exact OIDC subjects. To apply the first policy, create a shared vault using an administrator account in the organization and select its matching vault ID in the Organization page. Choose the required group and the highest allowed role. Administrators in the same organization can update that policy.

The Organization page checks the original administrator session every 15 seconds while active and when another tab opens a session. Opening the same account in another tab with the same session preserves unfinished input. If the session expires, changes or cannot be confirmed, the page clears the group list and forms. Reload to see the current account before retrying a change.

Access for a non-owner requires both a direct vault grant and current membership in the required group. A viewer policy reduces an editor grant to viewer. A viewer grant stays read-only under an editor policy. Only the vault owner can assign the direct role and share the unlock code. A member who loses group eligibility cannot fetch the wrapped key or items, including from an existing session. The browser rechecks access while a vault is open and before saving. If you become a viewer while editing, it discards the draft and explains why. If you lose access, it locks the vault and clears the displayed password. When the service denies access to that vault, choose another vault explicitly to continue. A prior recipient can retain copied data, so revoke or rotate exposed credentials separately as needed.

This development slice covers one group requirement and role cap per online shared vault. Restore keeps those restrictions and retires saved group memberships. Policy and membership changes are recorded in protected SQLite audit. Personal-vault access stays owner-scoped, and openWallet owns passkey storage.

Before rolling back to a version that predates organization policies, keep the service offline and retire direct member grants on affected vaults. Reapply approved access only after the policy-aware service returns.

## Configure organization sign-in and fallback

The existing `oidc` configuration is the primary sign-in route. To offer a second provider, add a `providers` array to the protected launcher configuration. Each additional provider needs a distinct issuer, a lowercase ID, a label, a client ID, the actual authorization and token endpoints on its issuer origin, and a pinned public JWK set. Set `algorithm` to `ES256` or `RS256` for that provider and register `https://127.0.0.1:8443/auth/callback/<id>` using the deployment's exact origin. Public clients use authorization code with PKCE S256. A provider that requires a confidential client can use `clientSecretFile` with an absolute protected UTF-8 file containing the secret. The additional provider must support `client_secret_post` for that configuration. Its optional `requiredAcrValues` applies to its signed ID tokens.

For example, this account is eligible for the configured work provider and primary fallback:

```json
{
  "tenant": "development",
  "subject": "STABLE_PRIMARY_SUBJECT",
  "signIn": {
    "allowPrimary": true,
    "bindings": [{ "issuer": "https://id.example.test/work", "subject": "EXACT_WORK_SUBJECT" }]
  }
}
```

Bind the exact issuer and subject confirmed for the configured client. Preserve the original issuer, tenant and primary subject to keep the existing vault and sharing identity. Each additional identity can map to only one openPass account. Set `allowPrimary` to `false` for an account that must use its configured SSO identity. Accounts without a `signIn` policy keep their existing primary sign-in.

The browser offers the configured providers at **Sign in**. If an issuer fails, choose an approved provider for a fresh attempt. An account that requires work SSO cannot fall back to primary sign-in. After sign-in, unlock Personal separately with its passphrase or an authorized device. First-party passkey storage belongs to openWallet.

If you started on Android, close the failed sign-in tab and tap **Sign in** in the app to start a new request. A sign-in started on the web only opens a browser session. If you return from Help and openPass can no longer identify the original request, restart in the app or follow **return to the web vault** for browser sign-in.

To deprovision someone from online access, remove the account or the affected provider binding from protected configuration and restart the standalone service. Restart ends existing online sessions. Retire any other grants that should end before restoring or reassigning access. Previously enrolled disconnected browsers continue under the documented offline window. The development profile uses pinned provider settings and keys. Live provider qualification, discovery and automatic key refresh, and directory-driven lifecycle remain separate.

## Reconcile standalone directory membership

In the protected launcher configuration, add a `directories` array. Each connector has an `id`, `tenant`, `organization`, a `groups` allowlist, and an absolute `tokenFile` path. Give each connector its own 32-byte random bearer token encoded as unpadded Base64url. Create the allowed groups in **Organization**. To opt in an existing non-admin organization member, add `"directory": {"connector":"work","externalId":"DIRECTORY_OBJECT_ID"}` to that account. Configure its normal OIDC identity and sign-in policy separately. Cross-tenant mappings, shared guests, and configured administrator or recovery-approver roles are refused.

The authenticated connector sends `PUT /v1/directory/<id>/user` with `Content-Type: application/json`, its bearer token, and the full desired directory state for one opted-in account. For example:

```json
{"externalId":"DIRECTORY_OBJECT_ID","revision":7,"active":true,"groups":["engineering"]}
```

A new binding stays suspended until its first active update. With every change, send a strictly higher positive integer revision and the full set of desired groups from the connector allowlist. The response includes the accepted state and sorts group IDs. Retrying an identical state and revision returns the same result. A stale revision or different state for the same revision returns HTTP 409. Organization administrators can continue to manage groups outside the connector's allowlist for active members. The vault owner still manages direct shared-vault grants.

To suspend the account, send `active: false` and an empty group list at a higher revision. This denies new sign-ins and requests from existing sessions, removes its group and direct shared-vault memberships, retires inbound and outbound item links and open recovery requests, and removes trusted-browser enrollments. Vault ownership and encrypted records are retained. Direct grants and browser enrollments need to be explicitly renewed. A disconnected browser can use its existing encrypted copy until it observes denial or reaches the documented 24-hour limit.

After initial activation or reactivation at a higher revision, start a new sign-in. A provider page opened before activation or an Android return approved before suspension cannot start a session. In the browser, choose **Try signing in again** or **Choose a sign-in provider**. On Android, return to openPass and tap **Sign in**. Unlock Personal separately. A group-only change keeps sign-in available and the updated access rules apply immediately.

SQLite restore preserves the directory revision and audit history while retiring active directory admission. Reconcile the current directory state at a higher revision before directing users to the restored instance. If rolling back to code that predates directory admission, remove the affected accounts from any legacy configuration used during the rollback.

This development endpoint supports a scoped connector and prebound identities. Standard SCIM client interoperability, directory discovery, and live directory qualification remain open. The workflow runs without openWallet. openWallet owns passkey storage.

## View organization reports and collect events

Sign in as a configured organization administrator and open **Organization → Reports**. The report shows the current number of managed shared vaults and seven days of recorded shared item-list reads, item writes, shared-vault access denials, and directory suspensions. Figures cover the administrator's issuer, tenant, and organization. Personal credential health stays in the unlocked browser.

The page refreshes every 30 seconds using the sign-in that opened it. If a
refresh fails, the page clears the figures. Choose **Refresh report** to
retry immediately. Signing out or reaching the session deadline closes the
report. If another tab signs in, openPass checks the original session again.
To see a different account's figures, open **Organization → Reports** from
that account.

To connect a SIEM collector, add a protected `eventSubscribers` entry with an `id`, `tenant`, `organization`, and an absolute `tokenFile` path. Give the subscriber a distinct 32-byte random bearer token encoded as unpadded Base64url. Event credentials provide read-only access to the configured organization.

The collector starts at `GET /v1/events/<id>?limit=50` using `Authorization: Bearer <token>`. It receives `events`, `nextCursor`, and `hasMore`. Each event carries an opaque ID, UTC timestamp, category, action, and outcome. Capture covers selected organization and directory changes and activity on policy-managed shared vaults from the time the reporting schema is installed. A vault open records delivery of the wrapped key, including a browser access recheck. The feed excludes personal-vault activity and event payloads, actor and item identifiers, raw credentials, and ciphertext.

Run the standalone collector with the exact HTTPS URL and absolute paths to a dedicated SQLite database and the subscriber's local token file.

```sh
npm run vault:collect-events -- https://vault.example.test/v1/events/siem /path/to/events.sqlite /path/to/siem-token
```

The collector deduplicates by event ID and writes each page and its checkpoint in one transaction. It prints counts and whether it caught up. If the result reports `caughtUp: false`, run it again to continue from the saved checkpoint. Each run handles up to 20 pages. The `collected_events` table contains redacted fields in ingestion order by `sequence`. The token remains in its protected input file.

After a failed request or write, retry using the same database. If the feed returns HTTP 409 after a server restore, the collector leaves the checkpoint and existing events intact. Reconcile against the available history and deduplicate by event ID before establishing a new checkpoint.

### Schedule a daily organization activity report

The collector can export four counts for a completed UTC day using only
the configured subscriber's feed. The counts cover successful shared
item-list reads, successful shared item writes, denied shared-vault
requests and directory suspensions. The report has no account details,
event IDs or credentials. It excludes the dashboard's current managed
vault count because events cannot establish that inventory.

Give each feed its own private directory and SQLite database. For a
scheduler that captures JSON, run the collector directly with Node 24
and append `--report-day yesterday` or an explicit date.

```sh
node src/human-vault/event-collector-cli.ts https://vault.example.test/v1/events/siem /srv/reports/events.sqlite /srv/secrets/siem-token --report-day yesterday
```

On Linux with GNU coreutils, the wrapper saves the previous UTC day's
report beside the database as `events.sqlite.YYYY-MM-DD.json`. Use a
directory writable only by the collector account on a filesystem that
supports hard links. The wrapper writes a private temporary file and
publishes it with mode `0600` once collection succeeds. An identical
retry leaves the original file in place. If the permissions differ from
`0600` or late events change the counts, reconcile the existing report
before publishing a replacement.

For example, a collector account with Node 24 on its scheduler's PATH
can use this crontab entry to run daily at 01:15 in the host time zone.

```cron
15 1 * * * /bin/sh /opt/openpass/scripts/export-daily-report.sh https://vault.example.test/v1/events/siem /srv/reports/events.sqlite /srv/secrets/siem-token
```

On a Linux host with systemd, the checked-in
`deploy/systemd/openpass-report@.service` and `.timer` are the preferred
installation template. They schedule at 01:15 **UTC** and keep each
subscriber in a separate `0700` state directory. Install the code at a
pinned revision under `/opt/openpass-code`, provide system-wide Node 24,
and create a dedicated non-login `openpass-report` account. For an
instance named `main`, put only
`OPENPASS_FEED_URL=https://vault.example.test/v1/events/siem` in
`/etc/openpass/reports/main.env`. Store its subscriber token outside the
repository at `/etc/openpass/reports/main.token`, owned by root with mode
`0600`. The unit's `LoadCredential` delivers the token as a temporary
file; neither the token nor a vault key belongs in the environment,
service command line or report directory. Restrict network egress from
the host to the configured feed and approved system services.

After checking the instance files and feed scope, install the two units
under `/etc/systemd/system`, run `systemd-analyze verify` on both, reload
the manager and enable `openpass-report@main.timer`. Check its next UTC
trigger with `systemctl list-timers openpass-report@main.timer`, the
service result with `systemctl status openpass-report@main.service`, and
the `0600` report in `/var/lib/openpass-report-main/`. Do not mark a day
delivered from the timer alone: confirm the service exited successfully
and the expected dated file exists. `Persistent=true` triggers one run
after host downtime; backfill additional missed UTC dates explicitly.
Use a distinct instance, token and database for each subscriber.

These units are deployment templates. Installing them, issuing a
subscriber token, exercising a live feed and delivering a report to a
SIEM remain separate operator steps.

Monitor the exit status. A refused, interrupted or incomplete pull
produces no report. If the collector reaches its 20-page limit, rerun it
with the same database and pass the original UTC date as the wrapper's
fourth argument. Use that date argument to backfill a missed run. Only
events retained by the feed and collector can contribute to a report.

Live SIEM integrations and organization-wide password-health aggregation
remain open. Reporting works without openWallet, which retains passkey
storage.

## Approve and revoke standalone partner integrations

A deployment operator can register a local partner to read redacted organization
events, managed directory status, or both. Put the partner ID, organization and
operations in the protected vault configuration. Give each partner its own
random 32-byte base64url bearer and keep it in a protected token file.

```json
{
  "partnerIntegrations": [{
    "id": "security-tool",
    "tenant": "example-tenant",
    "organization": "example-org",
    "operations": ["events", "users"],
    "tokenFile": "/protected/openpass/security-tool-token"
  }]
}
```

Use the exact tenant and organization of a configured organization
administrator. Keep the partner bearer separate from directory connectors,
event subscribers, and agent handoff credentials. After restarting with the new
configuration, sign in as that administrator, open **Organization → Partner
integrations**, review the displayed scope, and select **Approve access**.

Call the vault over trusted loopback HTTPS with `Authorization: Bearer …`.

- `GET /v1/partners/security-tool/events?limit=50` returns redacted organization
  events with `nextCursor` and `hasMore`. Resume with the same `after` cursor
  convention as the standalone event feed. The approval covers the
  organization's retained redacted events.
- `GET /v1/partners/security-tool/users` returns `{"users":[{"id":"…","active":true}]}`
  for configured directory-managed users in that organization. `active` means
  current directory admission. The identifier is stable for the current
  approval and changes on reapproval. Account names, email addresses, directory
  references, group membership, and vault data are excluded.

The same administrator screen offers **Revoke access**. Revocation blocks new
reads with that credential immediately. The protected database audit records
the scope and partner, administrator decisions, and successful reads. It
excludes credentials, identifier keys, and the returned data. Revoke access
before removing a configuration entry. On restart, a changed or removed configuration retires its previous approval.
Reintroducing an older configuration requires fresh approval. Rotate a
compromised credential before reapproving. A restored database keeps audit history and requires fresh approval
for partner access.

This development profile works without openWallet. Live partner connections,
OAuth interoperability, partner billing lifecycle operations, and user
mutations remain unqualified. Passkey storage stays in openWallet.

## Trust boundary and limits

- The original configured issuer and exact immutable account subject define the stored account namespace. Server-side account mappings set the tenant and give owners access to their own vault only. A protected session cookie, a same-origin check and a session-bound CSRF token guard writes.
- The browser creates a random AES-256-GCM vault key. A key derived from a separate vault passphrase with PBKDF2-HMAC-SHA-256 and a per-vault salt wraps it. The server stores the wrapped key and encrypted item types and fields. Item ciphertext is tied to the vault, item, version and field group. The browser decrypts display metadata for search. Its protected fields are decrypted for explicit reveal or editing and while saving or restoring an item. An explicit credential health scan also opens login passwords locally for comparison. Changing selection, hiding fields, or locking clears the displayed values. Existing login items retain their original encrypted format.
- SQLite exposes account and tenant mappings, item identifiers, revision numbers, attachment presence, ciphertext sizes, deletion markers, and request audit metadata to a storage administrator. It does not hold plaintext login values or usable vault keys. A party with a database copy can attempt offline passphrase guessing. Use a long, unique passphrase. Access to the application code served to clients, a compromised browser, or a malicious client is outside the storage-only threat model.
- The service listens on IPv4 loopback. It currently supports one vault and up to 100 items with up to 100 ordinary revisions per item, counting trash revisions. A trash revision at that limit can still be restored once. Its in-memory sessions expire with the provider token or after 15 minutes, whichever comes first. Personal and shared vault views clear secrets and require sign-in at the session deadline, including on resume. An ordinary vault lock clears visible secrets and releases the client key while the sign-in session remains valid. Server audit records storage access and refused requests. Local password reveal does not have a separate server audit event in this slice.
- The personal development service supports standalone recovery with a previously activated emergency kit and the configured account sign-in. Sharing, provider-account recovery, actual provider passkey acceptance, and wallet handoff require separate qualification.

Run the existing repository checks with `npm run typecheck` and `npm test`. The standalone acceptance test uses a disposable HTTPS issuer and storage and exercises the same versioned API and browser crypto module.

## Link a work-sponsored family benefit

In the protected account configuration, give the eligible work account a non-admin organization role and an explicit directory binding. Use an approved work sign-in provider with `"allowPrimary": false`. The matching personal account must be a configured bootstrap family organizer in a separate tenant and use only the independent primary provider. Keep the primary identity outside employer control. A directory connector must activate the work account before pairing or offering the benefit. Operators may retain a fixed pairing by setting `"familyBenefit": { "personalSubject": "PERSONAL_ORGANIZER_SUBJECT" }` on the work account. Leave that field out for self-service pairing between the separately configured accounts.

1. For self-service pairing, sign in through work SSO, open **Family benefit**, and choose **Create pairing code**. The code works once for ten minutes; issuing another retires the previous one. Do not send it in a URL or store it with vault contents.
2. Sign in separately as the personal organizer and enter the code under **Link accounts**. Pairing grants no household or vault access. A fixed operator pairing skips these first two steps.
3. From the work account, choose **Offer family benefit**. From the personal account, choose **Accept family benefit** within 48 hours.
4. From the personal account, choose **Manage family** to use the existing household invitations and roster. The sponsor sees the benefit state. The household roster and personal vault are visible only through their existing authorizations.

Either participant can cancel a pending offer or unlink an active benefit. Either self-service participant can also remove the account link; this ends any pending or active benefit and requires a new code, offer, and acceptance to start again. Directory suspension ends sponsorship and work access and retires any unused pairing code. The personal organizer can still sign in, unlock the same vault, and manage the household. Reactivation requires a fresh offer and acceptance. Account registration, billing and conversion to a paid personal plan, and live provider qualification are future work.

## Review an agent browser sign-in request

The standalone vault can let an enrolled local agent request that a specific
owner open one exact HTTPS sign-in page. The owner signs in to openPass,
reviews the agent, address, and expiry under **Browser sign-in requests**,
and chooses **Approve and open** or **Decline**. After approval, openPass
opens the page in the current browser tab. The owner completes sign-in in a
browser profile the agent cannot access. The agent receives only a decision
status. Approval records the owner's decision to open the page. It gives no
confirmation that the owner signed in to the site.

Add an optional `browserHandoffs` array to the protected standalone configuration.

```json
{
  "browserHandoffs": [{
    "agent": "setup-agent",
    "ownerSubject": "configured-owner",
    "site": "https://portal.example.test/sign-in",
    "expiresAt": "2027-01-01T12:00:00.000Z",
    "tokenFile": "/protected/openpass/setup-agent-token"
  }]
}
```

Set the owner to an existing regular account subject and choose the exact
canonical HTTPS URL, including its path. Use a sign-in page you trust. URLs
containing credentials, a query, or a fragment are refused. Choose a short
expiry in canonical UTC. Store a separate random 32-byte base64url bearer
for each agent in its protected token file and supply it to that agent
through a protected channel. Keep these credentials out of logs and arguments.
Removing the entry and restarting the vault ends the grant.

The agent calls the loopback vault over trusted TLS. Its bearer authorizes only
these machine endpoints. Each request uses `Authorization: Bearer …`.

- `POST /v1/browser-handoff/agents/setup-agent` with JSON
  `{"site":"https://portal.example.test/sign-in","action":"open-sign-in"}`
  returns an ID, a Unix-epoch expiry in milliseconds, and `pending`.
- `GET /v1/browser-handoff/agents/setup-agent/{id}` returns only the status
  `pending`, `approved`, or `declined`.

Each agent has one current request. The request expires after two minutes or at
the grant expiry, whichever comes first. It accepts a single decision and can be
polled until expiry. A vault restart discards current requests. The protected
SQLite audit retains request and decision events with the agent, owner, and exact
destination. It carries no bearer, password, or site session data.

This attended flow works without openWallet. It gives the agent no browser
control, autofill, credentials, or site session. Passkey storage remains in
openWallet.

## OpenWallet passkey reference preview

Standalone openPass sign-in and vault features work without openWallet. The
development preview adds an optional encrypted link beside an active personal
login. A link carries the provider, preview version, opaque wallet reference,
and exact HTTPS origin. Passkeys and their recovery material stay in openWallet.

The preview is available to an embedding test host that supplies the trusted
`walletPreview` adapter to `createVaultServer`. The standalone launcher does
not configure an adapter. The adapter receives only the verified openPass actor,
operation, and scoped reference. It must independently verify the openWallet
account and relying-party context before approving a link or initiating handoff.
The adapter returns a bounded status. Its handoff status means the holder can
continue in the wallet.

Open a personal login and expand **openWallet passkey**. In the preview, enter
an opaque reference issued for the same wallet account and exact saved HTTPS
origin. **Continue in openWallet** requests handoff for the current link. A
changed origin, unavailable adapter, or incompatible reference disables use
while leaving the ordinary login controls available. **Unlink passkey** removes
only the openPass link and works during a wallet outage. Moving the login to
trash or restoring the database also retires the link.

References are encrypted in a separate item record. Personal vault history,
exports, shared vaults, and the agent browser handoff do not provide this link.
Original passkey custody and relying-party registration remain in openWallet.
A released contract, a native provider bridge, and live sign-in qualification
are still required before enabling the preview for end users.

For a local provider-backed acceptance run, set `OPENWALLET_FIXTURE_ROOT` to the
pinned openWallet development code checkout and `OPENWALLET_FIXTURE_PYTHON` to its
Python executable with provider test dependencies installed. Run
`node --test --test-name-pattern "wallet-confirmed availability" tests/browser/standalone-accessibility.mjs`.
Set `OPENWALLET_FIXTURE_RAW_EXPIRY=1` when qualifying a provider's lookup
expiry. This mode passes through the provider's expiry unchanged and requires
both provider fixture settings. Select `OPENWALLET_FIXTURE_LIFECYCLE` from
`local`, `sync`, `share`, `transfer`, and `recover` to exercise a specific
wallet lifecycle. Keep the raw-expiry receipt with the tested contract pin.

The standalone offline tests also run without any wallet adapter. Set
`OPENPASS_TEST_OFFLINE_BROWSER` to `firefox`, `msedge` or `chromium` (default)
and run `node --test --test-name-pattern "online-only policy suspends|syncs offline items|enforces the offline window|clears personal and shared views|applies organization policy changes" tests/browser/standalone-accessibility.mjs`.
These tests cover missed disconnect and reconnect notifications, session
expiry, shared vault permissions, directory suspension and conflicting
attachments. They use disposable
profiles, loopback services and a browser clock for the deadline checks.

The wallet browser checks default to Chromium. Set
`OPENPASS_TEST_WALLET_BROWSER` to `firefox` for Playwright Firefox or `msedge` for
installed Edge. To exercise both unsupported lookup and connected handoff, run
`node --test --test-name-pattern "preserves legacy wallet handoff|wallet-confirmed availability" tests/browser/standalone-accessibility.mjs`.

All three clients scan the linked controls immediately. The test identifies
the opaque reference field as a textbox by its exact accessible name. Firefox
also checks the ARIA snapshot and the live region. It reloads and unlocks the
vault, verifies that the link persists without a provider call or lookup, and
scans the reopened controls. Edge and Chromium inspect the Chromium
accessibility tree. Spoken output and signed extensions require separate checks.

The disposable provider registers a passkey and exercises the browser handoff.
A test relying party verifies the assertion inside the fixture. openPass sees
only the opaque reference and outcome, and the provider refuses use after
retirement even if the prior lookup is still shown in the browser.


## Verify sign-out and standalone browser recovery

Run `node --test tests/browser/vault-sign-out.mjs` with
`OPENPASS_TEST_WALLET_BROWSER` set to `chromium`, `msedge`, `firefox` or
`webkit`. Each run uses a disposable account and two tabs. It checks a
delayed response, a service error and a tab closing before the result is
known, from each vault.

For a local rehearsal, install the Playwright WebKit browser and set
`OPENPASS_TEST_SAFARI=webkit` before running
`node --test tests/browser/standalone-safari.mjs`. The test covers recovery
in a new profile, offline conflicts and removing a trusted browser. It runs
with no wallet and again with an enrolled but unreachable wallet.
The manually dispatched Test workflow also exercises installed Safari and
checks three VoiceOver announcements on disposable hosted Macs. Record
those results separately from the Playwright rehearsal.
