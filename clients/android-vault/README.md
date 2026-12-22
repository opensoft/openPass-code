# Trusted personal vault on Android

This is an opt-in Android 12+ client for a standalone HTTPS vault. It uses the
same personal vault and provider policy as the web client. The Home Screen app,
ordinary tabs and Android Autofill provider retain their existing access. An unlocked personal web vault can approve a request if the service enables
device trust. Only the dedicated vault app supplies the Android key interface.

### Device support

Android 12 and later support the standalone passphrase flow. Device trust
requires additional hardware. The app checks the Android Keystore feature
version and the protections on the actual keys.

- **Native mode** uses hardware-backed P-256 agreement on version 100 or
  later. A failure in this path does not trigger compatibility enrollment.
- **Compatibility mode** is opt-in for new enrollments on versions 40–99.
  The phone needs separate hardware-protected AES-256-GCM and P-256 signing
  keys. Each operation requires a strong biometric enforced by the hardware.
  A PIN cannot substitute. One prompt verifies the phone while Personal
  stays locked. Unlock requires both a signature and a second prompt to
  access the sealed agreement key, together with current server approval.
- **Passphrase access** remains available when a phone lacks the required
  protection or the owner declines compatibility mode. Check that inventory
  and approval for another supported phone still work.

Compatibility mode exposes the separate P-256 agreement private key briefly
in app memory during creation and use. Native agreement keeps that key in
secure hardware. The app explains this trade-off before enrollment.
Compatibility mode seals the key at rest with authenticated data covering
the scope, registration and both public keys. It keeps the signing and AES
keys in the TEE or StrongBox. Cancelling either unlock prompt releases no
partial proof to the vault page. Device removal still ends access online.

## Version in the vault header

For a QA host paired with one Android build, render the header after signing.
Run this from the code root with the package ID used in the site's App Link.

```sh
python3 tests/qualification/android-vault/render_header.py "$APK" "$PACKAGE_ID" "$STAGING/index.html"
```

Ship the generated page with the matching `src/human-vault/web/vault.css`.
The header uses the signed APK's label and version name. It identifies the
build paired with the site, including before sign-in. Regenerate it whenever
that build changes. Leave the original page in place on multi-version hosts.

### Android vault directory

In an isolated QA pairing, append `--sample-vaults` to the header command
to show the Family, Company A and Organization B examples. The flag requires
a separate QA package. Sample rows are display-only. No demo account or
second Personal vault is created. A current family replaces the sample.
Use the normal command without the flag for a directory of real memberships.

After signing in, verify the account device from My vaults before selecting
a vault. Select Personal to see unlock options. Use the back arrow to discard
the inputs. The closed padlock still starts the authorized device prompt or
focuses the passphrase field. Locking returns to the directory.

## Build and qualify

1. From this directory use JDK 17, Android SDK 36 and Gradle 8.13. Run
   `gradle -PvaultHost=vault.example.org assembleRelease lintRelease` with
   the deployment's exact HTTPS hostname. The default host is deliberately
   unusable. Use the existing repository artwork in the adjacent Android module.
2. Sign the APK through the deployment's approved Android signing process.
   Configure the vault's optional `trustedAndroidCertificate` with the release
   certificate's uppercase colon-separated SHA-256 fingerprint. No signing keys
   belong in the repository. Omitting the field disables the Android return
   channel and all device operations. The separate QA listener policy still
   applies. The web service serves the app association at
   `/.well-known/assetlinks.json`. Check that the ingress does not override it.
3. Verify the app link for `one.opensoft.openpass.vault` and the exact host
   before enrolling a disposable account. Tap **Sign in** once. With Android
   Auth Tab, complete the provider prompt if requested. The tab should close
   and return to locked Personal without a second browser choice or a
   **Continue in openPass** step. The vault service supplies the sign-in
   controls. Check the deployed page as well as the APK. During **Finishing
   sign-in…**, another tap on **Signing in…** must leave the same request
   pending. Cancellation or an expired response must restore **Sign in**
   with Personal closed. Only an explicit retry starts a fresh request.
   On browsers without Auth Tab, use **Continue in openPass** within a
   minute to follow the verified App Link. If association fails or the
   request expires, restart from the app. Never copy a return URL or
   disable link verification.
4. If Android shows two copies of the same test app, use the original
   icon in the profile where you registered. A clone has its own local
   keys. Leave it closed for this test. In **My vaults**, choose
   **Register device**, check the suggested name, edit it if needed
   and tap **Register and verify**. Returning
   owners choose **Verify device** instead. Complete the phone prompt.
   Confirm **Device verified** with Personal still locked and no vault
   passphrase prompt. A local **Device qualified** result alone cannot
   grant access.
5. Select **Personal** and unlock it with the disposable vault passphrase.
   Open **Trusted devices for Personal**. Check the displayed account
   device name. Turn on **Allow this phone to unlock Personal** and cancel
   the system prompt. The switch must stay off. Retry and confirm locally.
   The switch must turn on without another name, sign-in or passphrase.
   Check that Personal has exactly one linked permission. Turning it off
   revokes Personal access and ends linked sessions. Verify the phone
   stays registered and can still sign in and open Personal by passphrase.
   Lock, select **Personal** and tap **Unlock with this device**. Test a
   strong biometric and a screen-lock credential where supported. Keep the
   app in front for both a manual lock and five minutes of inactivity.
   Each lock should return to **My vaults** with **Device verified** green,
   a recurring 15-second check and Personal locked. Opening Personal again
   should require a fresh prompt. If the check fails, confirm that device
   unlock stays hidden until you verify again.
6. Register a second phone. With Personal locked on that phone, select
   **Personal** and **Ask another device to approve**. Compare the code
   on the unlocked phone within three minutes. Confirm, check approval on
   the second phone and verify locally. Open **Account** on the original
   phone and check that the new registration appears. Test the
   [two removal options](#check-removal-while-personal-is-locked) separately.
7. Rotate the unlocked vault in both directions. On a foldable, switch
   between the inner and cover displays while the app stays visible. The
   same unlocked page should reflow without restarting the idle timer.
   Leaving the app or turning the screen off must still lock it, including
   when folding turns the screen off.
8. Check denial, app switching, five-minute idle lock, sign-out, loss of
   connectivity, provider expiry, revocation during an unlock, and recovery
   with a previously activated kit. Verify the original item and its revision.
   Use only synthetic data for evidence. After recovery, passphrase
   changes or passphrase-based kit setup, verify the account again and
   check that Personal requires a fresh grant. Phone-based activation
   renews the initiating phone's permission as described below. Retire
   disposable grants and registrations after qualification.

### Emergency kit setup with a phone

Use an isolated, disposable vault with a known passphrase and a synthetic
login at revision 1. Keep all codes, prompts and login contents private.

1. Verify the account device and open Personal. A registered phone needs
   **Allow this phone to unlock Personal** enabled for phone setup.
2. Open **Emergency kit**, tap **Use fingerprint or PIN** and cancel the
   system prompt. Personal should stay open. No code should appear.
3. Retry and confirm. Use **View recovery code** and save the **New kit ID**
   with the code somewhere accessible without openPass. Generating the
   code alone must leave the current kit and permissions unchanged.
4. Confirm that you saved it, tap **Activate saved kit** and cancel the
   second prompt. Check that activation stops and the checkbox clears.
5. Confirm the saved copy again and accept the fresh phone prompt. This
   tests the replacement permission before activation. Expect Personal
   to lock and other devices to lose their Personal unlock permissions.
6. Verify this phone again and unlock Personal with it. Compare the
   **Active kit ID** with the saved copy and check the login. Lock and use
   the original passphrase. Confirm the login still matches revision 1.
   If the activation reply was lost, keep both copies until the active ID
   identifies one of them. An active badge alone cannot distinguish the
   copies. Do not redeem a code during this check or include it in evidence.

### Qualification after a restart

1. On a signed QA 8 installation, run **Qualify device** once. QA 7 has no
   saved result to migrate. Complete the check and confirm test-key cleanup.
2. Force-stop and reopen the app. Then reboot and reopen it. Each time
   confirm the qualification label remains, the success animation stays
   quiet and the vault still requires a fresh unlock.
3. Start a new check, interrupt it and reopen the app. Confirm the label
   resets without removing enrollment. Complete a new check to restore it.
4. Verify while locked. Cancel the second compatibility unlock prompt and
   check Personal stays locked. Retry both prompts, then remove the device
   from another client. Confirm a new sign-in offers passphrase access only,
   regardless of the local qualification label.

## Check removal while Personal is locked

Use disposable accounts and data. Sign out and back in on the second
phone. Choose **Verify device** and leave Personal locked. Keep the app
in front and online. Start the first two cases with an active Personal
grant on that phone.

- **Remove Personal access.** On the first phone open Personal and
  remove the second phone from **Trusted devices for Personal**. Check
  that the second phone returns to sign-in at the next 15-second check.
  Sign in again. **Verify device** should work, but opening Personal
  should need its passphrase or a new approval.
- **Remove from account.** On the first phone choose **Account**, select
  the second phone and confirm removal. The first phone can do this
  while Personal is locked. Check that the second phone returns to
  sign-in. After signing back in, expect **Register device**. Confirm
  that the old Personal permission is gone.
- **Pending approval.** Register the second phone again, request
  Personal access and review it on a separate unlocked client. Before
  confirming, remove the requesting phone from the account. Check that
  the review can no longer grant access and the phone clears the displayed
  code on its next check.

In each case confirm that the first phone keeps its session and the
original login still opens at the same revision. Leave provider sign-in
and passphrases out of any test receipt.

## Security boundaries

The WebView presents only the configured vault origin. AndroidX Browser
opens the configured provider (including Keycloak) in a browser-owned
[Auth Tab](https://developer.chrome.com/docs/android/custom-tabs/guide-auth-tab).
The tab captures the exact HTTPS host and `/auth/android/finish` path after
the server handles the provider callback. The existing verified
`/auth/android/return` App Link is reserved for the browser fallback.
A failed or cancelled result never starts another browser automatically.

Each attempt lasts at most five minutes. The returned fragment carries a
single-use code valid for at most 60 seconds and bound to that attempt's
in-memory verifier. No session cookie is copied between apps. WebView messages require the allowed HTTPS origin, main frame and exact
personal vault page. Backgrounding invalidates the vault view.

In native mode the platform creates two non-exportable P-256 keys per scope. The signing key
requires Android user verification for each operation. The app performs key
agreement only inside the matching successful prompt callback. Android checks
hardware-backed storage locally. The service verifies cryptographic possession
and owner consent. It does not provide remote hardware attestation. Android
signing and key agreement keys are application keys, never passkeys. No wallet
connection, biometric sample, device PIN or reusable passphrase is stored by
the device protocol.

The existing vault rotation signer approves the exact device, account and
key generation. The client uses ephemeral ECDH, HKDF-SHA-256 and AES-256-GCM
with the pairing context as authenticated data. The service holds the encrypted
envelope. An independent challenge gates each online release. Device removal
ends associated sessions and prevents future releases. It cannot erase earlier
copies. Suspected compromise still needs data-key rotation. Backups exclude
device envelopes. Offline enrollment, shared membership and agent authority
remain independent.

## Dependency updates

Gradle requires the versions in `gradle.lockfile`. Normal builds use that file
unchanged. When updating a dependency, run the following in this directory
with Gradle 8.13 and the Android SDK installed.

```sh
gradle --write-locks dependencies assembleRelease lintRelease
gradle assembleRelease lintRelease
```

Check the dependency report for failed resolutions. Review the changed
versions and configurations in the generated lockfile before committing it
with the dependency change.

## Local checks

From the code root run `node --test tests/acceptance/standalone-trusted-devices.test.ts`
and `node --test tests/browser/trusted-devices.mjs` with the repository Node
version and Chromium installed. The latter simulates the native interface in
test profiles. It cannot qualify physical keystore enforcement, App Links or
the Android authentication dialog.

## Qualify, verify and unlock

Choose **Qualify device** before sign-in or under **Account → Device security**. [Key Check](../../tests/qualification/android-keystore/README.md) locks an open vault and uses separate temporary keys. After registration, **Verify device** signs a one-time challenge. **Device verified** can appear alongside **Personal · Locked**. Reverify checks authorization immediately. The next automatic check follows in 15 seconds. To open Personal, tap the closed padlock and authenticate separately. Passphrase access remains available without Key Check or openWallet.
