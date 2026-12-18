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
4. With a disposable unlocked vault, open **Trusted devices**, choose
   **Trust this device**, name the phone and verify locally. Check its name,
   enter the vault passphrase and choose **Approve this device** within three
   minutes. The same phone verifies the returned request against its own
   enrollment, so there is no code to manually compare. Confirm that a wrong
   passphrase leaves the device unapproved. Lock the vault, then choose
   **Unlock with this device**. Test both a strong biometric and screen-lock
   credential where supported. On a second device use **Ask another device to
   approve**. Compare the code on the already unlocked client within three
   minutes. Confirm, check approval on the target and verify locally.
5. Rotate the unlocked vault in both directions. On a foldable, switch
   between the inner and cover displays while the app stays visible. The
   same unlocked page should reflow without restarting the idle timer.
   Leaving the app or turning the screen off must still lock it, including
   when folding turns the screen off.
6. Check denial, app switching, five-minute idle lock, sign-out, loss of
   connectivity, provider expiry, revocation during an unlock, and recovery
   with a previously activated kit. Verify the original item and its revision.
   Use only synthetic data for evidence. Recovery, kit and key changes retire
   device trust. Retire the disposable enrollments after qualification.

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
