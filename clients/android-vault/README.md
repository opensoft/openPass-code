# Trusted personal vault on Android

This is an opt-in Android 12+ client for a standalone HTTPS vault. It uses the
same personal vault and provider policy as the web client. The Home Screen app,
ordinary tabs and Android Autofill provider retain their existing access. An unlocked personal web vault can approve a request if the service enables
device trust. Only the dedicated vault app supplies the Android key interface.

### Device support

Android 12 or later supports the standalone passphrase flow. The native app
also checks for hardware-backed ECDH key agreement before offering local
device trust. Android reports that capability through
[FEATURE_HARDWARE_KEYSTORE version 100 or later](https://developer.android.com/reference/android/content/pm/PackageManager#FEATURE_HARDWARE_KEYSTORE).
An OS update alone does not guarantee that the device has this hardware.
The app still checks user verification and the protection of each generated
key. It never substitutes software keys.

On a phone without this capability, sign in and check the explanation on the
lock screen. Unlock with the vault passphrase and open **Trusted devices**.
Check that inventory and approval for another device remain available, while
local enrollment and local PIN or biometric unlock are absent. Lock again
and verify passphrase access. No local pairing request should be issued.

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
   before enrolling a disposable account. Sign in using the system browser.
   Select **Continue in openPass** within a minute. If the association or
   pending request is missing, restart sign-in from the app. Do not copy a
   return URL or disable link verification.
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

## Security boundaries

The Android app presents only the configured origin. Provider pages run in
the external browser. The callback yields a 60-second, single-use code bound
to the initiating app's in-memory verifier. No session cookie is copied between
apps. WebView messages require the allowed HTTPS origin, main frame and exact
personal vault page. Backgrounding invalidates the vault view.

The platform creates two non-exportable P-256 keys per scope. The signing key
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
