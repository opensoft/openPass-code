# Android Password Autofill

This development app fills a single imported login through Android's system
Autofill picker. It works with the standalone openPass vault. Passkey storage
and use stay in openWallet.

## Build and try a synthetic login

1. Install JDK 17, Gradle 8.13 and Android SDK 36. Run
   `gradle -p clients/android assembleDebug` from the code repository root.
   Install the debug APK on a test device running Android 13 or later.
2. In Android settings, select openPass as the Autofill service. Open the
   native app and enter a supported installed target's package name. Use
   **Show signing fingerprint** to read its current SHA-256 certificate
   fingerprint. Check that the package and fingerprint match the intended
   app before exporting.
3. Enable `"androidAutoFill": true` in the disposable standalone vault
   configuration. Save a synthetic login. Under **Android Password Autofill**,
   enter the target package and fingerprint, choose a unique transfer
   passphrase, and download the encrypted login.
4. In the Android app, enter the same package, choose the download in the file
   picker, and import it using the transfer passphrase.
5. Open the target's native login form and invoke its system Autofill menu.
   Verify **Fill with openPass** is readable in the suggestion before tapping it.
   Repeat in light and dark mode. Check the rendered text as well as the
   accessibility label. Select the suggestion, review the package, enter the transfer
   passphrase, and select **Fill password**. Use the synthetic form to
   verify the filled account and password.
6. Clear the target form and verify it requires a fresh confirmation.
   Exercise cancellation, a wrong passphrase, expiry, and import removal.
   Delete the original download once the test is finished.

The app verifies the requesting activity, the installed signing certificate,
and one explicitly marked native username and password field. The supported
development scope is a launchable app with one current signer. Browser and
WebView forms, ambiguous fields, and unapproved apps are ineligible.
Availability of a marker depends on the target app's Android Autofill hints.
The Android system receives the decrypted username and password once after
confirmation. The app keeps the encrypted copy in private storage excluded
from backups. A saved copy expires after one hour. Removing or changing the
source login does not recall a file that has already been exported. Use
**Remove imported login** to clear the app's copy.

The synthetic target in `Tests/fixture` reports only whether both form values
match its fixture. Its case outcomes can be used without logging credential
values. The Java tests in `Tests` assess interoperability with the browser
export and verify rejection of invalid transfers.

## Android 12 QA

The standard provider still requires API 33. For a synthetic test on Android 12
or 12L, build with `gradle -p clients/android -Pandroid12Qa=true lintDebug lintRelease assembleRelease`.
Sign that APK and the synthetic target in `Tests/fixture` with separate test keys.
The fixture manifest declares API 31 as its minimum. Both apps target API 36.
Verify the installed target certificate before creating a new test transfer.

The [Android provider job](../../.github/workflows/android-autofill.yml)
builds and lints the standard debug and unsigned release providers before
building the Android 12 QA provider and synthetic login app. It verifies
the minimum API, target API, backup and cleartext settings in all four
manifests and checks the fixture launcher. It rejects debuggable release
packages. The two provider release variants share an output path, so check
the standard package before building with the QA flag. The host test in
`Tests/EnvelopeReadTests.java` exercises the bounded file reader.
Provider selection, rendering and confirmation require the device tests below.

API 31 is the minimum for an explicitly ephemeral authenticated dataset.
Android 12 uses the older field builder and package lookup APIs, checks the
type of the returned assist structure, and enforces the same single-use
confirmation, signer, native form, lifetime, and transfer size limits.

After a successful fill, select **Clear without ending session** in the fixture.
Try the suggestion again if it appears. Cancel any new prompt, then use
**Check fields**. Expect **empty login**. Use **Clear fields** and **Request
autofill** to start a new session and verify that the passphrase is required
again. Test ambiguity, WebView rejection, expiry, and removal separately.
Keep this opt-in build limited to synthetic data on test devices.

## Test the browser download with the Java importer

The Linux code job compiles the app's unchanged PasswordTransfer class and
the test harness with JDK 17. The checksum-pinned Android JSON library is
only on the test classpath. It is never packaged into the app. The job
runs the fixed revision 2 fixture, then sets
`OPENPASS_TEST_ANDROID_CLASSPATH` to the compiled classes and the JSON jar
for `node --test tests/browser/mobile-vault.mjs`. Follow the mobile step
in [the workflow](../../.github/workflows/test.yml) to reproduce it.

The Java test reads the encrypted Chromium downloads at revisions 1 and 3
and compares them with the expected synthetic values supplied through
standard input. Between downloads a second profile changes the login.
The test requires the stale export to fail and the next download to use
the current password. It repeats with no wallet and with an unreachable
wallet. The browser-only command still works without the classpath.
A physical device is needed to qualify the Android file chooser, Autofill
service and system picker on that device.
