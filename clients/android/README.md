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
   Select **Fill with openPass**, review the package, enter the transfer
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
