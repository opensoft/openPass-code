# Standalone Android vault lifecycle test

Use a fresh, disposable Android 14 Google APIs emulator with a name starting
with `OpenPass_A03_`, no screen lock and no openPass packages. Keep it separate
from any phone or signed-in profile. The test uses the reserved `vault.invalid`
origin, an in-memory synthetic provider and an empty browser-extension binding.
It needs Python 3.10+, JDK 17+, Android SDK 36, build tools 35.0.0, platform tools
and the Gradle version listed in the [client guide](../../../clients/android-vault/README.md).
Set `JAVA_HOME` and `ANDROID_HOME`. Set `ANDROID_ADB_SERVER_PORT` if using a
dedicated ADB server.

Build the unsigned default APK without a host override. From the code root,
substitute the serial and AVD name of the disposable emulator below.

```sh
gradle -p clients/android-vault assembleRelease
python3 tests/qualification/android-vault/run.py emulator-5626 OpenPass_A03_API34
```

The runner builds a separate test APK. It signs temporary copies of both
packages with a fresh one-day key, removes the key, installs the copies on
the named emulator and checks their removal afterward. Discard the emulator
when finished. No release signature, account or provider setup is needed.

The app runs its own Android activity, native messaging, vault modules and
Web Crypto code. Instrumentation intercepts the browser request and checks
the Auth Tab flag, HTTPS host, callback path and new challenge. A test-only
activity returns synthetic browser results. A placeholder exercises the
legacy App Link on the stock emulator without an Auth Tab provider.
Cancellation, failed domain verification and wrong origins or paths must
cause no redemption. Both success paths must redeem once for the initiating
challenge and return to a locked vault. For the direct return, the
fixture holds the response while the probe sends a second touch to the
sign-in control. It checks that only one launch and one exchange occurred.
The WebView serves only local fixtures. A real browser, domain association and Keycloak still require
separate signed phone qualification.

The probe sends Android touch events to visible controls in the WebView.
It checks the device explanation, signed-in name, menu order, Account
dialog and Personal selection. Personal must stay locked when selected,
and Add vault must be disabled. Both tapping the field and tapping the
closed padlock must bring up the keyboard with the input and Unlock
button in view. The probe submits from the padlock flow with the keyboard
still up. On success Personal must take focus, Android must dismiss the
keyboard and the WebView must return to full height. The probe taps Lock
without scrolling. Lock must clear the item list and the passphrase.
Reopening must show the same synthetic item. Passphrase access alone
must leave the device unverified.

Rotation and continuous foldable display changes must preserve the
unlocked view. If Android hides the page during a fold or unfold,
the probe checks at that event that the vault locks and clears its
contents. It then requires a fresh passphrase to see the item again.
Switching away must also clear the vault. Returning must show a locked
vault with no item or passphrase displayed. Signing out from the menu
must end the synthetic session and clear the displayed identity.

After sign-out, a separate offline WebView loads the same vault page with a
synthetic device bridge and approval service. With only a different phone on
the list, tapping Check approval must leave the request pending and Personal
locked. After approval, one more touch must read the list once, clear the
request and offer Verify device and Unlock with this device. Personal must
remain locked and unverified. The test rejects any automatic verification,
unlock or item read. The original activity retains its real hardware checks.

Require a zero exit code and `result=PASS`. This test leaves verified App Links,
actual provider sign-in, hardware-backed enrollment and biometric or device PIN
prompts for signed physical QA. It does not exercise the Home Screen client
or Autofill service.

## Android WebView with the standalone vault service

Use this optional test to check desktop approval, removal and re-enrollment
in an Android WebView. It serves the vault on loopback HTTPS. The owner,
provider and second phone use separate local Chromium contexts. Android
runs the real vault page and service requests with simulated device keys,
user verification and Auth Tab callbacks. The test does not measure
physical biometric or hardware enforcement.

Use the Android prerequisites above, the Node version from `.node-version`,
`npm ci` and Playwright Chromium. Start a fresh Android 14 Google APIs
emulator under a dedicated ADB server on a nondefault port. Keep physical
devices off that server and verify it lists only the emulator. From
the code root, set the three values to match that running instance.

```sh
export ANDROID_ADB_SERVER_PORT=5687
export OPENPASS_WEBVIEW_AVD=OpenPass_A03_Approval
export OPENPASS_WEBVIEW_SERIAL=emulator-5682
node --test --test-name-pattern="Android WebView checks remote approval" tests/browser/trusted-devices.mjs
```

The shell accepts only the generated loopback origin and trusts its
disposable public certificate. Each case uses a fresh app signature.
The runner removes its package and reverse port after each case. Discard
the emulator afterward. Leave `OPENPASS_WEBVIEW_AVD` unset for regular
browser runs.

Both openWallet cases (absent and unreachable) require a single approval
check on the existing page, separate verification while locked and an
explicit unlock before last use changes. The other registered client
must still be able to open the same version 1 password.

## Unsigned vault build checks

After `gradle -p clients/android-vault assembleRelease`, run the following
from the code root with the Android SDK and Java configured as above.

```sh
python3 tests/qualification/android-vault/check_build.py -v
```

The Android job checks the single unsigned release APK. It checks alignment,
the vault package and release flags, private Key Check activity and the
compiled exclusions for cloud backup and device transfer. The tests also
cover incomplete exclusions and ambiguous compiled resources. This step
does not sign the app, verify its signer or exercise an Android transfer.

## Vault backup and device transfer on Android 14

Use a **disposable** Android 14 Google APIs x86_64 AVD with no accounts,
a name such as `OpenPass_A03_BackupTest`, and a separate ADB server on a
nondefault port that sees only that emulator. The test installs disposable
packages, initializes the emulator's device-transfer data, changes backup
settings, and uninstalls and reinstalls both packages. Discard this AVD
after each run, including any interrupted or failed run.

Build the default unsigned `vault.invalid` APK as above. Wait for boot
and Google Play services to finish starting. Set the ADB port to match
that emulator. Verify that the local, Google backup and Google migration
transports are listed. Start with the Google backup transport selected,
Backup Manager disabled and no backup test settings.

```sh
export ANDROID_ADB_SERVER_PORT=5687
adb -P "$ANDROID_ADB_SERVER_PORT" -s emulator-5682 shell bmgr list transports
python3 tests/qualification/android-vault/test_backup_transport.py emulator-5682 OpenPass_A03_BackupTest
```

The test follows [Android's backup and device-transfer test procedure](https://developer.android.com/identity/data/testingbackup).
A disposable signing identity lets instrumentation seed synthetic markers in
the app root, files, database directory and shared preferences. The control
package allows backup of just those four markers and has no vault functions.
Each round verifies
both installed APKs, confirms the four markers in each app, checks the
package results, then reinstalls and reads the markers again. Require a
zero exit code and **control 4/4, vault 0/4** for both transports. A generic
transport rejection without a fresh empty-data message fails the transfer
check. This exercise covers an emulator. Physical migration and cloud
restore remain separate.

## Signed vault package checks

Set `ANDROID_HOME` and `JAVA_HOME` as above. With Android SDK Command-line
Tools installed under `cmdline-tools/latest`, check the signed APK before
installation. Run this from the code root.

```sh
python3 tests/qualification/android-vault/check_package.py path/to/signed-vault.apk
```

The check verifies the signature and alignment, checks that Key Check is
private and follows the compiled extraction rules to verify the cloud
backup and device transfer exclusions. Compare the installed APK digest
with the tested artifact separately. The check does not establish signer
identity, exercise a real transfer or test hardware key protection.
