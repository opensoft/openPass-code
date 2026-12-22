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
and Add vault must show Personal as already added with no duplicate
creation action. Both tapping the field and tapping the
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

Use this optional suite to check account registration, separate Personal
approval, a second app profile, removal and re-enrollment in an Android
WebView. It serves the vault on loopback HTTPS. The owner,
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
node --test --test-name-pattern="^Android WebView checks " tests/browser/trusted-devices.mjs
```

The shell accepts only the generated loopback origin and trusts its
disposable public certificate. Each case uses a fresh app signature.
The runner removes its package and reverse port after each case. Discard
the emulator afterward. Leave `OPENPASS_WEBVIEW_AVD` unset for regular
browser runs.

On Windows, run the suite with Node from the existing code directory.
A Windows process reading the tree through a WSL share needs OpenSSL
on its path for the disposable loopback certificate.

Expect eight cases on a standalone build. Each flow runs with openWallet
absent and again with an enrolled adapter that cannot reach it.

- **Account and Personal.** Registration must leave Personal closed with
  no grant. Approve Personal, lock, reload and verify the account again.
  Only a separate unlock may change last use. Removing the account device
  must remove its grant and end its session. Check the original revision 1
  password by passphrase after signing back in.
- **Emergency kit.** Register the phone and verify that phone setup stays
  unavailable until Personal grants access. Cancel generation, then
  generate and confirm a saved copy. Cancel activation and confirm it
  again. Check the renewed phone permission and the original passphrase
  against the same revision 1 login. Check that the code and passphrase
  stayed out of API request bodies.
- **Another copy.** The WebView has different simulated keys from a
  registered client. Check the original-app guidance, simulate an
  unsuccessful signing operation and refresh registration. The original
  client must retain its one registration and be able to open the login.
- **Remote approval.** With the older vault-only bridge, check for approval
  once before and once after the owner approves. A separate verification
  and unlock must be required. After removal and re-enrollment the other
  registered client must still be able to open the same version 1 password.

For a combined Employee build, also set `OPENPASS_TEST_EMPLOYEE_PICKER=1`
to add two company switching cases. The WebView checks the grouped
directory at the emulator's actual size, reviews and cancels a draft in
one company, and saves only in the second. Check database revisions,
the absence of passkey references and the existing Personal baseline.
To run only the new cases with that environment, use the following
command from the code root.

```sh
node --test --test-name-pattern="^Android WebView checks (emergency kit|the Employee picker) " tests/browser/trusted-devices.mjs
```

The WebView touch helper waits for a stable target and sends one touch.
For in-page actions it requires a trusted touch and click. For company
navigation it requires the expected destination URL and the test checks
the named locked view. It never retries a missed action.

## Emergency kit activation

Run the phone cases with Chromium on disposable loopback vaults.

```sh
node --test --test-name-pattern="^Android phone kit " tests/browser/trusted-devices.mjs
```

The simulated prompts cover cancellation, trial unlock, stale permissions,
failed writes, lost responses and recovery. The service timing cases
advance only the disposable service clock when the signed message arrives.
Check one millisecond before and exactly at the 90-second initial proof
and ten-minute activation deadlines. In the idle lock cases, reopening
must require saved-copy confirmation again or discard an expired request.
Both the phone and the original passphrase must still open the same login. Follow the [signed phone
checks](../../../clients/android-vault/README.md#emergency-kit-setup-with-a-phone)
separately to verify actual biometric or device credential prompts.

## Family and company destinations

The browser tests use disposable HTTPS stores and a simulated Android
account bridge. Run the Family-only checks on the standalone build.
The membership-only companies must have no Employee button.

```sh
node --test --test-name-pattern="^Family (picker|grants) " tests/browser/trusted-devices.mjs
```

For combined qualification, use a candidate that contains the Employee
service, web assets and `tests/fixtures/employee.ts` as well as the Family
changes. Setting the option requires the real test service and fixture.
A build with only the Personal and Family implementation cannot pass
the combined check.

```sh
OPENPASS_TEST_EMPLOYEE_PICKER=1 node --test \
  --test-name-pattern="^(Employee picker|Family picker|Family grants) " tests/browser/trusted-devices.mjs
```

To exercise the separate Android Home Screen client, use the combined
build with Chromium installed. This local test uses a Pixel 7 touch
profile with simulated standalone display and background events. It
does not install an app, load a device bridge or contact a QA vault.

```sh
OPENPASS_TEST_HOME_SCREEN_PICKER=1 node --test \
  --test-name-pattern="^Android Home Screen picker " tests/browser/trusted-devices.mjs
```

Require both the missing and unreachable openWallet cases. Background
the app with the Personal and Family pickers open and with a company
save awaiting confirmation. Check that each vault locks and clears its
protected view. Only the second company's explicit save may create a
work revision. Return to Personal and verify revision 1, passphrase
kit setup and the absence of phone-only controls.

For a desktop browser other than Chromium, set
`OPENPASS_TEST_APPROVAL_BROWSER=firefox` or
`OPENPASS_TEST_APPROVAL_BROWSER=msedge` alongside
`OPENPASS_TEST_EMPLOYEE_PICKER=1`. Select
`^(Trusted device review|Employee picker|Family picker) `. The Android
simulation stays in Chromium. The owner uses the keyboard to review and
cancel a draft in each company. The test checks the initial Cancel focus,
blank fields on switching and locked Family on return. Only the simulated
phone confirms a save, in the second company.

To exercise the Linux app, use the same disposable Chromium wrapper and
Xvfb setup as the Linux desktop job. The launcher needs a private temporary
profile and the test fixture's certificate pin.

```sh
OPENPASS_TEST_EMPLOYEE_PICKER=1 OPENPASS_TEST_LINUX_APPROVAL=1 \
  xvfb-run -a node --test --test-name-pattern="^Linux destination switch " tests/browser/trusted-devices.mjs
```

On the disposable Windows desktop runner, use the existing launcher
fixture with `OPENPASS_TEST_WINDOWS_APPROVAL=launcher`, set
`OPENPASS_TEST_EMPLOYEE_PICKER=1` and choose the test name pattern
`^Windows launcher destination switch `. Set `OPENPASS_TEST_DESKTOP_LAUNCHER`
to the published executable. Follow the [Windows picker checks](../../../docs/windows-desktop.md#organization-picker)
and record the executable, browser and simulated Android results separately.

## Account device and emergency kit rollback

Use a disposable test environment with the browser dependencies installed.
Export the previous service and its web assets into an empty temporary
directory under the project so both builds can resolve the test dependencies.
Only run this check against a trusted revision. The test imports that code
and creates its own synthetic vault and simulated Android profiles.

```sh
set -eu
ref=ef0159c71f70205274c3b10a43e5b90304580bdc
previous=$(mktemp -d "$PWD/.previous-vault.XXXXXXXX")
git archive --format=tar --output="$previous/source.tar" "$ref" src package.json package-lock.json extensions
tar -xf "$previous/source.tar" -C "$previous"
npm ci --prefix "$previous" --omit=dev --ignore-scripts
OPENPASS_TEST_ROLLBACK_ROOT="$previous" node --test \
  --test-name-pattern='^Android (account|kit) rollback ' tests/browser/trusted-devices.mjs
```

Expect 14 passes. Run four account approval decisions and three
emergency kit decisions with openWallet absent and again with an
unreachable adapter. Each case runs the pinned service with its own
web assets, upgrades to the candidate, rolls back, then upgrades again.
Both versions must read the same synthetic login at revision 1.

For the emergency kit cases, the pinned version starts with an active
passphrase kit and a vault-only phone. The candidate adds a second
phone registered to the account and authorized for Personal.

| Decision | Expected on the pinned service and after upgrading again |
| --- | --- |
| Activate and keep the replacement | The passphrase works on the pin. The linked phone needs the candidate, fresh sign-in, account verification and a separate unlock. |
| Activate and recover | The superseded code fails locally. The new kit recovers the vault on the pin and consumes the renewal. Reopening requires the new passphrase. |
| Interrupt before activation | Only the original kit recovers the vault. Recovery leaves neither phone authorized for Personal. |

CI runs the Android cases and their complement in separate jobs. The
accounts job runs rollback as a separate process and checks its pass
count. With the variable unset, the ordinary suite uses only the current
service. Discard the temporary environment after the check. Never record
the test codes, passphrases or keys.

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

For a separate QA app installed alongside the standard vault, use the
exact package ID and bare hostname from the approved test deployment.
The package must use the vault's `.qa` suffix with an optional identifier.
Do not derive the expected values from the artifact under test.

```sh
python3 tests/qualification/android-vault/check_package.py "$APK" --isolated-qa "$PACKAGE_ID" "$VAULT_HOST"
```

This mode also checks that only the vault activity claims the expected
HTTPS return path `/auth/android/return` with automatic verification.

On a physical test phone, identify the intended Android profile before
installation. Confirm its ID with the owner and check the profiles that
already contain the test package. Use the same serial and explicit profile
for initial installation and every update.

```sh
adb -s "$SERIAL" shell pm list users
adb -s "$SERIAL" shell pm list packages --user "$PROFILE_ID" "$PACKAGE_ID"
adb -s "$SERIAL" install --user "$PROFILE_ID" -r "$APK"
adb -s "$SERIAL" shell pm list packages --user "$PROFILE_ID" "$PACKAGE_ID"
```

Avoid a device-wide install. On phones with cloned apps, the same package
can appear under two icons with separate local keys and app data. Check the
foreground activity's profile after the sign-in return. If another copy
already exists, leave it intact and use the originally registered profile.
A successful fingerprint prompt alone does not prove registration. Check
the service confirmation and the locked state of Personal separately.

After installation, check `adb -s "$SERIAL" shell pm get-app-links "$PACKAGE_ID"`
for a verified association with that host. Check that the original vault
does not also list the isolated host. Without the option the checker still
requires the standard vault package.

The check verifies the signature and alignment, checks that Key Check is
private and follows the compiled extraction rules to verify the cloud
backup and device transfer exclusions. Compare the installed APK digest
with the tested artifact separately. The check does not establish signer
identity, exercise a real transfer or test hardware key protection.
