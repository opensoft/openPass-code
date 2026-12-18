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
Web Crypto code. A placeholder activity replaces the provider browser.
Instrumentation delivers explicit intents and serves synthetic HTTP responses
inside the test WebView. Cancellation and a wrong path must cause no redemption.
The accepted return must redeem once with the initiating challenge, reach
the locked vault and offer the passphrase fallback.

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

Require a zero exit code and `result=PASS`. This test leaves verified App Links,
actual provider sign-in, hardware-backed enrollment and biometric or device PIN
prompts for signed physical QA. It does not exercise the Home Screen client
or Autofill service.
