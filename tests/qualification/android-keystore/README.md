# openPass Key Check

Use this offline check to compare Android 12 or newer phones before testing
trusted-device unlock. It works without a vault, openWallet, an openPass login
or a connection to a server. The APK requests only `USE_BIOMETRIC`. The same
screen is also available as a private activity in the integrated Android Vault QA build.

## From openPass Vault

Sign in to the Android **openPass Vault** app. You can leave the vault locked.
Tap the profile icon, then **Account → Device security → Qualify device**.
Opening the checker locks an open vault. Check the phone as below, then
tap **Clear and exit** to return. The hosted web shortcut and Autofill
provider do not contain this Android screen.

## Check a phone

1. Open **openPass Key Check** and tap **Check phone**. Keep the app in front.
   The phone checks native P-256 agreement or selects the compatibility
   diagnostic for Keystore feature versions 40–99.
2. Tap **Encrypt sample** and authenticate when Android asks. The app also
   attempts to decrypt without another prompt. That attempt must be refused.
3. Tap **Test Cancel**. Keep your finger off the sensor and tap **Cancel** on
   the Android prompt. If Android recognizes you first, step 3 turns red. Tap **Try again**, keep your finger away from the sensor, look away from the camera and tap **Cancel**.
4. Tap **Decrypt sample** and authenticate. The reopened sample must match.
5. Tap **Sign challenge** and authenticate. The original signature must verify
   and a one-byte change must fail verification.

Use an existing strong biometric. Android may accept a different strong
modality such as face authentication. Record which one you used separately.
Do not change enrollment, device-management policy or screen lock to complete
a test. The screen skips unavailable operations and continues independent ones.
If you leave during a check, reopen the app to clear any remaining keys and
start over. If cleanup fails, retry **Clear and exit**.

## Compare results

| Result | What it establishes |
| --- | --- |
| Key agreement | The phone matched a local P-256 peer using native protected agreement or, in compatibility mode, a temporary software agreement key sealed with a hardware-backed AES key. |
| Encryption | AES-256-GCM required authentication on the tested path. Decryption without a prompt was refused, cancellation kept the sample closed, and authenticated decryption matched. |
| Digital signing | A biometric-authorized P-256 ECDSA signature verified on the original random challenge and rejected altered data. |

**Ready** means a protected key is prepared. **Passed** requires the corresponding
operation to complete. **Skipped** means a prerequisite was missing.
**Unavailable** means the device could not establish the required capability or
protection. **Failed** means the check could not verify an expected result.

For compatibility mode, passing encryption and signing alone is insufficient.
The diagnostic must also match the local peer using the sealed agreement key.
Qualification describes this installation and protection method. It grants
no device approval and does not test online authorization, remote attestation,
PIN access, revocation or recovery. Use the passphrase if trust is unavailable.

The app uses fresh random samples and three dedicated `keycheck.synthetic.*`
aliases. It checks local Android Keystore metadata for TEE or StrongBox.
Encryption and signing also check per-operation hardware authentication,
strong biometrics and invalidation on enrollment change. It does not modify
the phone’s enrolled biometrics to exercise invalidation.

After all checks pass and the test keys are removed, **Device qualified** offers **Done** to return or **Send report** to preview the results. The Android share sheet opens only when you choose **Share report** in the preview. On return the qualification row pulses five times, unless motion is reduced. The vault stays locked. For incomplete checks, use **Review report** to see details. The preview includes
the phone model, Android version, Keystore version, check version and results.
It omits device identifiers such as the serial number, account information,
keys, samples and raw logs. **Share report** opens Android’s share sheet for
the displayed text. Review recipients carefully. There is no automatic upload
or saved result history. Tap **Run again** for a new check or **Clear and
exit** to finish.

## Build and test

For the standalone QA APK, use Python 3, JDK 17+, Android SDK platform 31
and build tools 36.1.0. Set `ANDROID_HOME` and put the JDK binaries on PATH.
From this directory, use a new output path outside the repository.

```sh
python3 build.py /path/to/output/openPass-Key-Check-1.1-qa.apk
```

Each QA build has a new disposable signing certificate. Record the APK digest
and signer fingerprint printed by the build. A differently signed build cannot
update an installed copy with the same ID. For managed devices use approved
distribution. Keep signing continuity in mind before distributing updates.

Run the report, sealed agreement and restart tests with the JDK alone.
The write and restore steps run in separate processes. These checks exercise
state handling and a synthetic peer. Hardware enforcement needs a real phone.

```sh
classes="$(mktemp -d)"
src=src/one/opensoft/openpass/keycheck
javac --release 11 -encoding UTF-8 -d "$classes" \
  "$src/CheckReport.java" "$src/WrappedAgreement.java" "$src/QualificationStore.java" \
  tests/CheckReportTest.java tests/WrappedAgreementTest.java tests/QualificationStoreTest.java
java -cp "$classes" one.opensoft.openpass.keycheck.CheckReportTest
java -cp "$classes" one.opensoft.openpass.keycheck.WrappedAgreementTest
state="$(mktemp -d)"
java -cp "$classes" one.opensoft.openpass.keycheck.QualificationStoreTest write "$state"
java -cp "$classes" one.opensoft.openpass.keycheck.QualificationStoreTest restore "$state"
```

## Android Vault integration

The Android Vault Gradle build includes the library as a private activity
with no launcher or external intent filter. Choose **Qualify device** on the
sign-in or vault page or under **Account → Device security**. Opening it
locks an open vault. Only the configured top-level vault page can display
the local status. A completed check with confirmed test-key removal saves
a four-byte success marker for the current check format and protection method
in Android’s no-backup directory. Starting a retest clears the marker.
Restoring it never replays the completion animation. No report, biometric
data, credential, identifier or authorization is saved in the marker.
