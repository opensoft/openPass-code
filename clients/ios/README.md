# iPhone Password AutoFill

This development build lets the standalone openPass vault hand off one saved
password to the iPhone Password AutoFill picker. The native app imports one
encrypted login from Files. In the system picker, the user enters its transfer
passphrase and taps **Fill password**. The extension returns the username and
password through AuthenticationServices. Passkey storage and use stay in
openWallet.

## Build and try on an iPhone

1. Open `openPassAutoFill.xcodeproj` in Xcode. For device installation, use a
   development team that can provision the app ID, extension ID, Password
   AutoFill capability, and shared app group for both targets.
2. Build and run the `openPassAutoFill` scheme on a paired iPhone. In system
   AutoFill settings, enable openPass alongside the existing providers.
3. Set `"iphoneAutoFill": true` in the disposable standalone vault configuration
   before launching it. The setting defaults to off. Sign in and save a synthetic login
   for a controlled HTTPS test site. Select the login, open **iPhone Password
   AutoFill**, and download the encrypted login to On My iPhone in Files with a new transfer
   passphrase. Use a strong, unique passphrase for this copy.
4. In **openPass AutoFill**, choose the file and import it using that transfer
   passphrase. On the test site, open the system password picker from the login
   field and select openPass. Enter the transfer passphrase, review the site,
   tap **Fill password**, and submit the site's form.
5. Confirm no fill on a different host, when canceling, with a wrong transfer
   passphrase, after removing the imported login, and after the copy expires.
   Remove the copy, delete the downloaded file, and restore the previous
   provider preferences after testing.

The build uses a single file containing only an encrypted copy and expires it
in the app and extension after one hour. Export requires an unlocked, current
personal-vault login and is unavailable for accounts with managed travel or an
organization policy. Vault edits, vault lock, and offline policy changes do
not recall a file that has already been saved. Remove the local copy from the
app and delete the original download from Files when finished.

URL requests must match the saved HTTPS host and port. For domain-only
requests the system supplies a hostname, so the provider requires the exact
hostname and a saved default HTTPS port. It uses only the system's most
specific identifier. The extension does not publish automatic suggestions or
retain the transfer passphrase. The containing app and extension share the
ciphertext in an iOS data-protected directory excluded from device backup.

To run Apple checks, start the **Test** workflow manually with
`include_apple` enabled. Pull requests, pushes and default manual runs
skip these checks. The opted-in macOS job builds the simulator app, checks
browser export against Swift import, tests encrypted import and removal,
and builds the unsigned arm64 iPhone app and provider. The workflow also
runs two disposable iPhone simulators. One checks Safari fill and verifies that
a wrong transfer passphrase or a different port leaves both fields empty.
The other waits for the imported copy to expire and checks refusal and
empty fields. Each Safari job uses a synthetic login and trusts its local
TLS fixture only in its own simulator. These tests require no signing secrets.

Signed device acceptance still covers registration, access to the shared
app group, Safari fill and refusal, and VoiceOver on a physical iPhone.

## Test browser downloads with the Swift importer

With `include_apple` enabled, the workflow builds the Swift test tool on each
disposable Safari runner. It runs the mobile vault in Playwright WebKit
with iPhone 16 emulation, with openWallet absent and with an enrolled
wallet unavailable. Each run selects a synthetic login, downloads its
encrypted copy, changes the password in another profile, checks stale
export refusal, and exports the refreshed selection.

The Swift test reads those exact downloads. The harness sends synthetic
expectations through standard input. The importer checks the exact site,
username, password and one-hour lifetime. It must refuse a different
transfer passphrase, modified ciphertext and an expired copy. The
revision numbers in the test describe the selected vault item. The iPhone
copy format has no revision field. Keep the existing non-default port
fixture and simulator tests as separate checks.

For a browser-only rehearsal, install the locked dependencies and
Playwright WebKit, set `OPENPASS_TEST_MOBILE_BROWSER=webkit`, and run
`node --test tests/browser/mobile-vault.mjs` from the code repository.
Leave `OPENPASS_TEST_IOS_IMPORT` unset. The test simulates the Home Screen
signal, background events and elapsed time. Signed installation, app
group access, system AutoFill and VoiceOver need a physical device.

## Prepare an Ad Hoc build for physical acceptance

1. On the signing Mac, check out the code revision from the assembly being
   tested. Confirm the intended QA iPhone is registered and enabled under the
   signing team. Use an Ad Hoc profile for each target, one for
   `one.opensoft.openpass.autofill` and one for
   `one.opensoft.openpass.autofill.PasswordProvider`. Both profiles must cover
   the QA device and authorize the same distribution identity, Password
   AutoFill capability, and `group.one.opensoft.openpass.autofill` app group.
   Verify the matching private key is available in the signing keychain.
   [Apple Ad Hoc provisioning](https://developer.apple.com/help/account/provisioning-profiles/create-an-ad-hoc-provisioning-profile)
2. In Xcode, select the `openPassAutoFill` scheme and an iOS device destination,
   then choose **Product > Archive**. Export from Organizer for **Release
   Testing** with the two profiles, then install the exported IPA on the
   registered QA device through Device Hub or Apple Configurator.
   [Apple device distribution](https://developer.apple.com/documentation/xcode/distributing-apps-to-your-development-devices)
3. Run the Safari fill and refusal cases above, then use VoiceOver to navigate
   the import controls and the system picker. Record the assembly and code
   revisions, the IPA SHA-256, iOS version, and individual results in the
   acceptance receipt. Keep the device identifier, provisioning profiles,
   signing material, and synthetic login values out of the receipt.
