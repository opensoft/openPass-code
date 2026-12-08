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

The hosted macOS job builds the unsigned iOS simulator app and verifies
interoperability between the browser export and Swift importer. System picker
registration, app group access with device signing, and Safari fill are
physical acceptance checks.
