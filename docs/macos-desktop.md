# macOS desktop client

The macOS development build opens the standalone vault in a Chromium or
Google Chrome app window. Install Xcode Command Line Tools and install either
browser in `/Applications`. The launcher uses Chromium first when both are
present.

1. [Configure and start the standalone vault](standalone-vault.md#start-on-a-development-machine)
   with a trusted HTTPS certificate and a configured identity provider.
2. From the code checkout, build the app bundle for this Mac.

   ```sh
   ./desktop/macos/build.sh
   ```

3. Open `dist/macos/openPass.app` in Finder. It opens
   `https://127.0.0.1:8443` by default. For a different port, use:

   ```sh
   open -n ./dist/macos/openPass.app --args --origin https://127.0.0.1:9443
   ```

The app shows an alert if the launcher cannot open the browser. For Terminal
automation, run `./dist/macos/openPass.app/Contents/MacOS/openPass --cli` to
receive errors on standard error.

The launcher accepts only a canonical HTTPS origin on `127.0.0.1`. The
browser applies its normal certificate validation. Each vault origin gets a
separate private browser profile in
`~/Library/Application Support/openPass/Desktop/Profiles`. Select **Lock
vault** or **Sign out** before sharing your macOS session.

The app uses the existing vault page to sign in, save, search, unlock, and
recover credentials. openWallet remains optional and retains passkey storage.
Developer ID distribution, system-wide autofill, and OS-backed unlock
require separate qualification.
