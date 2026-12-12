# Windows desktop client

openPass Desktop is a Windows executable that opens the standalone vault in a
Microsoft Edge app window. Use it with a configured standalone service on the
same computer. The service handles provider sign-in, and the vault client runs in
the Edge window. Save and edit records, unlock with your vault passphrase, and
use the existing emergency kit recovery flow. openWallet is optional for
ordinary vault use and retains passkey storage.

## Build and open the app

1. Install the .NET 8 SDK and Microsoft Edge. Build the client on Windows from
   the code repository root.

   ```powershell
   dotnet publish desktop/windows/openPass.Desktop.csproj -c Release -o dist/windows
   ```

2. [Configure and run the standalone vault](standalone-vault.md#start-on-a-development-machine).
   Use the vault's configured identity provider and trusted HTTPS certificate.
3. Open `dist/windows/openPass.Desktop.exe`. It defaults to
   `https://127.0.0.1:8443`. To select another port, pass the exact origin to the
   app or put it in a Windows shortcut.

   ```powershell
   .\dist\windows\openPass.Desktop.exe --origin https://127.0.0.1:9443
   ```

The output is a framework-dependent Windows build. Keep the published files
together and use the .NET 8 Desktop Runtime on the launch computer. The first
run may show browser or provider prompts under local policy.

## Profile and validation

The app launches the system-installed Edge executable with a dedicated
per-origin profile under `%LOCALAPPDATA%\openPass\Desktop\Profiles`. Edge
applies its normal TLS validation and user or organization policies. Use the
vault's **Lock** control or **Sign out** before leaving a shared Windows
session. The dedicated profile can retain the browser session. The vault's
normal idle lock and session expiry still apply.

Run the launcher checks with:

```powershell
dotnet run --project tests/windows/desktop/OpenPass.Desktop.Tests.csproj -c Release
```

Run the Edge app-mode acceptance separately using a disposable fixture:

```powershell
npm ci
node --test tests/windows/desktop/vault.test.mjs
```

The default test uses separate temporary Edge profiles. It verifies keyboard
sign-in, saving and finding a login, locking, recovery, exact password
readback and sign-out across reload. With the published executable set in
`OPENPASS_TEST_DESKTOP_LAUNCHER`, the Windows job also checks TLS startup
and runs the workflow through two windows opened by the executable. That
test uses a fresh per-origin profile and clears session cookies before
the second launch. It runs only on a disposable GitHub-hosted Windows
runner or in Windows Sandbox. The TLS pin applies only to the fixture.

The launcher has no native autofill service, Windows Hello unlock, or mobile
client. Existing web autofill uses the separate browser extension workflow.
Signed installation and end-to-end Windows desktop qualification are tracked
separately from the development build.
