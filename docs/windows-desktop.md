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

## Approval, removal and recovery during phone unlock

Run the desktop approval checks from the code root on Windows after `npm ci`.
Use a local test account with Edge installed. This test creates its own
disposable vault and Edge app profiles.

```powershell
$env:OPENPASS_TEST_WINDOWS_APPROVAL = 'edge'
try {
    node --test --test-name-pattern="Windows desktop approval" tests/browser/trusted-devices.mjs
} finally {
    Remove-Item Env:OPENPASS_TEST_WINDOWS_APPROVAL
}
```

The Windows runner sets `OPENPASS_TEST_WINDOWS_APPROVAL` to `launcher` and
`OPENPASS_TEST_DESKTOP_LAUNCHER` to the executable it just published. In
that mode the executable opens the approving window. A separate Edge app
profile performs recovery in both modes. Opening the executable twice
would reuse the original profile and replace its sign-in. Keep the
executable test on a disposable hosted runner or in Windows Sandbox.

Expect four passes, one per scenario with openWallet absent and again
with its lookup unavailable. The tests use simulated Android phones.

- **Recovery** uses a second desktop profile to recover the vault during
  a phone unlock. The approving desktop and the phone must lose access.
  The new passphrase must open the same login at revision 1 with no
  trusted devices.
- **Targeted removal** uses the approving desktop to remove one of two
  phones while its successful unlock reply is delayed. Its session must
  already be invalid before the reply reaches the app. The desktop and
  the other phone must still open the original login at revision 1.

## Organization picker

Use the combined Personal, Family and Employee build in Windows Sandbox or
on a disposable GitHub-hosted Windows runner. After publishing the launcher,
run the following in a fresh PowerShell session from the code root.

```powershell
$env:OPENPASS_TEST_DESKTOP_LAUNCHER = 'dist/windows/openPass.Desktop.exe'
$env:OPENPASS_TEST_WINDOWS_APPROVAL = 'launcher'
$env:OPENPASS_TEST_EMPLOYEE_PICKER = '1'
node --test --test-name-pattern="^Windows launcher destination switch " tests/browser/trusted-devices.mjs
```

Require two passes and a diagnostic for each confirming the published
executable opened a separate Edge window at the pinned loopback origin.
One case omits openWallet and the other makes it unreachable. Each
switches destinations, checks ownership before saving, cancels a draft
and checks the revisions in the disposable store.

If Windows prevents the executable from starting, keep the launcher check
open. For a browser-only diagnostic, set `OPENPASS_TEST_WINDOWS_APPROVAL`
to `edge` and use the pattern `^Windows edge destination switch `.
Keep Windows application control and certificate trust unchanged.
