# Microsoft Edge extension development test

Run the [standalone vault](standalone-vault.md#start-on-a-development-machine)
at `https://127.0.0.1:8443` with a certificate that Edge trusts. Microsoft
Edge can load the development extension from this repository.

1. Open `edge://extensions`.
2. Enable **Developer mode**, choose **Load unpacked**, and select
   `extensions/chromium`.
3. Open the vault, sign in, and unlock it. On a login page, approve the site
   in the toolbar popup. After typing a login, use **Save or update login**
   to review the account and site, then choose **Save login** or **Update
   login** to confirm. Select a saved login and confirm before autofill.

The extension uses explicit fill approval and validates the current form and
the saved item revision. Ordinary password use works without openWallet.
Passkey storage remains in openWallet.

To exercise the native popup with synthetic data and an isolated Edge profile
on Windows, run:

```powershell
npm ci --ignore-scripts
$env:OPENPASS_TEST_EDGE = '1'
npm run test:chromium-native
```

The fixture loads the repository extension through the local DevTools pipe for
its disposable Edge process. Use **Load unpacked** for interactive development.
