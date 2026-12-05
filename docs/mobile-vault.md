# Mobile standalone vault

The mobile development slice opens the existing vault as a Home Screen web app.
The same standalone service provides identity-provider sign-in and encrypted
vault data. Use your vault passphrase to unlock, save or edit items, and use a
previously activated emergency kit for recovery. openWallet supplies passkey
storage. Ordinary vault use works without it.

## Try on an Android test device

Use a disposable vault and a locally approved test device. The existing
development service listens on the host's HTTPS loopback address. To reach the
same origin from the selected Android device, forward the port with the Android
Debug Bridge. Substitute the selected serial and the vault's configured port.

```powershell
adb devices
adb -s DEVICE_SERIAL reverse tcp:8443 tcp:8443
```

The device must trust the certificate for `127.0.0.1`. The configured identity
provider must also be reachable from the device, and its registered redirect
must match the vault origin. In Chrome, open `https://127.0.0.1:8443/`, then
choose **Add to Home screen** or **Install** as shown by the browser. Open
**openPass** from the Home Screen and sign in. When finished, remove the test
forwarding rule.

```powershell
adb -s DEVICE_SERIAL reverse --remove tcp:8443
```

[Android reverse port forwarding](https://developer.android.com/develop/ui/views/layout/webapps/access-local-server)
· [Chrome web app installation](https://developer.chrome.com/docs/modern-web-guidance/guides/pwa/install-web-app)

The same manifest and touch icon can be used by Safari's **Add to Home Screen**
once the iPhone has an approved route to the vault's configured HTTPS origin.
The Android forwarding example applies to Android test devices. Physical
Android and iOS installation, provider callback behavior on those devices,
and a deployment reachable without a development tunnel require qualification.
[Safari Home Screen web apps](https://webkit.org/blog/17333/webkit-features-in-safari-26-0/#every-site-can-be-a-web-app-on-ios-and-ipados)

## Backgrounding and verification

When the installed mobile vault receives a background visibility event, its
open view locks and clears decrypted state. Return to the app and unlock with
the vault passphrase. The device's app-switcher snapshots are controlled by
the OS. The mobile entry point adds no root service worker. Offline access
remains governed by the existing opt-in offline vault.

Run the development check with the repository's Node, npm, and OpenSSL
toolchain.

```powershell
npm ci
npx playwright install --no-shell chromium
node --test tests/browser/mobile-vault.mjs
```

The test uses a disposable HTTPS vault, a simulated Pixel 7 touch viewport,
and Chromium's installability check. It simulates installed mode and a
background event, then verifies save, lock, unlock, and recovery with a fresh
profile. Native Android and iOS autofill and signed app-store packaging remain
separate work.
