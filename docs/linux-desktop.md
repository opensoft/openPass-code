# Linux desktop client

The Linux development launcher opens the standalone vault in a Chromium app
window. Install the repository's supported Node.js version and Chromium. The
launcher uses a system Chromium executable at `/usr/bin/chromium` or
`/usr/local/bin/chromium`.

1. [Configure and start the standalone vault](standalone-vault.md#start-on-a-development-machine)
   with a trusted HTTPS certificate and your configured sign-in provider.
2. From the code checkout, launch the desktop window.

   ```sh
   ./desktop/linux/openpass-desktop.mjs
   ```

   The default origin is `https://127.0.0.1:8443`. To use a different vault
   port, run `./desktop/linux/openpass-desktop.mjs --origin https://127.0.0.1:9443`.
   Use the same command with an absolute executable path in a Linux desktop
   shortcut.

The launcher only opens canonical HTTPS addresses on `127.0.0.1`. Chromium
applies its normal TLS and browser policies. The launcher uses a private
browser profile per exact vault origin under
`${XDG_STATE_HOME:-$HOME/.local/state}/openpass/desktop/profiles`. Use **Lock
vault** or **Sign out** before sharing your desktop session. The vault keeps
its existing idle lock, sign-in, and recovery behavior.

Save, search, unlock, and recover items in the same vault UI. openWallet remains
optional and retains passkey storage. Signed distribution, Linux system-wide
autofill, and OS-backed unlock require separate qualification.
