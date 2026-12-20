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

## Test the desktop handoff with openWallet

Use a disposable Linux runner with a fresh home directory. Run the Linux
desktop setup in the [test workflow](../.github/workflows/test.yml) through
the launcher checks and keep its temporary Chromium wrapper in place for
this test. The wrapper records the launch arguments, trusts the fixture
certificate in the test app and exposes a debugging port for that profile.
Remove it with the workflow cleanup step. Keep normal desktop profiles
and live credentials out of the runner.

Use the reviewed openWallet test runtime and its passkey fixtures. Set
`OPENWALLET_FIXTURE_ROOT` to the directory containing `openwallet_runtime`
and `tests/passkeys`. Set `OPENWALLET_FIXTURE_PYTHON` to its Python interpreter.
Install the locked test dependencies for each project before the run.
Run the following from the openPass code root.

```sh
(
  set -eu
  : "${OPENWALLET_FIXTURE_ROOT:?Set the wallet fixture root}"
  : "${OPENWALLET_FIXTURE_PYTHON:?Set the wallet Python interpreter}"
  export OPENPASS_TEST_LINUX_WALLET_APP=1 OPENPASS_TEST_WALLET_BROWSER=chromium
  export OPENWALLET_FIXTURE_RAW_EXPIRY=1
  for operation in local sync share transfer recover
  do
    OPENWALLET_FIXTURE_LIFECYCLE="$operation" xvfb-run -a node --test \
      --test-name-pattern="shows wallet-confirmed" tests/browser/standalone-accessibility.mjs
  done
)
```

Require one passing Linux desktop case for each operation. The test uses
a temporary profile per launch and simulated holder consent. The provider
passes its original expiry to openPass. The fixture checks the assertion
against the original registration, then retires the passkey and checks
that the next handoff is refused. Password export must omit both wallet
identifiers. Keep the standalone checks in `tests/linux/desktop/vault.test.mjs`
independent of this opt-in run.

A development provider can exercise the desktop flow. Qualification for a
release also requires the [published contracts](openwallet-lookup-conformance.md)
and separate holder and provider acceptance.
