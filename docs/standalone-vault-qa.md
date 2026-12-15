# Standalone vault QA profile

Use this profile only in an isolated QA deployment. A normal launch keeps
the existing HTTPS loopback listener and the original session limits. The
QA profile does not enable openWallet or add passkey storage.

## Prepare the deployment

1. Keep the existing protected vault configuration and TLS files outside
   Git. Check the approved public keys, accounts, required authentication
   context and registered callback before testing. Only the deployment
   operator should be able to modify these files.
2. Mount a second, read-only JSON object at an absolute path specified by
   `OPENPASS_QA_PROFILE_FILE`. Give the deployment operator separate control
   of this file. The launcher checks values, while the deployment controls
   who can mount or edit the files.
3. Use exactly the fields below. The vault configuration also needs
   `listenAddress`, `listenPort` and `extensionId`. Keep the TLS listener on
   loopback unless the private ingress requires a container listener.
   Restrict container traffic to that ingress, preserve the exact Host header
   and reject other routes to the listener.
4. If renewal is approved, set `OPENPASS_QA_SESSION_RENEWAL=1` and use only
   the primary provider. Otherwise omit the flag and set `renew` to false.
   A missing or mismatched approval stops startup.

| Profile field | Required value |
| --- | --- |
| `origin` | Canonical HTTPS vault origin with a DNS hostname on the default port |
| `listenAddress` | Exact vault bind address, either `127.0.0.1` or `0.0.0.0` |
| `listenPort` | Exact vault listener port as an integer |
| `extensionId` | The approved Chromium package's 32-character ID matching the vault configuration |
| `issuer` | Exact HTTPS Keycloak realm issuer from the primary provider |
| `clientId` | The primary provider's dedicated vault client |
| `renew` | Boolean approval for server-side session renewal |

The provider endpoints must be the realm's standard authorization and
token endpoints. Register only the origin's `/auth/callback` for the QA client.
The QA Chromium package must independently allow the approved origin. The
server returns its binding from `/assets/extension-binding.mjs` without caching.

## Stage the unpacked Chromium extension

Use the same reviewed code as the vault. The QA build reads the operator
profile from `OPENPASS_QA_PROFILE_FILE` and a separate JSON object with two
fields. Set `origin` to the exact approved vault origin and `key` to the
Chromium manifest's public key in base64-encoded DER SubjectPublicKeyInfo
format. Keep both files outside the source tree. Do not use a signing key,
token, account configuration or a package copied from an older rehearsal.

From the code root, with the profile variable set, run the following
command with the absolute path to the public binding file.

```text
node scripts/build-qa-extension.ts <public-binding-file>
```

The builder checks the extension ID derived from the public key against
the approved profile and requires a separate identity from the loopback
build. It uses the current worker and bridge, binds both manifest patterns
to the exact origin and leaves login-site approval to the user.

Each build creates a fresh directory under the operating system's temporary
directory and prints its path on success. Use that path for **Load unpacked**
in the disposable browser profile. The command rejects an output path argument.
Keep the directory available for the duration of the test.

Inspect the manifest and confirm the extension ID when loading the result
in a disposable QA browser profile. Exercise the popup after sign-in,
renewal, idle lock, unlock and sign-out. Use disposable logins and verify
that Autofill fills the selected revision without submitting the form.
Discard the test profile and unpacked directory after the approved test.
This procedure does not install, sign or publish a store package.

## Session and acceptance checks

With renewal enabled, the server keeps the refresh token in memory and
checks a fresh signed assertion on demand after the previous one expires.
Provider denial, changed identity or invalid claims end access. A provider
outage blocks requests until a retry succeeds or the session expires.
Renewal cannot extend the fixed 24-hour limit or reopen a signed-out session.
Provider policy can end a session earlier. For example, a configured
authentication context still requires an approved assurance level and a
provider authentication time no more than five minutes old. A fresh token
with an older authentication time cannot extend that access.

The vault still locks after five minutes of inactivity. Unlocking requires
the vault passphrase.

Run the local session regression with
`node --test tests/browser/standalone-qa-session.mjs`. The browser pins a
disposable certificate and uses a synthetic provider on loopback. The check
runs in `npm run test:a11y` alongside the standalone client tests.

Use disposable data. Verify signed-out Help, denied sign-in with a working
help link, fresh sign-in, lock, renewal, sign-out, access denial after
revocation and the exact draft extension identity. Record the reviewed
artifact and outcomes privately. Never record credentials, callbacks or
tokens. This procedure grants no deployment or store publication approval.

For rollback, restore the previous matched application and configuration,
restart the isolated service and verify fresh sign-in and expiry. To return
to loopback, remove both QA environment variables and the three extra vault
fields, restore the local origin and callback, then verify the loopback bind.
