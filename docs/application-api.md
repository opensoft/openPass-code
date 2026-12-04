# Standalone application API

Use the loopback HTTPS service to let an approved application read specific aliases from one encrypted [developer environment](developer-environments.md). Each application has its own bearer token and an exact alias list. The Node client reads by `openpass://environment/alias`. The service requires only its own encrypted environment, TLS identity, and protected authorization policy.

## Configure the local service

Seal a dedicated environment with the D01 CLI. Create a certificate trusted by the application with `127.0.0.1` in its subject alternative names. Use absolute paths to the certificate, private key, encrypted environment, and policy. Store them under operator-controlled permissions. Example service configuration:

```json
{
  "origin": "https://127.0.0.1:8444",
  "certificatePath": "/absolute/path/service-cert.pem",
  "privateKeyPath": "/absolute/path/service-key.pem",
  "environmentFile": "/absolute/path/dev.opdev",
  "policyFile": "/absolute/path/applications.json"
}
```

Create a unique token for each application from 32 cryptographically random bytes encoded as unpadded base64url. Give the application the raw token through its protected credential store. Put only its lowercase SHA-256 digest in the policy file. Hash the encoded token string without a trailing newline.

```json
{
  "applications": [
    {
      "id": "build-client",
      "aliases": ["api-token"],
      "tokenSha256": ["REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS"]
    }
  ]
}
```

Start from the code checkout using the repository’s Node version.

```text
node src/developer/application-start.ts /absolute/path/service.json
```

Enter the environment passphrase at the hidden prompt, or supply it through a protected standard-input producer. Only the local service process unlocks this application environment. Keep the TLS private key, passphrase, and token under their respective owners’ control.

## Read a secret

Use the Node TypeScript client from the code checkout with a trusted local certificate. In this example, `APP_TOKEN_FILE` points to an existing protected application token file. The Node process can trust a local development CA using `NODE_EXTRA_CA_CERTS` at startup.

```ts
import { readFileSync } from "node:fs";
import { createApplicationClient } from "./src/developer/application-client.ts";

const tokenFile = process.env.APP_TOKEN_FILE;
if (!tokenFile) throw new Error("Set APP_TOKEN_FILE before starting the application.");
const token = readFileSync(tokenFile, "utf8").replace(/\r?\n$/, "");
const client = createApplicationClient({ origin: "https://127.0.0.1:8444", token });
const apiToken = await client.readSecret("openpass://dev/api-token");
// Pass apiToken to the application component that needs it.
```

Other approved local clients can send `GET /v1/application-secrets/dev/api-token` with the token in the `Authorization: Bearer` header. A success response is `{"value":"..."}` over TLS with `Cache-Control: no-store`. Missing or unknown credentials return 401. A valid credential outside the selected alias scope returns 403, as does an unavailable alias. An unavailable or invalid policy fails closed with 503. The SDK rejects redirects, bounds the response and request time, and returns redacted errors. The application receives the secret value and is responsible for its subsequent handling.

## Rotate an application token

1. Generate a fresh token and give it to the same application through its protected credential store. Append the new digest to that application’s `tokenSha256` list. The alias scope stays attached to the application ID.
2. Write the complete candidate policy to a fresh protected file in the same directory. Atomically replace the active policy file. Verify the new token on one allowed alias and one disallowed alias.
3. Move the application to the new token, then atomically publish a policy containing only its new digest. Verify that a fresh request with the retired token returns 401 and that the new token still works.
4. Retire the old raw token in its credential store. To revoke an application immediately, remove its entire policy entry. Requests already admitted may have completed with the previous policy.

Each request uses the current policy. The server emits redacted decisions with a request ID, status, and application ID when known. Route that output to a protected operator log if persistence is needed. The versioned API and SDK cover a Node application on the same host. Remote service deployment, external identity and broader SDK coverage remain to be qualified. openWallet retains passkey custody.
