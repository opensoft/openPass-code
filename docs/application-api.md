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

## Give a CI job an expiring service account

Use a dedicated application ID and the exact aliases the job needs. In the policy entry, use `credentials` in place of `tokenSha256`. Keep up to two credentials during rotation. Every credential requires canonical UTC timestamps including milliseconds. Its lifetime must be positive and at most 24 hours. A request is eligible at `issuedAt` and denied at `expiresAt`.

```json
{
  "id": "release-smoke",
  "aliases": ["api-token"],
  "credentials": [
    {
      "sha256": "REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS",
      "issuedAt": "2026-12-04T18:00:00.000Z",
      "expiresAt": "2026-12-04T18:15:00.000Z"
    }
  ]
}
```

Use a fresh token and replace the example times with the approved job window. Publish the policy using atomic replacement. Place the raw token in the CI platform's protected secret mechanism and pass it only to the step that makes the read. The job runner and the service must share a host and network namespace. Keep the service configuration, TLS key, and environment passphrase in operator custody. Existing D02 application entries keep their current behavior until the operator migrates them to expiring credentials.

Use the Node SDK in the job process and pass the result directly to the application component. Keep it out of command arguments, workflow outputs, and artifacts. For a GitHub Actions job, grant the repository token only the permissions needed by the job, and make the application credential available only to trusted workflow code. [GitHub Actions secret handling](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets)

The hosted code suite runs a synthetic job process against a disposable loopback service. It checks scoped reads, future and expired credentials, revocation, and the redacted access audit. It uses no deployed service account or repository secret. Kubernetes, IaC, and a deployed CI runner remain separate qualification targets.

## Rotate an application token

1. Generate a fresh token and give it to the same application through its protected credential store. Append the new digest to the same application. For an expiring credential, include its own issuance and expiry times. The alias scope stays attached to the application ID.
2. Write the complete candidate policy to a fresh protected file in the same directory. Atomically replace the active policy file. Verify the new token on one allowed alias and one disallowed alias.
3. Move the application to the new token, then atomically publish a policy containing only its new digest. Verify that a fresh request with the retired token returns 401 and that the new token still works.
4. Retire the old raw token in its credential store. To revoke an application immediately, remove its entire policy entry. Requests already admitted may have completed with the previous policy.

Each request uses the current policy. The server emits redacted decisions with a timestamp, request ID, status, and application ID when known. A recognized credential outside its time window is logged as 401 with the application ID. Route that output to a protected operator log if persistence is needed. The versioned API and SDK cover a Node application on the same host. Remote service deployment, external identity and broader SDK coverage remain to be qualified. openWallet retains passkey custody.
