# Employee vaults and company recovery

## Using Employee

Open **Account → Vaults** and choose **Employee** under the intended Business. Check the company on the locked page, then select **Unlock Employee**. Your provider must confirm a recent sign-in at an approved assurance level. If that proof has expired, choose **Sign in again** and reselect Employee. A renewed session or a Personal vault unlock alone cannot meet that requirement.

Choose **New work login** to save a login with an optional file of up to 1 MiB. Review the company name and ownership notice before confirming. The company owns the login, including its attachment and history. The creator starts as its only ordinary reader and custodian. Items appear by role, short item ID and revision. Opening a revision displays its title. Earlier revisions are read-only.

A custodian can grant view or edit access to an eligible employee or group using their exact configured ID. An editor may change the current revision. View and edit grants do not confer custody. Removing one grant preserves other eligible grants. The next write always uses a new key. Rotate the upstream password separately if someone who lost access could know it.

Personal access, passphrases, emergency kits and shared vaults retain their existing ownership. No existing item is automatically copied into Employee. Company credentials require the online service. There is no offline cache, passkey import, bulk export or cross-company transfer in this workflow.

## Use Employee in the Chromium toolbar

The web vault and unpacked extension must use the same service. Sign in,
choose **Vaults** and unlock **Employee** under the intended company.
The toolbar shows the company name, **Employee** and the lock state.
Use **Vaults** to change the selection. This discards a pending review,
search or fill. Unlock the new destination separately and return to the
site to start a fresh review. Check the company again before confirming.

- Approve **Save prompts** only on the intended HTTPS origin. Enter the
  login on the site. The toolbar review identifies the owner, audience
  and administrator recovery rights. One click on **Save login** or
  **Update login** writes a single revision. Updates preserve the existing
  file and grants. A changed audience requires a new review.
- **Search Employee** finds titles, usernames and site origins in the
  selected company. Selecting a result opens its record in the vault.
  Use the site picker or inline suggestion and explicitly choose
  **Autofill** to fill a matching login. The site remains unsubmitted.
- The extension uses ordinary custodian and editor access for fill and
  updates. View-only entries can appear in search. The recovery inventory
  is unavailable to the extension. Lost access, a changed item or an
  unavailable recovery key stops the operation. Check the vault before
  retrying any request that timed out.

The service verifies the current encrypted revision inside its custody
boundary before returning a search summary. Only the title, username and
HTTPS origin are returned by that request. The service audits this
operation separately from releasing an item key for an explicit fill or
update. The current client reads summaries individually. Large company
vaults can exceed the toolbar request deadline. No large-vault performance
claim follows from the small synthetic fixtures.

## Super Admin operations

The protected company policy assigns Super Admins explicitly. A routine organization administrator has no company recovery permission. Select a reason, then **Review company inventory**. The inventory shows IDs, revision counts, grants and custody without disclosing titles, passwords or files. A reason is one of employee departure, business continuity, lost device or incident response. Avoid putting incident details into account identifiers.

- To recover, select the item and revision, choose **Recover selected revision** and confirm. The browser can then reveal the password and download the attached file. This does not require an employee session, device or recovery kit.
- To transfer without reading a credential, select an item, select an employee or group, and enter the exact ID. Optionally include up to 19 more items. Choose **Preview transfer** and review the current custodian, proposed readers and retained grants for each item. Confirm to transfer. Each item commits independently. Refresh the inventory before retrying an interrupted operation. Changed items need a new preview.
- To offboard, choose **Remove a company member** and review the exact ID before confirming. This is a durable exclusion for that Business. It survives disabling Employee support and cannot be reversed in the web client. The affected company access ends first. Work without an eligible custodian appears as **Needs custody**. Select a new custodian from the inventory. An identity-wide directory suspension has a wider effect than this company-only action.

A transfer keeps the creator and immutable revisions. The new custodian has management and read access. The prior custodian can still read if a separate valid grant applies. Check the retained audience. The company keeps recovery rights even if the original account is deleted.

## Deployment boundary

Company support is off unless the protected standalone configuration includes a `companyVaults` array. Each entry has these fields.

| Field | Required value |
| --- | --- |
| `tenant` | Exact tenant in the existing account mapping |
| `id` | Existing Business identifier in the account's primary organization or additional memberships |
| `superAdmins` | Nonempty list of distinct canonical account subjects who also need active membership |
| `keys` | Ordered list of up to 16 company recovery key references |

Each key reference has `id`, the unpadded base64url SHA-256 fingerprint of the DER public SPKI, and `path`, the absolute protected file path to an RSA private key in PEM format of at least 2048 bits. Keep the file separate from the database and its backups. Limit read access to the custody runtime. Use distinct keys for different companies and installations. Place the current key first and retain the references and files for every older revision. A missing historical key blocks further saves. There is no automated key retirement or bulk rewrap. Back up and verify the recovery keys independently before changing a deployment.

Configure the intended OIDC provider with approved `requiredAcrValues`. Employee requires the verified authentication time and assurance class. The five-minute assurance deadline also limits the Employee view. The web client checks changes every 15 seconds and clears its state on lock, disconnection or observed loss of authorization. Closing the tab cannot recall values already seen by a recipient.

## Trust and limits

The web client encrypts the complete login and file with a fresh AES-256-GCM key for each revision. It wraps that key with the Business public key using RSA-OAEP and SHA-256. Both operations bind the company scope, item ID, revision and key fingerprint. A unique key check prevents reuse across stored revisions.

The initial custody adapter runs in the trusted vault process. It can read company recovery key files and authenticates and validates the decrypted login during admission and authorized reads. The SQLite database contains ciphertext and wrapped keys plus operational metadata such as subjects, groups, roles, IDs and revision numbers. A storage-only operator has no recovery key. A process operator who can access these key files is inside the trust boundary. This is a distinct trust model from Personal. No company key is used for Personal data.

The service rechecks authorization and commits audit records before returning recovery material. Transfer updates access to the existing encrypted history through the online service without unwrapping the record. Audit entries live in the same transactional store and use opaque subject references and reason codes. Protect the database and its backups against unauthorized writes. Independent tamper-resistant audit storage is outside this adapter.

The initial limits are 100 revisions per item and 1,000 items per company. Existing clients keep their existing Personal and shared flows. Native mobile autofill for company items, production key management and live qualification are separate work.
