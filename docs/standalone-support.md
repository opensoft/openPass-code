# Standalone onboarding and support

The deployment operator gives each user the exact HTTPS vault address, the account and sign-in provider to use, and a private contact for help. Keep those instructions available outside the vault so users can reach the operator if sign-in fails. For managed accounts, include the identity-provider help desk and tell users how to request any configured recovery approval.

1. Open the vault and choose **Help and support** for the local guide or **Sign in** to start. Complete any required MFA at the configured identity provider.
2. Create the vault with its own strong passphrase. Save a first login, lock, and verify that the same passphrase unlocks it.
3. Open **Emergency kit** while unlocked. Activate a kit and store its code outside the vault in a secure place. For managed recovery, use the household or organization approvals configured for the account.
4. Sign out when leaving a shared browser. The standalone vault does not require an openWallet account. Passkey storage belongs to openWallet.

### When Personal stays locked

Choose **Help**, then **Device help**. Signing in identifies the account. On an approved phone, **Device verified** confirms the phone’s access and can stay green after the vault locks. Tap the lock beside Personal and follow the unlock prompt, or use the vault passphrase.

If the phone is offline, reconnect and choose **Verify device** when offered. If the phone says **Device not registered**, check the account before asking another unlocked device to approve it. An operator can help with sign-in. Keep the vault passphrase and emergency kit private.

## Route requests

| Problem | Route |
| --- | --- |
| Cannot sign in, lost provider MFA, access denied, or account suspended | Use the deployment operator’s private contact. They can check enrollment and route provider issues to the identity-provider help desk. |
| Signed in but cannot unlock | Open **Forgot your vault passphrase?** and follow the existing recovery flow with a previously activated emergency kit. Ask the deployment operator about any required approval. Support cannot decrypt vault items or issue a replacement kit for a locked vault. |
| Reproducible software bug | File a sanitized report in [public openPass-code issues](https://github.com/opensoft/openPass-code/issues). Use synthetic examples. |
| Suspected vulnerability, disclosure, or compromised account | Contact the deployment operator privately. The operator can contain exposure and use an established private channel to contact a project maintainer. Keep the report off public issues. A project-wide private intake and its response coverage still need to be established. |

Start the report with the deployed version or commit, browser and OS versions, approximate time with time zone, generic workflow, and expected and observed behavior. Keep real vault data, credentials, recovery material, tokens, screenshots, raw logs, and configuration files out of the report. Where investigation needs internal details, the operator uses its protected evidence process.

## Rehearse escalation

Use a disposable deployment and a test account. Make the approved test provider refuse sign-in, then open the local help page and identify the private operator route. Sign back in with the test provider and verify that the unlock guidance directs the user to the already configured recovery flow. Confirm that the link for non-sensitive project defects goes to the expected repository.

For a staffed-channel drill, the operator should provide a test destination, send a synthetic request, record acknowledgement, route it to the correct owner, and record the disposition in its private evidence store. Use the participant, time, responsibility, and outcome fields in the [assurance runbook](release-assurance.md). The local and hosted browser tests verify the help path and routing instructions. A deployment’s staff and response times require a separate drill.
