# Standalone release assurance

Use this runbook to prepare evidence for independent review of a standalone candidate. The author assembles the candidate and supporting evidence. The reviewer works from the same pinned source and disposable fixtures, records their own observations, and signs the assessment through the release owner's approved process. Keep the reviewer independent of implementation and release approval.

## Identify the candidate

Record the assembly commit, code and specification gitlinks, release tag if one exists, and the SHA-256 of each bundle being assessed. Record the exact profile, OS, browser, provider, toolchain, and dates. Use the assembly pin validator and compare the installed or tested artifact with those identifiers. Record each qualification result against that candidate. A change to source, build inputs, artifact, or tested profile requires an impact review before carrying evidence forward.

Use disposable identities, a separate database, and synthetic vault contents. Record status, expected and observed outcomes, and references. Store detailed evidence and its digest in the release owner's protected evidence location. Share only a sanitized summary and approved artifact references publicly.

## Reproduce the controls

From the pinned code leg, install the locked dependencies with `npm ci`, run `npm run typecheck` and `npm test`, and install Chromium with the [hosted test workflow](../.github/workflows/test.yml) as the reference. Run `npm run test:a11y` in the supported environment. Use the pinned spec leg to validate OpenSpec and trace each recorded result to the parity checklist. The existing suites supply repeatable evidence. Run the relevant manual steps for the candidate’s actual profile and record areas the fixtures cannot cover.

| Control | What the reviewer checks |
| --- | --- |
| Standalone onboarding and support | Reach **Help and support** signed out and after a sign-in failure. Create, lock and unlock a synthetic vault. Identify the private operator route and the public bug route. Conduct the [staffed-channel escalation drill](standalone-support.md#rehearse-escalation) and record the acknowledgement and resolution. |
| Storage and authorization | Inspect the synthetic database and backup for plaintext markers. Reproduce cross-account denial and confirm that a supported owner can still unlock. Review evidence for session termination and scoped recovery. |
| Recovery and restore | Use the [backup runbook](standalone-vault-backup.md) on a separate database. Check integrity, restore hold, and retirement of restored access. Verify the restored owner can unlock with the matching snapshot passphrase. |
| Wallet boundary | Run the supported human workflows without openWallet. Confirm the vault stores no passkey private material. Record an openWallet-dependent ceremony only against an independently qualified integrated profile. |

## Retain the assessment

| Field | Record |
| --- | --- |
| Candidate | Assembly, code and spec commits, tag and artifact digest, if applicable |
| Scope | Deployment profile, environment, control IDs, and exclusions |
| Control result | Command or manual step, expected result, observed result, UTC time, evidence reference and digest |
| Support drill | Synthetic case reference, receiving owner, acknowledgement time, escalation owner, and disposition |
| Reviewer | Name or attested identity, independence from delivery and approval, date, and signed record reference |
| Release disposition | Passed controls, open findings and owners, retest evidence, release decision, and approved public summary |

Until an independent reviewer completes the identified candidate, record the review as **Pending**. Engineering tests, code reviews, and quality gates are inputs to the assessment. An independent review report and any certification require their own evidence and scope.
