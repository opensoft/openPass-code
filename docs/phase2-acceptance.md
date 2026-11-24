# Phase 2 attended private QA acceptance

Use the Phase 2 staging workflow on `main` in **acceptance** mode. Brett dispatches it and approves the `openpass-phase2-qa` deployment. Use one fresh disposable fixture and one single-job private runner per case. Keep the signer and broker workloads pinned to the exact landed workflow and execution SHA. The runner has only its two audience-bound GitHub OIDC tokens. The issuer and broker operators perform the transitions over their existing protected routes.

## Prepare the window

- Assign an independent observer before dispatch. Give them access to the workflow and a protected, read-only view of the evidence they need to verify. Keep token values, signing material and operator sessions out of the workflow and the receipt.
- Commission an active issuer grant, a matching broker assignment, an exact-request signer, and an exact Key Vault version of the short-lived App token scoped to Metadata read on `opensoft/openPass-spec`. Verify that grant, token and assignment lifetimes cover the full case. Use the approved private runner group, allowlisted routes and CA.
- Record the workflow and execution SHA, broker build SHA, exact assignment and credential version references in the protected record. Verify issuer and broker UTC clocks differ by no more than two seconds and record the measured uncertainty.
- Retain the broker database and private broker service journal through the observer's readback. Check that the journal includes `openPass agent use` evidence for the baseline. Each line includes only the request ID and attempt counts at the custody and connector boundaries.

## Run the three cases

Each dispatch first checks a successful baseline, a signer-audience token presented to the broker, and a valid proof bound to another request ID. The last two must refuse. Wait for `OPENPASS_QA_READY` for the selected case before making the transition. The client samples sequentially for up to two minutes and expects three consecutive refusals of the appropriate kind. Use a fresh request ID and proof for every sample.

| Case | Protected operator action | What the observer verifies |
| --- | --- | --- |
| `issuer-revocation` | Commit issuer revocation while the grant is active. Keep the broker assignment and feed available. | The durable issuer commit and broker refusal are within 30 seconds, including clock uncertainty. The broker records grant refusal and the newer authoritative revision. |
| `feed-loss` | With an active grant and assignment, stop fresh observations on the private feed. Keep the broker and signer reachable. Preserve the broker watermark before restoring the feed. | The broker records dependency refusal within 30 seconds of the last successful authoritative observation. The watermark and denial audit supply the two timestamps. |
| `local-revocation` | Revoke the exact broker assignment through the operator path. Keep the issuer grant valid and the feed healthy. | Compare the committed revoke audit sequence with all admission events for the assignment. No admission occurs after commit. Reconcile terminal outcomes for any use already admitted. |

## Verify and retire

Correlate the workflow sample request IDs with the protected broker audit and broker journal. The successful baseline must have matching admission and terminal events for the exact selected version and one custody read attempt and connector invocation. Each denied request must have zero custody read attempts and zero connector invocations, with no admission for that request ID. The closed staging broker has one configured metadata connector, so zero connector invocations establish zero outbound metadata dispatch for the request. Unauthenticated requests lack an attributed broker audit event, so use the correlated broker journal and bounded response for that control. For attributed denials, verify the reason matches the case. A client success marker records receipt of the expected responses. The independent observer verifies timing and custody evidence from the protected services.

At the end of the window, close admissions, retire the token and grants, reconcile in-flight outcomes, and remove temporary access. Record the observer, permission readbacks, timing and clock evidence, request correlations, and teardown outcomes in a sanitized `docs/phase2-live-qa-receipt.md`. Link it to the protected record and openPass-spec PR #3.
