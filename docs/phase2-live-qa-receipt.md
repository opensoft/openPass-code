# Phase 2 live QA acceptance and teardown

The three attended private QA checks passed. The workflow and broker build were pinned to `e3d7355715cb9ff4cfb1a3d1bbb236885880caf7` on `openPass-code` `main`. Brett Heap dispatched and approved each run in `openpass-phase2-qa`. The upstream App had Metadata read access to `opensoft/openPass-spec` only. [Spec PR #3](https://github.com/opensoft/openPass-spec/pull/3) · [Acceptance runbook](phase2-acceptance.md)

| Case | Verified result | Independent QA evidence SHA-256 |
|---|---|---|
| [Issuer revocation](https://github.com/opensoft/openPass-code/actions/runs/45612509287) | Issuer and broker reached revision 2. The first correlated refusal followed the durable issuer revocation by 1.516 s. Its conservative bound of 1.631 s met the 30 s requirement. | `ce7741ad663a968d71f342332ece1a8d6a4416459c2d19654eab7a6dff8dba8a` |
| [Feed loss](https://github.com/opensoft/openPass-code/actions/runs/46148803963) | The broker refused 1.508 s after its last healthy authoritative observation. Its conservative bound of 1.692 s met the 30 s requirement. The feed was restored after the watermark was captured. | `7b726b9c13f29ba1bb2f6c2bed677b9a05df221c6e156999b1c953a364cc4f94` |
| [Broker-local revocation](https://github.com/opensoft/openPass-code/actions/runs/46171358345/job/141060284389) | The local revocation committed at audit sequence 146. The last admission was 145 and all 71 admissions reconciled to successful terminal outcomes. There were zero post-commit admissions. The issuer remained active and its grant unrevoked at revision 1 during the test. | `f794f72fe8ef4d986f14a6fe5a4278f8cd5cb63fc6b30ee0de8352063f721fed` |

For every case, the successful baseline matched admission and terminal records for the exact enrolled version and one custody read and one connector invocation. Both negative controls and all correlated refusal samples had zero admissions, custody reads, and upstream calls. [Issuer observer sign-off](https://github.com/opensoft/openPass-spec/pull/3#issuecomment-7163303410) · [Feed-loss observer sign-off](https://github.com/opensoft/openPass-spec/pull/3#issuecomment-7241882347)

`engineer001@opensoft.dev` independently verified all three cases using sanitized protected evidence and recorded a scoped pass for each. The observer fetched issuer and feed-loss projections using the read-only cloud role. The storage firewall blocked the local-revocation download, so the observer confirmed the Entra identity and independently hashed and reviewed the protected local projection. The private workflow logs and raw service audit records were outside the observer session’s access.

## QA access retirement on 2026-11-28

The QA operator verified teardown after the third sign-off.

- The broker assignment was revoked, the active fixture item was disabled, and all protected broker ledgers had zero unresolved admissions. The final issuer grant was revoked at revision 2. A readback across ten issued grant records found zero active grants.
- GitHub returned HTTP 204 for revocation of the still-live App installation token and HTTP 401 for a subsequent validation request with that token. The App installation was suspended. Nine exact enrolled credential versions were disabled and their reads were refused. Both dedicated signing key versions were disabled and the six temporary Key Vault role assignments were removed.
- The live QA workflow’s four environment bindings were removed and self-review blocking was restored. Zero active QA runs and zero registered runners remained. All five one-job runner containers were terminated and all three signer containers were stopped.
- Seven private network allowances and the QA-only operator relay objects were removed. Twenty-five completed managed command objects holding temporary protected inputs were removed. The exact QA broker and issuer VMs were deallocated with their audit disks retained.
- The observer and publisher’s temporary evidence-container roles and the dedicated firewall allow entry were removed. The protected evidence container and operator’s verified local copy remain under controlled access.

Historical QA evidence remains identified by the three digests above. The scoped QA enrollment, operation, and revocation checks qualify the pinned staging implementation. A future live QA window requires new authorization and disposable credentials.
