# Verify the openWallet lookup and handoff contracts

Use the openWallet assembly's approved release tag and commit. The tag's
inventory in `contracts/releases` records the schema and fixture paths and
SHA-256 digests. The assembly's spec gitlink gives the revision containing
the files. Read the files from that revision's raw Git blobs so checkout
line-ending conversion cannot affect verification.

Run these commands from the openPass code checkout using the raw files and
matching `sha256:…` values from the approved inventory.

```sh
node tests/qualification/wallet-lookup-conformance.ts <fixture-file> <sha256:fixture>
node tests/qualification/wallet-handoff-conformance.ts <schema-file> <sha256:schema> <fixture-file> <sha256:fixture>
```

The lookup runner replays responses through openPass's lookup validator. It
checks that an unsupported capability receives no requests and that a vault
with no provider reports lookup as unavailable. The handoff runner checks
the release schema's reference fields and version, then replays reference
parsing and bounded outcomes through openPass's handoff adapter.

Both runners verify artifact digests before parsing and use disposable
responses. The openWallet provider acceptance verifies the actual account
binding and relying-party ceremony. The Chromium acceptance verifies
standalone password operations and compatibility with the preview handoff.

Record the approved assembly tag and commit, the artifact digests, the tested
openPass commit, and the results in the OpenSpec acceptance evidence. A replay
using development artifacts supplies candidate evidence. Release qualification
uses the files named by the approved assembly inventory.
