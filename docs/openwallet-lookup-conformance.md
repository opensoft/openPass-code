# Verify the openWallet lookup contract

Use the openWallet assembly's approved release tag and commit. The tag's
inventory in `contracts/releases` records the lookup fixture path and
SHA-256 digest. The assembly's spec gitlink gives the revision containing
the fixture. Read the file from that revision's raw Git blob so checkout
line-ending conversion cannot affect verification.

With the raw JSON file and the `sha256:…` value copied from the approved
inventory, run this command from the openPass code checkout.

```sh
node tests/qualification/wallet-lookup-conformance.ts <fixture-file> <sha256:digest>
```

The runner verifies the digest before parsing and replays the wire responses
through openPass's lookup validator. It checks that an unsupported capability
receives no requests and that a vault with no provider reports lookup as
unavailable. The acceptance uses only synthetic messages and does not contact
a site or a live wallet. Use the existing Chromium acceptance for standalone
password operations and compatibility with the preview handoff.

Record the approved assembly tag and commit, the fixture digest, the tested
openPass commit, and the result in the OpenSpec acceptance evidence. A replay
using a development fixture supplies candidate evidence. Release qualification
uses the fixture named by the approved assembly inventory.
