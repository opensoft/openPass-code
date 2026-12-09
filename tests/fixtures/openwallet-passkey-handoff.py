"""Disposable openWallet provider and relying party for openPass browser tests."""

import hashlib
import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from openwallet_runtime.passkey_lookup import LookupEnrollment, PasskeyLookup
from openwallet_runtime.passkeys import PasskeyError, PasskeyScope, PasskeyWallet
from test_reference import ceremony, parse_attestation


ORIGIN = "https://login.example.test"
RP_ID = "login.example.test"
SCOPE = PasskeyScope("tenant-a", "account-a", RP_ID, ORIGIN, b"site-user")
ENROLLMENT = LookupEnrollment("openpass", "browser-fixture", SCOPE.tenant, SCOPE.account, "disposable-holder")


def exercise_handoff(wallet, lookup, request, public_key, registered_id):
    try:
        scope, credential = lookup.resolve_for_use(request["origin"], request["reference"])
        if scope != SCOPE or credential != registered_id:
            return {"status": "denied"}
        verify_site_assertion(wallet, public_key, credential)
    except PasskeyError:
        return {"status": "denied"}

    # Protocol output deliberately omits the wallet and relying-party credentials.
    return {"status": "handed-off"}


def verify_site_assertion(wallet, public_key, registered_id):
    challenge = ceremony("get")
    assertion = wallet.get_assertion(challenge, registered_id)
    # The disposable site verifies the assertion against its recorded registration.
    assert assertion.credential_id == registered_id
    assert assertion.user_handle == SCOPE.user_handle
    assert assertion.client_data_json == challenge.client_data_json
    assert assertion.authenticator_data[:32] == hashlib.sha256(RP_ID.encode()).digest()
    assert (assertion.authenticator_data[32] & 0x05) == 0x05
    signed = assertion.authenticator_data + hashlib.sha256(challenge.client_data_json).digest()
    public_key.verify(assertion.signature, signed, ec.ECDSA(hashes.SHA256()))


def main():
    with TemporaryDirectory() as temporary:
        site_keys = {}

        def verify_replacement(scope, previous, candidate):
            assert scope == SCOPE and previous in site_keys and candidate != previous
            verify_site_assertion(wallet, site_keys[candidate], candidate)
            return True

        wallet = PasskeyWallet(Path(temporary) / "wallet.sqlite", storage_key=secrets.token_bytes(32),
                               confirm_user=lambda *_: True, confirm_lifecycle=lambda *_: True,
                               verify_replacement=verify_replacement)
        registration = wallet.register(ceremony("create"))
        _, registered_id, public_key = parse_attestation(registration.attestation_object)
        assert registered_id == registration.credential_id
        site_keys[registered_id] = public_key
        lookup = PasskeyLookup(
            wallet, ENROLLMENT, authorize=lambda enrollment, _, origin: enrollment == ENROLLMENT and origin == ORIGIN,
            unlocked=lambda: True, confirm_account=lambda _: SCOPE, approve_link=lambda _, credentials: credentials[0],
        )
        for line in sys.stdin:
            packet = json.loads(line)
            if packet == {"fixture": "replace"}:
                replacement = wallet.register(ceremony("create"))
                _, replacement_id, replacement_key = parse_attestation(replacement.attestation_object)
                assert replacement_id == replacement.credential_id
                site_keys[replacement_id] = replacement_key
                wallet.replace_passkey(SCOPE, registered_id, replacement_id)
                del site_keys[registered_id]
                registered_id, public_key = replacement_id, replacement_key
                result = {"status": "replaced"}
            elif packet == {"fixture": "retire"}:
                wallet.remove_passkey(SCOPE, registered_id)
                result = {"status": "retired"}
            elif set(packet) == {"fixture", "origin", "reference"} and packet["fixture"] == "use":
                result = exercise_handoff(wallet, lookup, packet, public_key, registered_id)
            else:
                result = lookup.request(packet)
            print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
