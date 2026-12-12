"""Disposable openWallet provider and relying party for openPass browser tests.

Set OPENWALLET_FIXTURE_LIFECYCLE to local, sync, share, transfer, or recover.
The destination wallet must sign for the original relying-party registration.
Run with the pinned openWallet reference runtime and its passkey test helpers.
"""

import hashlib
import json
import os
import secrets
import sys
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from openwallet_runtime.passkey_lookup import LookupEnrollment, PasskeyLookup
from openwallet_runtime.passkeys import PasskeyError, PasskeyScope, PasskeyWallet, SyncChannel
from test_reference import ceremony, parse_attestation, prepared_exchange


ORIGIN = "https://login.example.test"
RP_ID = "login.example.test"
SCOPE = PasskeyScope("tenant-a", "account-a", RP_ID, ORIGIN, b"site-user")
ENROLLMENT = LookupEnrollment("openpass", "browser-fixture", SCOPE.tenant, SCOPE.account, "disposable-holder")


def approve_fixture_action(*_):
    return True


def fixture_wallet(path, *, storage_key=None, **configuration):
    return PasskeyWallet(
        path,
        storage_key=storage_key if storage_key is not None else secrets.token_bytes(32),
        confirm_user=approve_fixture_action,
        confirm_lifecycle=approve_fixture_action,
        **configuration,
    )


def prepare_lifecycle(directory, lifecycle):
    source_path = directory / "device-a.sqlite"
    if lifecycle == "local":
        wallet = fixture_wallet(source_path)
        return wallet, SCOPE, wallet.register(ceremony("create"))

    channel = SyncChannel(SCOPE.tenant, SCOPE.account, "device-a", "device-b", secrets.token_bytes(32))
    if lifecycle == "sync":
        configuration = {"sync_channels": (channel,), "confirm_sync": approve_fixture_action}
        source = fixture_wallet(source_path, device="device-a", **configuration)
        target = fixture_wallet(directory / "device-b.sqlite", device="device-b", **configuration)
        registration = source.register(ceremony("create"), sync_eligible=True)
        credential = registration.credential_id
        packet = source.export_for_sync(SCOPE, credential, "device-b")
        target.import_from_sync(SCOPE, credential, "device-a", packet)
        return target, SCOPE, registration

    destinations = {
        "share": ("openWallet", "family-recipient"),
        "transfer": ("fixture-provider", SCOPE.account),
        "recover": ("openWallet", SCOPE.account),
    }
    if lifecycle not in destinations:
        raise ValueError("Unknown openWallet fixture lifecycle")
    registration, grant, source_key = prepared_exchange(
        directory, channel, lifecycle, *destinations[lifecycle],
    )
    exchange = grant.exchange
    configuration = {"exchange_grants": (grant,), "confirm_exchange": approve_fixture_action}
    source = fixture_wallet(
        source_path, storage_key=source_key,
        device=exchange.source.device, provider=exchange.source.provider, **configuration,
    )
    target = fixture_wallet(
        directory / "target.sqlite",
        device=exchange.recipient.device, provider=exchange.recipient.provider, **configuration,
    )
    packet = source.export_exchange(exchange.identifier)
    if lifecycle == "recover":
        # Restore from the approved package after losing the source wallet.
        del source, source_key
        source_path.unlink()
    assert target.import_exchange(exchange.identifier, packet) == "imported"
    return target, replace(SCOPE, account=exchange.recipient_account), registration


def exercise_handoff(wallet, lookup, request, public_key, registered_id, expected_scope):
    try:
        scope, credential = lookup.resolve_for_use(request["origin"], request["reference"])
        if scope != expected_scope or credential != registered_id:
            return {"status": "denied"}
        challenge = ceremony("get", account=expected_scope.account)
        assertion = wallet.get_assertion(challenge, credential)
    except PasskeyError:
        return {"status": "denied"}

    # The disposable site verifies the assertion against its recorded registration.
    assert assertion.credential_id == registered_id
    assert assertion.user_handle == expected_scope.user_handle
    assert assertion.client_data_json == challenge.client_data_json
    assert assertion.authenticator_data[:32] == hashlib.sha256(RP_ID.encode()).digest()
    assert (assertion.authenticator_data[32] & 0x05) == 0x05
    signed = assertion.authenticator_data + hashlib.sha256(challenge.client_data_json).digest()
    public_key.verify(assertion.signature, signed, ec.ECDSA(hashes.SHA256()))
    # Protocol output deliberately omits the wallet and relying-party credentials.
    return {"status": "handed-off"}


def main():
    lifecycle = os.environ.get("OPENWALLET_FIXTURE_LIFECYCLE", "local")
    with TemporaryDirectory() as temporary:
        wallet, scope, registration = prepare_lifecycle(Path(temporary), lifecycle)
        print(f"Prepared disposable openWallet {lifecycle} fixture", file=sys.stderr)
        _, registered_id, public_key = parse_attestation(registration.attestation_object)
        assert registered_id == registration.credential_id
        enrollment = replace(ENROLLMENT, account=scope.account)
        lookup = PasskeyLookup(
            wallet, enrollment,
            authorize=lambda candidate, _, origin: candidate == enrollment and origin == ORIGIN,
            unlocked=lambda: True, confirm_account=lambda _: scope, approve_link=lambda _, credentials: credentials[0],
        )
        for line in sys.stdin:
            packet = json.loads(line)
            if packet == {"fixture": "retire"}:
                wallet.remove_passkey(scope, registered_id)
                result = {"status": "retired"}
            elif set(packet) == {"fixture", "origin", "reference"} and packet["fixture"] == "use":
                result = exercise_handoff(wallet, lookup, packet, public_key, registered_id, scope)
            else:
                result = lookup.request(packet)
            print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
