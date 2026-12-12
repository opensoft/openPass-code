from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from urllib.request import build_opener, HTTPSHandler, ProxyHandler
from urllib.response import addinfourl
from uuid import UUID
import json
import ssl
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "phase3-pilot.py"
SPEC = spec_from_file_location("phase3_pilot", SCRIPT)
CLIENT = module_from_spec(SPEC)
SPEC.loader.exec_module(CLIENT)

REQUEST_ID = UUID("4ffadd53-98f0-4003-9be6-a00223d702ef")
BROKER = "https://10.55.2.20:8443"
SIGNER = "https://10.55.2.21:8443"
OIDC = "https://actions-oidc.example.invalid/token?api-version=fixture"
OIDC_REQUEST = "fixture-oidc-secret"
BROKER_TOKEN = "fixture.broker.token"
SIGNER_TOKEN = "fixture.signer.token"
PROOF = "fixture.wallet.proof"
ENV = {
    "PILOT_BROKER_ORIGIN": BROKER,
    "PILOT_SIGNER_ORIGIN": SIGNER,
    "PILOT_ITEM_ID": "fixture-item",
    "PILOT_ASSIGNMENT_ID": "fixture-assignment",
    "ACTIONS_ID_TOKEN_REQUEST_URL": OIDC,
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": OIDC_REQUEST,
}
BODY = {
    "request_id": str(REQUEST_ID), "item_id": "fixture-item", "grant_id": "fixture-assignment",
    "operation": "github-repository-metadata-read",
}


class FixtureTransport(HTTPSHandler):
    def __init__(self, responses, requests):
        super().__init__()
        self.responses = iter(responses)
        self.requests = requests
        self.payloads = []

    def https_open(self, request):
        self.requests.append(request)
        status, data = next(self.responses)
        if isinstance(data, Exception):
            raise data
        headers = Message()
        if status == 307:
            headers["Location"] = data
            data = {}
        body = BytesIO(json.dumps(data).encode())
        self.payloads.append(body)
        response = addinfourl(body, headers, request.full_url, status)
        response.msg = "synthetic transport response"
        return response


class Phase3RunnerClient(unittest.TestCase):
    def run_fixture(self, responses, **environment):
        requests = []
        transport = FixtureTransport(responses, requests)
        routes = []
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        def fixture_opener(*handlers):
            self.assertTrue(any(isinstance(handler, CLIENT.NoRedirect) for handler in handlers))
            private = any(isinstance(handler, HTTPSHandler) for handler in handlers)
            if private:
                proxies = [handler.proxies for handler in handlers if isinstance(handler, ProxyHandler)]
                self.assertEqual(proxies, [{}])
            routes.append(private)
            return build_opener(*(handler for handler in handlers if not isinstance(handler, HTTPSHandler)), transport)

        with (patch.dict(CLIENT.os.environ, {**ENV, **environment}, clear=True),
              patch.object(CLIENT.uuid, "uuid4", return_value=REQUEST_ID),
              patch.object(CLIENT.ssl, "create_default_context", return_value=tls) as create_context,
              patch.object(CLIENT.urllib.request, "build_opener", side_effect=fixture_opener),
              redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as errors):
            result = CLIENT.main()
        self.assertTrue(all(payload.closed for payload in transport.payloads))
        if requests:
            create_context.assert_called_once_with(cafile="/etc/openpass-pilot/runner-ca.pem")
            self.assertEqual(routes[0], True)
        for secret in (OIDC_REQUEST, BROKER_TOKEN, SIGNER_TOKEN, PROOF):
            self.assertNotIn(secret, output.getvalue() + errors.getvalue())
        return result, requests, output.getvalue(), errors.getvalue()

    def controls(self):
        return [(200, {"value": BROKER_TOKEN}), (200, {"value": SIGNER_TOKEN}), (200, {"proof": PROOF})]

    def test_sends_one_bound_metadata_request(self):
        result, requests, output, errors = self.run_fixture(
            [*self.controls(), (200, {"request_id": str(REQUEST_ID), "status": "ready"})],
        )
        self.assertEqual(result, 0)
        self.assertEqual(errors, "")
        self.assertIn(f"openPass pilot request {REQUEST_ID}", output)
        self.assertIn("Approved Metadata read succeeded.", output)
        self.assertEqual(len(requests), 4)
        for request, audience in zip(requests[:2], (CLIENT.BROKER_AUDIENCE, CLIENT.SIGNER_AUDIENCE), strict=True):
            url = urlsplit(request.full_url)
            self.assertEqual(url._replace(query="").geturl(), OIDC.split("?")[0])
            self.assertEqual(parse_qs(url.query), {"api-version": ["fixture"], "audience": [audience]})
            self.assertEqual(request.get_header("Authorization"), f"Bearer {OIDC_REQUEST}")
        signer, broker = requests[-2:]
        self.assertEqual(signer.full_url, SIGNER + "/v1/wallet/proofs")
        self.assertEqual(broker.full_url, BROKER + "/v1/agent/uses")
        self.assertEqual([request.get_method() for request in (signer, broker)], ["POST", "POST"])
        self.assertEqual([json.loads(request.data) for request in (signer, broker)], [BODY, BODY])
        self.assertEqual(signer.get_header("Authorization"), f"Bearer {SIGNER_TOKEN}")
        self.assertEqual(broker.get_header("Authorization"), f"Bearer {BROKER_TOKEN}")
        self.assertIsNone(signer.get_header("X-openpass-wallet-proof"))
        self.assertEqual(broker.get_header("X-openpass-wallet-proof"), PROOF)

    def test_stops_after_uncorrelated_interrupted_or_redirected_broker_reply(self):
        for status, data in (
            (0, TimeoutError("fixture timeout")),
            (403, {"request_id": str(REQUEST_ID), "code": "access_refused"}),
            (200, {"request_id": str(UUID(int=1)), "status": "ready"}),
            (307, "https://10.55.2.22:8443/redirected"),
        ):
            with self.subTest(status=status):
                result, requests, output, errors = self.run_fixture([*self.controls(), (status, data)])
                self.assertEqual(result, 1)
                self.assertEqual(len(requests), 4)
                self.assertEqual(requests[-1].full_url, BROKER + "/v1/agent/uses")
                self.assertIn(str(REQUEST_ID), output)
                self.assertNotIn("succeeded", output)
                self.assertEqual(errors.strip(), "Pilot request failed. Check the protected broker and service audit.")

    def test_refuses_to_send_broker_request_without_expected_signer_projection(self):
        for reply in ((403, {"code": "access_refused"}), (200, {"proof": PROOF, "unexpected": True})):
            with self.subTest(reply=reply):
                result, requests, _, _ = self.run_fixture([*self.controls()[:2], reply])
                self.assertEqual(result, 1)
                self.assertEqual(len(requests), 3)
                self.assertEqual(requests[-1].full_url, SIGNER + "/v1/wallet/proofs")

    def test_rejects_invalid_binding_before_sending_credentials(self):
        for invalid in (
            {"PILOT_BROKER_ORIGIN": "https://192.0.2.20:8443"},
            {"PILOT_SIGNER_ORIGIN": BROKER},
            {"PILOT_ASSIGNMENT_ID": "unexpected/path"},
            {"ACTIONS_ID_TOKEN_REQUEST_URL": OIDC + "&audience=unexpected"},
        ):
            with self.subTest(invalid=invalid):
                result, requests, _, _ = self.run_fixture([], **invalid)
                self.assertEqual(result, 1)
                self.assertEqual(requests, [])


if __name__ == "__main__":
    unittest.main()
