
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from textwrap import dedent
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError


def load_workflow_client():
    workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/phase2-staging.yml").read_text(encoding="utf-8")
    source = dedent(workflow.split("          python3 - <<'PYTHON'\n", 1)[1].rsplit("          PYTHON", 1)[0])
    compile(source, "<Phase 2 staging workflow>", "exec")
    namespace = {}
    exec(source.split('\nstage = "validating the selected mode"', 1)[0], namespace)
    return namespace


class Phase2AcceptanceClient(unittest.TestCase):
    def setUp(self):
        self.client = load_workflow_client()
        self.calls = []

    def run_case(self, case, statuses):
        responses = iter(statuses)

        def probe(label, binding, opener, broker, bearer, get_proof, *, different_request):
            self.calls.append((label, bearer, different_request))
            return next(responses)

        with patch.dict(self.client, acceptance_probe=probe), patch("time.sleep"), redirect_stdout(StringIO()) as output:
            self.client["run_acceptance"](case, {}, None, "private", "broker", "signer", None)
        return output.getvalue()

    def test_each_case_requires_three_refusals_after_the_controls(self):
        for case, denial in (("issuer-revocation", 403), ("feed-loss", 503), ("local-revocation", 403)):
            with self.subTest(case=case):
                self.calls.clear()
                output = self.run_case(case, [200, 401, 403, 200, denial, denial, denial])
                self.assertIn("OPENPASS_QA_CLIENT_COMPLETE " + case, output)
                self.assertEqual(self.calls[:3], [
                    ("baseline", "broker", False),
                    ("wrong-audience", "signer", False),
                    ("wrong-request-proof", "broker", True),
                ])
                self.assertEqual(self.calls[3:], [(case, "broker", False)] * 4)

    def test_access_returning_after_refusal_fails_the_case(self):
        with self.assertRaisesRegex(ValueError, "sustain"):
            self.run_case("issuer-revocation", [200, 401, 403, 403, 200])

    def test_refusal_with_the_wrong_status_fails_the_case(self):
        with self.assertRaisesRegex(ValueError, "sustain"):
            self.run_case("feed-loss", [200, 401, 403, 403])

    def test_actor_control_must_be_denied(self):
        with self.assertRaisesRegex(ValueError, "signer-audience"):
            self.run_case("local-revocation", [200, 200])

    def test_case_times_out_without_a_transition(self):
        with patch("time.monotonic", side_effect=[0, 121]), self.assertRaises(TimeoutError):
            self.run_case("issuer-revocation", [200, 401, 403])

    def test_another_requests_refusal_cannot_satisfy_a_probe(self):
        def reply_with_wrong_id(url, token, opener, body, proof):
            body = json.dumps({"code": "access_refused", "request_id": "unrelated"}).encode()
            raise HTTPError(url, 403, "refused", {}, BytesIO(body))

        with patch.dict(self.client, request=reply_with_wrong_id):
            with self.assertRaisesRegex(ValueError, "uncorrelated"):
                self.client["acceptance_probe"]("test", {}, None, "https://private", "broker", lambda _: "proof")


if __name__ == "__main__":
    unittest.main()
