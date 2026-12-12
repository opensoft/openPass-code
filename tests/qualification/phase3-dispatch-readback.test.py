from base64 import b64encode
from copy import deepcopy
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
import json
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
checker = runpy.run_path(str(ROOT / "scripts/check-phase3-dispatch.py"))
verify = checker["verify"]
Refusal = checker["Refusal"]
repository = "opensoft/private-dispatch-fixture"
repository_id = 10101
dispatcher_id = 1513478
dispatch_commit = "1" * 40
code_commit = "2" * 40
env_path = f"repos/{repository}/environments/openpass-phase3-pilot"
group_path = "orgs/opensoft/actions/runner-groups"
workflow = ".github/workflows/phase3-pilot.yml"


class PrivateDispatchTest(unittest.TestCase):
    def setUp(self):
        self.template = (ROOT / "infra/phase3-pilot-workflow.yml").read_bytes()
        rendered = (self.template.replace(b"__DISPATCH_REPOSITORY__", repository.encode())
                    .replace(b"__DISPATCH_REPOSITORY_ID__", str(repository_id).encode())
                    .replace(b"__OPENPASS_CODE_SHA__", code_commit.encode()))
        self.repo = {"full_name": repository, "id": repository_id, "owner": {"id": 638385},
                     "private": True, "visibility": "private", "archived": False, "default_branch": "main"}
        self.oidc = {"use_default": True, "use_immutable_subject": True,
                     "sub_claim_prefix": "repo:opensoft@638385/private-dispatch-fixture@10101"}
        self.branch = {"protected": True, "commit": {"sha": dispatch_commit}}
        self.file = {"encoding": "base64", "type": "file", "content": b64encode(rendered).decode()}
        self.approval = {"type": "required_reviewers", "prevent_self_review": False,
                         "reviewers": [{"type": "User", "reviewer": {"id": dispatcher_id}}]}
        self.workflow = {"path": workflow, "state": "active"}
        self.environment = {
            "protection_rules": [self.approval], "can_admins_bypass": False,
            "deployment_branch_policy": {"custom_branch_policies": True, "protected_branches": False},
        }
        self.branches = {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]}
        self.bindings = {"OPENPASS_BROKER_ORIGIN": "https://10.0.0.1:8443",
                         "OPENPASS_SIGNER_ORIGIN": "https://10.0.0.2:8443",
                         "OPENPASS_ITEM_ID": "fixture-item", "OPENPASS_ASSIGNMENT_ID": "fixture-assignment"}
        self.target = {"bindings": self.bindings, "grant_expires_at": "2026-12-12T15:05:00.000Z",
                       "token_expires_at": "2026-12-12T15:06:00Z"}
        self.variables = {"variables": [{"name": name, "value": value} for name, value in self.bindings.items()]}
        self.group = {"id": 17, "name": "openpass-phase3-pilot", "visibility": "selected",
                      "restricted_to_workflows": True, "allows_public_repositories": False,
                      "selected_workflows": [f"{repository}/{workflow}@refs/heads/main"]}
        self.selected = {"total_count": 1, "repositories": [{"id": repository_id, "full_name": repository}]}
        self.responses = {
            f"repos/{repository}": self.repo,
            f"repos/{repository}/actions/oidc/customization/sub": self.oidc,
            f"repos/{repository}/branches/main": self.branch,
            f"repos/{repository}/contents/{workflow}?ref={dispatch_commit}": self.file,
            f"repos/{repository}/actions/workflows/phase3-pilot.yml": self.workflow,
            env_path: self.environment,
            env_path + "/deployment-branch-policies": self.branches,
            env_path + "/variables?per_page=100": self.variables,
            group_path + "?per_page=100": [{"runner_groups": []}, {"runner_groups": [self.group]}],
            group_path + "/17/repositories": self.selected,
        }
        self.calls = []

    def check(self, reviewer=dispatcher_id, **pins):
        def read(endpoint, *, paginate=False):
            self.assertEqual(paginate, endpoint.startswith(group_path + "?"))
            self.calls.append(endpoint)
            return deepcopy(self.responses[endpoint])
        verify(read, repository, pins.get("repository_id", repository_id),
               pins.get("dispatch_commit", dispatch_commit), pins.get("code_commit", code_commit),
               reviewer, self.template, bindings=pins.get("bindings"))

    def test_valid_same_account_and_independent_approval(self):
        self.check()
        self.approval["prevent_self_review"] = True
        self.approval["reviewers"][0]["reviewer"]["id"] = 123
        self.check(reviewer=123)

    def test_rejects_public_dispatch_before_reading_other_settings(self):
        self.repo.update(private=False, visibility="public")
        with self.assertRaisesRegex(Refusal, "private visibility"):
            self.check()
        self.assertEqual(self.calls, [f"repos/{repository}"])

    def test_rejects_repository_branch_and_code_pin_mismatches(self):
        for pins, message in [
            ({"repository_id": 2}, "repository identity"),
            ({"dispatch_commit": "3" * 40}, "Protected main"),
            ({"code_commit": "3" * 40}, "workflow bytes"),
        ]:
            with self.subTest(pins=pins), self.assertRaisesRegex(Refusal, message):
                self.check(**pins)

    def test_rejects_archived_or_wrong_default_branch(self):
        self.repo["archived"] = True
        with self.assertRaisesRegex(Refusal, "active with main"):
            self.check()
        self.repo.update(archived=False, default_branch="other")
        with self.assertRaisesRegex(Refusal, "active with main"):
            self.check()

    def test_rejects_unavailable_workflow(self):
        self.workflow["state"] = "disabled_manually"
        with self.assertRaisesRegex(Refusal, "pinned dispatch workflow as active"):
            self.check()
        self.workflow.update(state="active", path=".github/workflows/other.yml")
        with self.assertRaisesRegex(Refusal, "pinned dispatch workflow as active"):
            self.check()

    def test_rejects_enabled_or_unconfirmed_admin_bypass(self):
        self.environment["can_admins_bypass"] = True
        with self.assertRaisesRegex(Refusal, "disable administrator bypass"):
            self.check()
        del self.environment["can_admins_bypass"]
        with self.assertRaisesRegex(Refusal, "disable administrator bypass"):
            self.check()

    def test_rejects_wrong_reviewer_and_impossible_self_review(self):
        with self.assertRaisesRegex(Refusal, "approved reviewer"):
            self.check(reviewer=123)
        self.approval["prevent_self_review"] = True
        with self.assertRaisesRegex(Refusal, "cannot approve"):
            self.check()

    def test_rejects_extra_branches_or_missing_configuration(self):
        self.branches["total_count"] = 2
        with self.assertRaisesRegex(Refusal, "restricted to main"):
            self.check()
        self.branches["total_count"] = 1
        self.variables["variables"].pop()
        with self.assertRaisesRegex(Refusal, "variables are missing"):
            self.check()

    def test_rejects_custom_mutable_or_unverified_subject(self):
        for field, bad in [("use_default", False), ("use_immutable_subject", False),
                           ("use_immutable_subject", 1), ("sub_claim_prefix", "repo:" + repository),
                           ("sub_claim_prefix", self.oidc["sub_claim_prefix"] + "1")]:
            saved = self.oidc.copy()
            with self.subTest(field=field, bad=bad):
                self.oidc[field] = bad
                with self.assertRaisesRegex(Refusal, "immutable pilot subject"):
                    self.check()
                del self.oidc[field]
                with self.assertRaisesRegex(Refusal, "immutable pilot subject"):
                    self.check()
            self.oidc.update(saved)

    def test_exact_bindings_reject_drift_without_printing_values(self):
        expected = checker["read_target"](StringIO(json.dumps(self.target)))["bindings"]
        self.check(bindings=expected)
        for entry in self.variables["variables"]:
            original = entry["value"]
            for wrong in (original + "-stale", None):
                with self.subTest(field=entry["name"]):
                    entry["value"] = wrong
                    with self.assertRaisesRegex(Refusal, "independently verified target") as rejected:
                        self.check(bindings=expected)
                    self.assertNotIn(original, str(rejected.exception))
            entry["value"] = original
        self.variables["variables"].append(self.variables["variables"][0])
        with self.assertRaisesRegex(Refusal, "Duplicate pilot"):
            self.check(bindings=expected)

    def test_private_origins_match_the_pinned_clients_format(self):
        client = runpy.run_path(str(ROOT / "scripts/phase3-pilot.py"))
        cases = ["https://10.1.2.3:443", "https://10.0.0.1:65535", "http://10.1.2.3:443",
                 "https://10.1.2.3", "https://10.1.2.3:443/", "https://192.0.2.1:8443",
                 "https://10.1.2.3:0", "https://10.1.2.3:65536", "https://10.1.2.3:0443",
                 "https://10.1.2.300:8443", "https://10.1.2.3:443?x", "https://fixture.invalid:443"]
        for key in ("OPENPASS_BROKER_ORIGIN", "OPENPASS_SIGNER_ORIGIN"):
            for origin in cases:
                with self.subTest(field=key, origin=origin), patch.dict("os.environ", {key: origin}):
                    data = {**self.target, "bindings": {**self.bindings, key: origin}}
                    try:
                        client["private_origin"](key)
                    except ValueError:
                        with self.assertRaises(Refusal) as failure:
                            checker["read_target"](StringIO(json.dumps(data)))
                        self.assertNotIn(origin, str(failure.exception))
                    else:
                        self.assertEqual(checker["read_target"](StringIO(json.dumps(data))), data)

    def test_item_and_assignment_match_client_identifiers(self):
        pattern = runpy.run_path(str(ROOT / "scripts/phase3-pilot.py"))["IDENTIFIER"]
        for key in ("OPENPASS_ITEM_ID", "OPENPASS_ASSIGNMENT_ID"):
            for value in ("ok-123", "a" * 128, "a" * 129, "-prefix", "two words", "x/y", "a:1.b_2"):
                with self.subTest(field=key, value=value):
                    data = {**self.target, "bindings": {**self.bindings, key: value}}
                    if pattern.fullmatch(value):
                        self.assertEqual(checker["read_target"](StringIO(json.dumps(data))), data)
                    else:
                        with self.assertRaises(Refusal) as failure:
                            checker["read_target"](StringIO(json.dumps(data)))
                        self.assertNotIn(value, str(failure.exception))

    def test_protected_binding_input_fails_closed(self):
        data = json.dumps(self.target)
        same = {**self.bindings, "OPENPASS_SIGNER_ORIGIN": self.bindings["OPENPASS_BROKER_ORIGIN"]}
        for bad in ["{}", "[]", " " * 4097, json.dumps({**self.target, "bindings": same}),
                    data.replace('"bindings": {', '"bindings": {"OPENPASS_ITEM_ID":"other",'),
                    json.dumps({**self.target, "bindings": {**self.bindings, "OPENPASS_ITEM_ID": ""}}),
                    json.dumps({**self.target, "unexpected": "other"})]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                checker["read_target"](StringIO(bad))

    def test_lifetime_uses_pinned_job_duration_and_current_check_time(self):
        check = checker["verify_lifetime"]
        now = datetime(2026, 12, 12, 15, tzinfo=timezone.utc)
        check(self.target, self.template, now)
        for field in ("grant_expires_at", "token_expires_at"):
            for bad in ("2026-12-12T14:59:59Z", "2026-12-12T15:04:00Z", "2026-12-12T15:09:00", None):
                with self.subTest(field=field, value=bad), self.assertRaises(Refusal):
                    check({**self.target, field: bad}, self.template, now)
        with self.assertRaisesRegex(Refusal, "grant and token"):
            check(self.target, self.template, now.replace(minute=3))
        with self.assertRaisesRegex(Refusal, "Refresh the grant"):
            check(self.target, self.template.replace(b"timeout-minutes: 4", b"timeout-minutes: 5"), now)
        with self.assertRaisesRegex(Refusal, "identify the pilot job timeout"):
            check(self.target, b"", now)

    def test_target_cli_keeps_protected_inputs_out_of_public_output(self):
        args = ["check-phase3-dispatch.py", repository, str(repository_id),
                dispatch_commit, code_commit, str(dispatcher_id), "--target-stdin"]
        main = checker["main"]
        def read(endpoint, *, paginate=False):
            return self.responses[endpoint]
        def execute(target, expected_code, message):
            stdout, stderr = StringIO(), StringIO()
            with patch("sys.argv", args), patch("sys.stdin", StringIO(json.dumps(target))), \
                    patch("sys.stdout", stdout), patch("sys.stderr", stderr), \
                    patch.dict(main.__globals__, {"github_read": read}), \
                    patch("subprocess.check_output", return_value=self.template):
                self.assertEqual(main(), expected_code)
            output = stdout.getvalue() + stderr.getvalue()
            self.assertIn(message, output)
            for value in [*self.bindings.values(), *target["bindings"].values(),
                          target["grant_expires_at"], target["token_expires_at"]]:
                self.assertNotIn(value, output)
        future = {**self.target, "grant_expires_at": "2099-01-01T00:00:00Z",
                  "token_expires_at": "2099-01-01T00:00:00Z"}
        execute(future, 0, "remaining lifetime verified")
        execute({**future, "token_expires_at": "2000-01-01T00:00:00Z"}, 1, "Refresh the token")
        execute({**future, "bindings": {**self.bindings, "OPENPASS_ITEM_ID": "different-item"}},
                1, "independently verified target")

    def test_rejects_broader_runner_group_scope(self):
        self.group["allows_public_repositories"] = True
        with self.assertRaisesRegex(Refusal, "approved private workflow"):
            self.check()
        self.group["allows_public_repositories"] = False
        self.group["selected_workflows"].append("opensoft/another/.github/workflows/test.yml@refs/heads/main")
        with self.assertRaisesRegex(Refusal, "approved private workflow"):
            self.check()
        self.group["selected_workflows"].pop()
        self.selected["total_count"] = 2
        with self.assertRaisesRegex(Refusal, "only the approved private repository"):
            self.check()


if __name__ == "__main__":
    unittest.main()
