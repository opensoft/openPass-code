from base64 import b64encode
from copy import deepcopy
from pathlib import Path
import runpy
import unittest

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
        self.variables = {"variables": [{"name": name} for name in (
            "OPENPASS_BROKER_ORIGIN", "OPENPASS_SIGNER_ORIGIN", "OPENPASS_ITEM_ID", "OPENPASS_ASSIGNMENT_ID",
        )]}
        self.group = {"id": 17, "name": "openpass-phase3-pilot", "visibility": "selected",
                      "restricted_to_workflows": True, "allows_public_repositories": False,
                      "selected_workflows": [f"{repository}/{workflow}@refs/heads/main"]}
        self.selected = {"total_count": 1, "repositories": [{"id": repository_id, "full_name": repository}]}
        self.responses = {
            f"repos/{repository}": self.repo,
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
               reviewer, self.template)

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
