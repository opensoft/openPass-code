"""Compare the private Phase 3 dispatch settings using only GitHub GETs."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OWNER = "opensoft"
OWNER_ID = 638385
DISPATCHER_ID = 1513478
ENVIRONMENT = "openpass-phase3-pilot"
WORKFLOW = ".github/workflows/phase3-pilot.yml"
REQUIRED_VARIABLES = {
    "OPENPASS_BROKER_ORIGIN", "OPENPASS_SIGNER_ORIGIN", "OPENPASS_ITEM_ID", "OPENPASS_ASSIGNMENT_ID",
}


class Refusal(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def render_workflow(template, repository, repository_id, code_commit):
    for marker, value in (
        (b"__DISPATCH_REPOSITORY__", repository.encode("ascii")),
        (b"__DISPATCH_REPOSITORY_ID__", str(repository_id).encode("ascii")),
        (b"__OPENPASS_CODE_SHA__", code_commit.encode("ascii")),
    ):
        require(template.count(marker) == 1, "Code revision does not contain the expected workflow pins.")
        template = template.replace(marker, value)
    return template


def verify_subject(read, repo_path, repository, repository_id):
    oidc = read(repo_path + "/actions/oidc/customization/sub")
    name = repository.split("/")[1]
    prefix = f"repo:{OWNER}@{OWNER_ID}/{name}@{repository_id}"
    require(oidc.get("use_default") is True and oidc.get("use_immutable_subject") is True
            and oidc.get("sub_claim_prefix") == prefix,
            "GitHub must report the default immutable pilot subject prefix.")


def validate_target_format(bindings):
    # Match the standalone workflow client's exact private origin and identifier grammar.
    for key in ("OPENPASS_BROKER_ORIGIN", "OPENPASS_SIGNER_ORIGIN"):
        match = re.fullmatch(r"https://(10(?:\.[0-9]{1,3}){3}):([1-9][0-9]{0,4})", bindings[key])
        require(match and int(match[2]) <= 65535, "Expected a canonical private HTTPS origin.")
        try:
            ipaddress.IPv4Address(match[1])
        except ipaddress.AddressValueError:
            raise Refusal("Invalid private service address.") from None
    require(bindings["OPENPASS_BROKER_ORIGIN"] != bindings["OPENPASS_SIGNER_ORIGIN"],
            "The broker and signer require separate origins.")
    for key in ("OPENPASS_ITEM_ID", "OPENPASS_ASSIGNMENT_ID"):
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", bindings[key]),
                "Expected a valid pilot item and assignment.")


def read_target(stream):
    def unique_keys(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate protected binding.")
        return result
    raw = stream.read(4097)
    require(len(raw) <= 4096, "Protected bindings exceed the input limit.")
    target = json.loads(raw, object_pairs_hook=unique_keys)
    require(isinstance(target, dict) and set(target) == {"bindings", "grant_expires_at", "token_expires_at"},
            "Expected approved bindings and two independent expiry times.")
    expected = target["bindings"]
    require(isinstance(expected, dict) and set(expected) == REQUIRED_VARIABLES
            and all(isinstance(v, str) and v and v.strip() == v for v in expected.values()),
            "Expected four independently verified pilot bindings.")
    validate_target_format(expected)
    return target


def verify_lifetime(target, template, now):
    limits = re.findall(rb"(?m)^    timeout-minutes: ([1-9][0-9]{0,2})\r?$", template)
    require(len(limits) == 1, "Could not identify the pilot job timeout from the pinned template.")
    deadline = now + timedelta(minutes=int(limits[0]))
    short = []
    for field, label in (("grant_expires_at", "grant"), ("token_expires_at", "token")):
        raw = target[field]
        require(isinstance(raw, str) and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", raw),
            "Expected UTC expiry timestamps with a Z suffix.")
        if datetime.fromisoformat(raw[:-1] + "+00:00") <= deadline:
            short.append(label)
    require(not short, "Insufficient lifetime for the pinned job timeout. Refresh the "
            + " and ".join(short) + " before dispatch.")


def verify_bindings(variables, expected):
    selected = [v for v in variables["variables"] if v["name"] in REQUIRED_VARIABLES]
    require({v["name"] for v in selected} == REQUIRED_VARIABLES,
            "One or more required pilot environment variables are missing.")
    require(len(selected) == len(REQUIRED_VARIABLES), "Duplicate pilot environment variable.")
    if expected is not None:
        require({v["name"]: v.get("value") for v in selected} == expected,
                "Pilot settings differ from the independently verified target.")


def verify(read, repository, repository_id, dispatch_commit, code_commit, reviewer_id, template, *, bindings=None):
    repo_path = "repos/" + repository
    repo = read(repo_path)
    require(repo["full_name"] == repository and repo["id"] == repository_id
            and repo["owner"]["id"] == OWNER_ID, "Dispatch repository identity differs from the approved pins.")
    require(repo["private"] is True and repo["visibility"] == "private",
            "Dispatch repository must have private visibility.")
    require(repo.get("archived") is False and repo.get("default_branch") == "main",
            "Dispatch repository must be active with main as its default branch.")
    verify_subject(read, repo_path, repository, repository_id)
    branch = read(repo_path + "/branches/main")
    require(branch["protected"] is True and branch["commit"]["sha"] == dispatch_commit,
            "Protected main does not point to the approved dispatch commit.")
    installed = read(f"{repo_path}/contents/{WORKFLOW}?ref={dispatch_commit}")
    require(installed["type"] == "file" and installed["encoding"] == "base64",
            "The private dispatch workflow is not a regular readable file.")
    actual = base64.b64decode(installed["content"].replace("\n", ""), validate=True)
    expected = render_workflow(template, repository, repository_id, code_commit)
    require(actual == expected, "Installed workflow bytes differ from the pinned and rendered template.")

    workflow = read(f"{repo_path}/actions/workflows/{Path(WORKFLOW).name}")
    require(workflow.get("path") == WORKFLOW and workflow.get("state") == "active",
            "GitHub Actions does not report the pinned dispatch workflow as active.")

    env_path = f"{repo_path}/environments/{ENVIRONMENT}"
    environment = read(env_path)
    approvals = [rule for rule in environment["protection_rules"] if rule["type"] == "required_reviewers"]
    require(len(approvals) == 1 and [(r["type"], r["reviewer"]["id"]) for r in approvals[0]["reviewers"]]
            == [("User", reviewer_id)], "The environment does not require the approved reviewer.")
    require(environment.get("can_admins_bypass") is False,
            "The environment must explicitly disable administrator bypass of approval.")
    prevent_self_review = approvals[0]["prevent_self_review"]
    require(type(prevent_self_review) is bool and (reviewer_id != DISPATCHER_ID or not prevent_self_review),
            "The approved reviewer cannot approve the configured dispatcher's run.")
    require(environment["deployment_branch_policy"] ==
            {"protected_branches": False, "custom_branch_policies": True},
            "The environment does not use the approved explicit branch policy.")
    branches = read(env_path + "/deployment-branch-policies")
    require(branches["total_count"] == 1 and [(r["type"], r["name"]) for r in branches["branch_policies"]]
            == [("branch", "main")], "Environment deployments are not restricted to main.")
    verify_bindings(read(env_path + "/variables?per_page=100"), bindings)

    groups_path = f"orgs/{OWNER}/actions/runner-groups"
    pages = read(groups_path + "?per_page=100", paginate=True)
    groups = [group for page in pages for group in page["runner_groups"] if group["name"] == ENVIRONMENT]
    require(len(groups) == 1, "Expected exactly one dedicated pilot runner group.")
    group = groups[0]
    require(group["visibility"] == "selected" and group["allows_public_repositories"] is False
            and group["restricted_to_workflows"] is True
            and group["selected_workflows"] == [f"{repository}/{WORKFLOW}@refs/heads/main"],
            "Runner group does not allow only the approved private workflow.")
    selected = read(f"{groups_path}/{int(group['id'])}/repositories")
    require(selected["total_count"] == 1 and [(r["id"], r["full_name"]) for r in selected["repositories"]]
            == [(repository_id, repository)], "Runner group does not select only the approved private repository.")


def github_read(endpoint, *, paginate=False):
    command = ["gh", "api", "--hostname", "github.com", "--method", "GET"]
    if paginate:
        command.extend(["--paginate", "--slurp"])
    return json.loads(subprocess.check_output([*command, endpoint], stderr=subprocess.DEVNULL, timeout=20))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", help="Approved private repository in opensoft/NAME form")
    parser.add_argument("repository_id", type=int)
    parser.add_argument("dispatch_commit", help="Reviewed private workflow commit on main")
    parser.add_argument("code_commit", help="Code revision pinned by the approved openPass assembly")
    parser.add_argument("reviewer_id", type=int)
    parser.add_argument("--target-stdin", action="store_true",
                        help="Compare trusted bindings and check grant and token lifetime using protected JSON")
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"opensoft/[A-Za-z0-9_.-]{1,100}", args.repository)
                and args.repository.split("/")[1] not in {".", ".."} and args.repository_id > 0 and args.reviewer_id > 0
                and re.fullmatch(r"[0-9a-f]{40}", args.dispatch_commit)
                and re.fullmatch(r"[0-9a-f]{40}", args.code_commit), "Expected immutable repository, commit, and reviewer pins.")
        template = subprocess.check_output(
            ["git", "cat-file", "blob", args.code_commit + ":infra/phase3-pilot-workflow.yml"],
            cwd=ROOT, stderr=subprocess.DEVNULL, timeout=10,
        )
        target = read_target(sys.stdin) if args.target_stdin else None
        verify(github_read, args.repository, args.repository_id, args.dispatch_commit,
               args.code_commit, args.reviewer_id, template,
               bindings=target["bindings"] if target else None)
        if target:
            verify_lifetime(target, template, datetime.now(timezone.utc))
    except Refusal as failure:
        print(f"Phase 3 dispatch verification failed. {failure}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("Phase 3 dispatch verification failed. Git or GitHub readback was unavailable or invalid.", file=sys.stderr)
        return 1
    if args.target_stdin:
        print("Phase 3 private dispatch configuration, target bindings and remaining lifetime verified.")
    else:
        print("Phase 3 private dispatch configuration verified. Configuration only. Bindings and expiry unchecked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
