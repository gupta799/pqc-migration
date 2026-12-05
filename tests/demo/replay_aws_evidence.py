"""Reproduce the published AWS source inventory and a one-listener migration rehearsal."""
import argparse
import difflib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / ".agents/skills/migrate-post-quantum/scripts/inventory.py"
SNAPSHOTS = {
    "alphagov/govuk-infrastructure": "4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d",
    "widdix/aws-cf-templates": "25d193a7bfba38e5e3a79bf980b4fc6de39684ae",
}
TEMPLATE = Path("fargate/cluster.yaml")
OLD = "ELBSecurityPolicy-FS-1-2-Res-2019-08"
NEW = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout


def scan(tree):
    return json.loads(run(sys.executable, INVENTORY, tree, "--require-aws-iac"))


def aws_rows(report):
    return [row for row in report["findings"] if "aws_iac" in row]


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def capture(repository, revision, tree, output):
    if run("git", "-C", tree, "rev-parse", "HEAD").strip() != revision:
        raise ValueError(f"Check out {repository} at {revision} first")
    if run("git", "-C", tree, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError(f"Use a clean checkout for {repository}")
    result = scan(tree)
    rows = aws_rows(result)
    write_json(output, {
        "repository": repository, "revision": revision,
        "scope": "Full clean checkout; eligible files covered by the local inventory",
        "coverage": result["coverage"], "aws_iac_gaps": result["aws_iac_gaps"],
        "total_inventory_rows": len(result["findings"]), "aws_iac_rows": len(rows),
        "findings": rows,
    })
    return rows


def rehearse(source, baseline, out):
    """Edit a disposable template copy. Check both the raw diff and the parsed property delta."""
    original = (source / TEMPLATE).read_bytes()
    old_field = f"SslPolicy: '{OLD}'".encode()
    if original.count(old_field) != 1:
        raise ValueError("Expected exactly one source policy declaration in the pinned template")
    changed = original.replace(old_field, f"SslPolicy: '{NEW}'".encode())
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp)
        template = tree / TEMPLATE
        template.parent.mkdir()
        template.write_bytes(changed)
        after = aws_rows(scan(tree))
    before = [row for row in baseline if row["path"] == TEMPLATE.as_posix()]

    def listener_policy(rows):
        matches = [row for row in rows if row["rule"] == "aws_elb_tls_policy"
                   and row["aws_iac"]["resource"] == "HttpsListener"]
        if len(matches) != 1:
            raise ValueError("Expected one policy for the named HTTPS listener")
        return matches[0]

    previous, updated = listener_policy(before), listener_policy(after)
    expected = {**previous, "aws_iac": {**previous["aws_iac"], "value": NEW,
                                          "classification": "pq_capable_policy"}}
    if previous["aws_iac"]["classification"] != "classical_policy" or previous["aws_iac"]["value"] != OLD:
        raise ValueError("Unexpected baseline policy")
    if updated != expected or [r for r in before if r != previous] != [r for r in after if r != updated]:
        raise ValueError("The resource inventory changed outside the expected listener policy")
    diff = difflib.unified_diff(original.decode().splitlines(True), changed.decode().splitlines(True),
                                fromfile=f"a/{TEMPLATE}", tofile=f"b/{TEMPLATE}")
    (out / "listener.patch").write_text("".join(diff), encoding="utf-8")
    write_json(out / "listener-rehearsal.json", {
        "repository": "widdix/aws-cf-templates", "revision": SNAPSHOTS["widdix/aws-cf-templates"],
        "scope": "Disposable copy of one CloudFormation template. No AWS resources were deployed.",
        "before": previous, "after": updated,
        "other_aws_rows_verified_equal_in_template": len(before) - 1,
        "configuration_result": "EXPECTED_SINGLE_POLICY_CHANGE",
        "deployment_result": "NOT_VALIDATED",
    })


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkouts", type=Path, help="directory containing both pinned checkouts")
    p.add_argument("output", type=Path, help="output directory outside the scanned repositories")
    args = p.parse_args()
    out = args.output.resolve()
    trees = {repo: (args.checkouts / repo.split("/")[1]).resolve() for repo in SNAPSHOTS}
    if any(out == tree or out.is_relative_to(tree) for tree in trees.values()):
        p.error("write evidence outside both source checkouts")
    out.mkdir(parents=True, exist_ok=True)
    for repo, revision in SNAPSHOTS.items():
        name = repo.split("/")[1]
        rows = capture(repo, revision, trees[repo], out / f"{name}.json")
        print(f"{repo}: {len(rows)} structured AWS declarations")
        if repo == "widdix/aws-cf-templates":
            rehearse(trees[repo], rows, out)
            print("Fargate HTTPS listener: one policy changed in the template; deployment untested")


if __name__ == "__main__":
    main()
