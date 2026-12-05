"""Install the plugin with real Claude Code and Codex CLIs, and exercise their installed copies."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = "pqc-migration@jaiydev-plugins"


def run(*args, env=None):
    completed = subprocess.run([str(arg) for arg in args], env=env, capture_output=True, text=True, timeout=180)
    if completed.returncode:
        raise RuntimeError(f"{args[0]} failed ({completed.returncode}): {completed.stderr or completed.stdout}")
    return completed.stdout


def exercise(installed, working):
    skill = installed / "skills/migrate-post-quantum"
    if not (skill / "SKILL.md").is_file():
        raise ValueError("Installed package is missing the skill entry point")
    inventory = json.loads(run(sys.executable, skill / "scripts/inventory.py", ROOT / "examples"))
    findings = {row["rule"] for row in inventory["findings"]}
    if "transport_group" not in findings:
        raise ValueError("Installed inventory missed the TLS group")
    policy = working / "service.cnf"
    shutil.copyfile(ROOT / "examples/service.cnf", policy)
    verifier = skill / "scripts/hybrid_tls.py"
    run(sys.executable, verifier, "apply", policy, "--section", "service", "--mode", "strict")
    result = json.loads(run(sys.executable, verifier, "verify", policy, "--section", "service", "--mode", "strict"))
    if result["verdict"] != "LOCAL_POLICY_VALIDATED":
        raise ValueError(f"Unexpected verifier result: {result['verdict']}")
    return {"installed_skill": "migrate-post-quantum", "inventory_rules": sorted(findings),
            "strict_tls_verdict": result["verdict"], "libssl": result["openssl"]}


def smoke(source, claude, codex):
    with tempfile.TemporaryDirectory(prefix="pqc-hosts-") as temp:
        work = Path(temp)
        # Each test process gets its own plugin configuration and cache.
        claude_env = dict(os.environ, CLAUDE_CONFIG_DIR=str(work / "claude"))
        codex_env = dict(os.environ, CODEX_HOME=str(work / "codex"))
        (work / "claude").mkdir()
        (work / "codex").mkdir()
        run(claude, "plugin", "marketplace", "add", source, env=claude_env)
        run(claude, "plugin", "install", PLUGIN, env=claude_env)
        components = run(claude, "plugin", "details", PLUGIN, env=claude_env)
        if not any("Skills (1)" in line and "migrate-post-quantum" in line for line in components.splitlines()):
            raise ValueError("Claude Code did not discover the installed skill")
        claude_list = json.loads(run(claude, "plugin", "list", "--json", env=claude_env))
        claude_entry = next(entry for entry in claude_list if entry["id"] == PLUGIN and entry["enabled"])
        claude_proof = exercise(Path(claude_entry["installPath"]), work)
        run(codex, "plugin", "marketplace", "add", source, env=codex_env)
        codex_entry = json.loads(run(codex, "plugin", "add", PLUGIN, "--json", env=codex_env))
        codex_list = json.loads(run(codex, "plugin", "list", "--marketplace", "jaiydev-plugins", "--json", env=codex_env))
        if not any(e["pluginId"] == PLUGIN and e["installed"] and e["enabled"] for e in codex_list["installed"]):
            raise ValueError("Codex did not enable the installed plugin")
        codex_proof = exercise(Path(codex_entry["installedPath"]), work)
        return {"plugin": PLUGIN, "source_type": "local marketplace" if Path(source).exists() else "git marketplace",
                "claude_code": {"version": run(claude, "--version", env=claude_env).strip(),
                                "plugin_version": claude_entry["version"], "enabled": True, **claude_proof},
                "codex": {"version": run(codex, "--version", env=codex_env).strip(),
                          "plugin_version": codex_entry["version"], "enabled": True, **codex_proof},
                "scope": "CLI plugin installation and discovery, followed by execution of the installed Python scripts."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=str(ROOT), help="Local marketplace root, or owner/repo")
    parser.add_argument("--claude", default="claude", help="Claude Code executable")
    parser.add_argument("--codex", default="codex", help="Codex CLI executable")
    args = parser.parse_args()
    print(json.dumps(smoke(args.source, args.claude, args.codex), indent=2))
