"""Verify the actual Git, OpenSSL CLI and libssl-worker child process parameters."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".agents/skills/migrate-post-quantum/scripts"
sys.path.insert(0, str(SCRIPTS))
import hybrid_tls
import inventory


class ChildEnvironment(unittest.TestCase):
    def test_inventory_and_verification_do_not_forward_host_credentials_or_configs(self):
        # All values are test fixtures. Inspect the actual arguments passed to running children.
        parent_only = {
            "OPENAI_API_KEY": "fixture", "ANTHROPIC_API_KEY": "fixture", "GH_TOKEN": "fixture",
            "SSH_AUTH_SOCK": "/fixture/socket", "HTTPS_PROXY": "fixture", "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_GLOBAL": "/fixture/git", "OPENSSL_CONF": "/fixture/openssl.cnf",
            "PYTHONPATH": "/fixture/lib", "UNRELATED_VARIABLE": "fixture",
        }
        observations = []
        real_run = subprocess.run
        def observed_run(argv, **kwargs):
            observations.append((Path(argv[0]).name, argv, kwargs["env"]))
            return real_run(argv, **kwargs)
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            real_run(["git", "init", "-q", str(repo)], check=True)
            with patch.dict(os.environ, parent_only), patch.object(subprocess, "run", side_effect=observed_run):
                self.assertEqual(inventory.candidates(repo)[0], "git")
                proof = hybrid_tls.verify((ROOT / "examples/service.cnf").read_bytes(), "service", "baseline")
                self.assertEqual(proof["verdict"], "BASELINE_CONFIRMED")
        self.assertEqual([name for name, _, _ in observations], ["git", "git", "openssl", Path(sys.executable).name])
        for name, argv, env in observations:
            self.assertEqual(env.get("PATH"), os.environ.get("PATH"))
            for key, value in parent_only.items():
                self.assertNotEqual(env.get(key), value, f"{name} inherited {key}")
            if name == "git":
                self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
                self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
            else:
                self.assertIn(Path(env["OPENSSL_CONF"]).name, {"empty.cnf", "service.cnf"})
            if name == Path(sys.executable).name:
                self.assertIn("-I", argv)
