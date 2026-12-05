"""Run with python3 -m unittest discover -s tests -v."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".agents/skills/migrate-post-quantum/scripts"
FIXTURE = ROOT / "examples/service.cnf"


def cli(*args):
    return subprocess.run([sys.executable, str(SCRIPTS / "hybrid_tls.py"), *map(str, args)],
                          text=True, capture_output=True, timeout=40)


def scan(root):
    result = subprocess.run([sys.executable, str(SCRIPTS / "inventory.py"), str(root)],
                            text=True, capture_output=True, check=True, timeout=40)
    return json.loads(result.stdout)


class Inventory(unittest.TestCase):
    def test_classifies_source_config_and_metadata_without_excerpts(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "settings.js").write_text(
                'const key = publicEncrypt({ padding: "RSA-OAEP", secret: "never-print-me" });\n'
                'const signing = "RS256";\nconst aead = "AESGCM";\n// ignored ML-KEM\n')
            (root / "proxy.conf").write_text("ssl_protocols TLSv1.3;\nGroups = X25519MLKEM768\n")
            (root / "infra.tf").write_text('resource "aws_kms_key" "example" {}\n')
            (root / "requirements.txt").write_text("cryptography==47.0.0\n")
            (root / "leaf.key").write_text("fake-private-material")
            (root / "alias.js").symlink_to(root / "settings.js")
            (root / "oversize.py").write_bytes(b"a" * (1024 * 1024 + 1))
            (root / "binary.js").write_bytes(b"\0ML-KEM")
            report = scan(root)
            self.assertEqual(report, scan(root))
            rows = {(r["path"], r["line"], r["rule"]) for r in report["findings"]}
            self.assertIn(("settings.js", 1, "public_key_encryption"), rows)
            self.assertIn(("settings.js", 2, "signature_or_key"), rows)
            self.assertIn(("settings.js", 3, "symmetric_or_hash"), rows)
            self.assertNotIn(("settings.js", 4, "pqc_primitive"), rows)
            self.assertIn(("proxy.conf", 2, "hybrid_configuration"), rows)
            self.assertIn(("infra.tf", 1, "provider_or_managed"), rows)
            self.assertIn(("requirements.txt", 1, "crypto_dependency"), rows)
            self.assertIn(("leaf.key", None, "key_or_cert_path"), rows)
            self.assertNotIn("never-print-me", json.dumps(report))
            self.assertNotIn("fake-private-material", json.dumps(report))
            for key in ("skipped_symlink", "skipped_size", "skipped_binary_or_encoding"):
                self.assertEqual(report["coverage"][key], 1)

    def test_git_scope_honors_ignore_rules_and_includes_tracked_and_new_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            subprocess.run(["git", "init", "-q", root], check=True)
            (root / ".gitignore").write_text("ignored.js\n")
            for name in ["kept.js", "ignored.js", "new.js"]:
                (root / name).write_text('const alg = "RS256";\n')
            subprocess.run(["git", "-C", root, "add", "kept.js"], check=True)
            report = scan(root)
            self.assertEqual(report["scope"], "git")
            self.assertEqual({r["path"] for r in report["findings"]}, {"new.js", "kept.js"})


class Migration(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.path = Path(self.scratch.name) / "policy.cnf"
        self.original = FIXTURE.read_bytes()
        self.path.write_bytes(self.original)

    def run_policy(self, command, mode="strict", profile="service"):
        return cli(command, self.path, "--section", profile, "--mode", mode)

    def evidence(self, mode, code):
        result = self.run_policy("verify", mode)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_plan_readonly_apply_preserves_other_profiles_and_is_idempotent(self):
        self.path.write_bytes(self.original.replace(b"service = service_tls", b"service = service_tls\nother = sidecar")
                              .replace(b"MinProtocol = TLSv1.3", b"MinProtocol = TLSv1.2 # floor")
                              + b"\n[sidecar]\nMinProtocol = TLSv1.2\nGroups = X25519\n")
        before = self.path.read_bytes()
        self.path.chmod(0o640)
        plan = self.run_policy("plan")
        self.assertEqual(plan.returncode, 0, plan.stderr)
        self.assertIn("+MinProtocol = TLSv1.3 # floor", plan.stdout)
        self.assertIn("+Groups = X25519MLKEM768", plan.stdout)
        self.assertEqual(self.path.read_bytes(), before)
        applied = self.run_policy("apply")
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertEqual(applied.stdout, plan.stdout)
        self.assertIn(b"[sidecar]\nMinProtocol = TLSv1.2\nGroups = X25519\n", self.path.read_bytes())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.run_policy("apply").stdout, "")

    def test_unsupported_configs_fail_closed(self):
        for name, raw in {
            "include": self.original + b"\n.include /outside\n",
            "provider": self.original.replace(b"ssl_conf = profiles", b"ssl_conf = profiles\nproviders = extra"),
            "interpolation": self.original.replace(b"Groups = X25519", b"Groups = $ENV::GROUPS"),
            "duplicate": self.original + b"Groups = X25519\n",
            "continued_comment": self.original + b"# comment\\\n",
            "shared": self.original.replace(b"service = service_tls", b"service = service_tls\nother = service_tls"),
            "unknown_group": self.original.replace(b"Groups = X25519", b"Groups = P-256"),
        }.items():
            with self.subTest(name=name):
                self.path.write_bytes(raw)
                self.assertEqual(self.run_policy("apply").returncode, 2)
                self.assertEqual(self.path.read_bytes(), raw)
        self.path.write_bytes(self.original)
        self.assertEqual(self.run_policy("verify", profile="missing").returncode, 2)

    def test_before_after_and_rollback_runtime_gate(self):
        self.assertEqual(self.evidence("baseline", 0)["verdict"], "BASELINE_CONFIRMED")
        invalid = self.evidence("strict", 1)
        self.assertEqual(invalid["verdict"], "NOT_VALIDATED")
        self.assertEqual(self.run_policy("apply").returncode, 0)
        strict = self.evidence("strict", 0)
        rows = {r["check"]: r for r in strict["checks"]}
        self.assertEqual(strict["verdict"], "LOCAL_POLICY_VALIDATED")
        self.assertEqual(rows["hybrid_only_peer"]["negotiated"], "X25519MLKEM768")
        self.assertEqual(rows["classical_only_peer"]["result"], "rejected")
        self.assertEqual(rows["tls_1_2_peer"]["result"], "rejected")
        self.assertEqual(rows["wrong_hostname"]["verify_code"], 62)
        self.path.write_bytes(self.original)
        self.assertEqual(self.evidence("strict", 1)["verdict"], "NOT_VALIDATED")

    def test_transition_permits_only_intended_fallback_and_fails_strict_gate(self):
        self.assertEqual(self.run_policy("apply", "transition").returncode, 0)
        transition = self.evidence("transition", 0)
        rows = {r["check"]: r for r in transition["checks"]}
        self.assertEqual(rows["mixed_peer"]["negotiated"], "X25519MLKEM768")
        self.assertEqual(rows["classical_only_peer"]["negotiated"].casefold(), "x25519")
        self.assertEqual(self.evidence("strict", 1)["verdict"], "NOT_VALIDATED")

    def test_transition_does_not_accept_classical_share_from_hybrid_capable_peer(self):
        self.path.write_bytes(self.original.replace(b"Groups = X25519", b"Groups = X25519MLKEM768:X25519"))
        evidence = self.evidence("transition", 1)
        reversed_peer = next(r for r in evidence["checks"] if r["check"] == "mixed_classical_first")
        self.assertEqual(reversed_peer["negotiated"].casefold(), "x25519")
        self.assertFalse(reversed_peer["pass"])

    def test_verifier_checks_loaded_minimum_protocol(self):
        self.path.write_bytes(self.original.replace(b"TLSv1.3", b"TLSv1.2")
                              .replace(b"Groups = X25519", b"Groups = X25519MLKEM768/X25519"))
        evidence = self.evidence("transition", 1)
        floor = next(r for r in evidence["checks"] if r["check"] == "tls_1_2_peer")
        self.assertEqual(floor["tls"], "TLSv1.2")
        self.assertFalse(floor["pass"])


if __name__ == "__main__":
    unittest.main()
