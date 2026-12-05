"""Live integration tests for the optional PQC graph enricher."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / ".agents/skills/migrate-post-quantum/scripts/vvah_pqc.py")
SOURCE = """def sign_receipt(receipt):
    algorithm = "RS256"
    return receipt, algorithm

def bill_customer(receipt):
    return sign_receipt(receipt)
"""


@unittest.skipUnless(importlib.util.find_spec("vvaharness"), "VVAH is optional")
class PqcEnricherTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        (self.repo / "payments.py").write_text(SOURCE)
        (self.repo / "service.cnf").write_text("Groups = X25519\n")
        (self.repo / "signing.key").write_text("metadata-only; material must stay out of output")

    def run_plugin(self, *args):
        proc = subprocess.run([sys.executable, str(SCRIPT), ".", *args], cwd=self.repo,
                              text=True, capture_output=True, timeout=180)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("material must stay out", proc.stdout)
        return json.loads(proc.stdout)

    def test_persisted_native_finding_and_graph_caller(self):
        result = self.run_plugin("--file", "payments.py", "--line", "2", "--trace")
        self.assertFalse(result["truncated"])
        self.assertEqual(result["published_candidates"], 1)
        finding, = result["findings"]
        self.assertEqual(finding["plugin"], "pqc-migration")
        self.assertEqual(finding["plugin_version"], result["plugin_version"])
        self.assertEqual(finding["ownership"], "mapped")
        self.assertEqual(finding["rule"], "signature_or_key")
        self.assertEqual(finding["owner"], {"symbol": "sign_receipt", "file": "payments.py", "line": 1})
        path, = finding["caller_paths"]
        self.assertEqual([(n["symbol"], n["line"]) for n in path],
                         [("bill_customer", 5), ("sign_receipt", 1)])
        self.assertEqual(sorted(p.name for p in self.repo.iterdir()),
                         ["payments.py", "service.cnf", "signing.key"])

    def test_configuration_and_key_metadata_have_no_callable(self):
        report = self.run_plugin()
        self.assertFalse(report["truncated"])
        self.assertEqual(report["published_candidates"], report["inventory_candidates"])
        key = next(r for r in report["findings"] if r["path"] == "signing.key")
        self.assertIsNone(key["line"])
        self.assertEqual(key["status"], "metadata_only")
        self.assertEqual(key["ownership"], "no_enclosing_callable")
        self.assertNotIn("owner", key)
        config = next(r for r in report["findings"] if r["path"] == "service.cnf")
        self.assertEqual(config["rule"], "transport_group")
        self.assertEqual(config["ownership"], "no_enclosing_callable")

    def test_candidate_limit_is_explicit(self):
        report = self.run_plugin("--max-findings", "1")
        self.assertGreater(report["selected_candidates"], 1)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["published_candidates"], 1)

    def test_empty_selection_round_trips(self):
        report = self.run_plugin("--file", "payments.py", "--line", "3", "--trace")
        self.assertEqual(report["selected_candidates"], 0)
        self.assertEqual(report["findings"], [])
        self.assertFalse(report["truncated"])


if __name__ == "__main__":
    unittest.main()
