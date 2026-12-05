"""Optional end-to-end test. Run with VVAH 1.6 and its graph dependencies installed."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SKILL = Path(__file__).resolve().parents[1] / ".agents/skills/migrate-post-quantum/scripts"
SERVICE = """from ssl import SSLContext, PROTOCOL_TLS_CLIENT


def configure_transport():
    return SSLContext(PROTOCOL_TLS_CLIENT)


def open_gateway():
    return configure_transport()


def submit_payment():
    return open_gateway()
"""


def invoke(repo, line):
    return subprocess.run([sys.executable, str(SKILL / "vvah_callers.py"), str(repo),
                           "--file", "payments.py", "--line", str(line)],
                          text=True, capture_output=True, timeout=180, cwd=repo)


@unittest.skipUnless(importlib.util.find_spec("vvaharness"), "optional VVAH SDK is unavailable")
class VvahIntegration(unittest.TestCase):
    def test_inventory_finding_to_payment_entry_point(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo / "payments.py").write_text(SERVICE)
            inv = subprocess.run([sys.executable, str(SKILL / "inventory.py"), str(repo)],
                                 text=True, capture_output=True, check=True)
            row = next(r for r in json.loads(inv.stdout)["findings"] if r["line"] == 5)
            self.assertEqual(row["rule"], "transport_policy")
            proc = invoke(repo, row["line"])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            result = json.loads(proc.stdout)
            self.assertEqual(result["status"], "mapped")
            self.assertEqual(result["callee"], {"symbol": "configure_transport", "file": "payments.py", "line": 4})
            chains = [[(n["symbol"], n["line"]) for n in path] for path in result["caller_paths"]]
            self.assertIn([("submit_payment", 12), ("open_gateway", 8), ("configure_transport", 4)], chains)
            # The graph workspace is temporary and the assessed tree stays untouched.
            self.assertEqual(sorted(os.listdir(repo)), ["payments.py"])

    def test_module_level_import_has_no_enclosing_callable(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo / "payments.py").write_text(SERVICE)
            proc = invoke(repo, 1)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["status"], "no_enclosing_callable")
