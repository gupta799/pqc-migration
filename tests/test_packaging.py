"""Archive and manifest tests for both plugin hosts."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / ".agents"


class PluginPackaging(unittest.TestCase):
    def test_both_marketplaces_resolve_to_the_canonical_skill(self):
        claude = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
        codex = json.loads((ROOT / ".agents/plugins/marketplace.json").read_text())
        self.assertEqual(claude["name"], codex["name"])
        self.assertEqual((ROOT / claude["plugins"][0]["source"]).resolve(), PACKAGE)
        self.assertEqual((ROOT / codex["plugins"][0]["source"]["path"]).resolve(), PACKAGE)
        manifests = [json.loads((PACKAGE / path).read_text()) for path in (
            "plugin.json", ".claude-plugin/plugin.json", ".codex-plugin/plugin.json")]
        self.assertEqual({m["name"] for m in manifests}, {"pqc-migration"})
        self.assertEqual(len({m["version"] for m in manifests}), 1)
        self.assertTrue((PACKAGE / "skills/migrate-post-quantum/SKILL.md").is_file())

    def test_upload_zip_runs_inventory_after_extraction(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            dest = work / "package.zip"
            build = [sys.executable, str(ROOT / "tools/build_plugin.py"), "--output", str(dest)]
            subprocess.run(build, capture_output=True, check=True)
            original = dest.read_bytes()
            subprocess.run(build, capture_output=True, check=True)
            self.assertEqual(original, dest.read_bytes())
            with ZipFile(dest) as archive:
                self.assertIsNone(archive.testzip())
                self.assertIn(".claude-plugin/plugin.json", archive.namelist())
                icon = json.loads(archive.read(".claude-plugin/plugin.json"))["icon"].removeprefix("./")
                self.assertEqual(icon, ".claude-plugin/icon.png")
                self.assertEqual(archive.read(icon), archive.read("assets/icon.png"))
                self.assertNotIn("plugins/marketplace.json", archive.namelist())
                self.assertFalse(any("__pycache__" in f for f in archive.namelist()))
                archive.extractall(work / "extracted")
            script = work / "extracted/skills/migrate-post-quantum/scripts/inventory.py"
            result = subprocess.run([sys.executable, str(script), str(ROOT / "examples")],
                                    capture_output=True, text=True, check=True)
            self.assertIn("transport_group", {row["rule"] for row in json.loads(result.stdout)["findings"]})
