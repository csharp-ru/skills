"""Regression cases for the hosted scanner's structured quota failure."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECK = Path(__file__).resolve().parents[1] / ".github/check_skills.py"
QUOTA = (
    "Daily usage limit reached for the public version of Agent-Scan. "
    "Unlock higher limits and enterprise features by contacting us at "
    "https://evo.ai.snyk.io/#contact-us."
)


class SkillSecurityQuotaTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.skills = self.root / "skills"
        folder = self.skills / "example"
        folder.mkdir(parents=True)
        (folder / "SKILL.md").write_text("---\nname: example\n---\n", encoding="utf-8")
        self.response = self.root / "response.json"
        self.summary = self.root / "summary.md"
        self.path = {
            "path": str(self.skills),
            "client": str(self.skills),
            "server_risks": [],
            "skill_risks": [],
            "error": {
                "message": QUOTA,
                "exception": "429, message='Too Many Requests'",
                "traceback": "Example traceback",
                "category": "analysis_error",
                "is_failure": True,
            },
        }

    def run_check(self, result, raw=None):
        self.summary.unlink(missing_ok=True)
        self.response.write_text(json.dumps(result) if raw is None else raw, encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-I", str(CHECK), "--response", str(self.response)],
            cwd=self.root, env=dict(os.environ, HOME=str(self.root), GITHUB_STEP_SUMMARY=str(self.summary)),
            text=True, capture_output=True, timeout=10,
        )

    def envelope(self, path=None):
        return {"scan_path_responses": [self.path if path is None else path]}

    def clean_path(self):
        path = copy.deepcopy(self.path)
        del path["error"]
        path["skill_risks"] = [{"name": "example", "files": ["SKILL.md"], "risk_indexes": {}}]
        return path

    def test_exact_quota_is_blocked_warning_not_clean(self):
        process = self.run_check(self.envelope())
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn("BLOCKED", process.stdout)
        self.assertIn("::warning", process.stdout)
        self.assertIn("BLOCKED", self.summary.read_text())
        self.assertNotIn("Checked 1 skills", process.stdout)
        self.assertNotIn("Example traceback", process.stdout)

    def test_scanner_home_relative_path_is_supported(self):
        path = copy.deepcopy(self.path)
        path["path"] = "~/skills"
        self.assertEqual(self.run_check(self.envelope(path)).returncode, 0)
        self.assertIn("BLOCKED", self.summary.read_text())

    def test_clean_result_passes_without_quota_warning(self):
        process = self.run_check(self.envelope(self.clean_path()))
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn("Checked 1 skills (cloud scan)", process.stdout)
        self.assertNotIn("::warning", process.stdout)
        self.assertFalse(self.summary.exists())

    def test_unknown_errors_and_partial_results_are_not_downgraded(self):
        changes = [
            {"message": "Unauthorized"},
            {"exception": "401, message='Unauthorized'"},
            {"exception": None},
            {"server_output": "Unexpected output"},
            {"message": QUOTA + " A second error occurred."},
            {"category": "skill_scan_error"},
            {"is_failure": False},
            {"is_failure": 1},
        ]
        for change in changes:
            with self.subTest(change=change):
                path = copy.deepcopy(self.path)
                path["error"].update(change)
                process = self.run_check(self.envelope(path))
                self.assertNotEqual(process.returncode, 0)
                self.assertFalse(self.summary.exists())

        for key, value in [
            ("skill_risks", [{"name": "example", "risk_indexes": {"injection": {}}}]),
            ("server_risks", [{"name": "unexpected"}]),
            ("server_risks", None),
            ("path", "/unrelated/skills"),
            ("extra", {"risk": True}),
        ]:
            with self.subTest(key=key, value=value):
                path = copy.deepcopy(self.path)
                path[key] = value
                process = self.run_check(self.envelope(path))
                self.assertNotEqual(process.returncode, 0)
                self.assertFalse(self.summary.exists())

    def test_malformed_missing_mixed_or_multiple_results_fail(self):
        missing = copy.deepcopy(self.path)
        del missing["skill_risks"]
        for result in [
            {},
            self.envelope(missing),
            {"scan_path_responses": []},
            {"scan_path_responses": [self.path, self.clean_path()]},
            {"scan_path_responses": [self.path], "other": "unexpected"},
        ]:
            with self.subTest(result=result):
                process = self.run_check(result)
                self.assertNotEqual(process.returncode, 0)
                self.assertFalse(self.summary.exists())
        self.assertNotEqual(self.run_check(None, raw="{broken").returncode, 0)

    def test_real_risk_and_incomplete_coverage_fail(self):
        risky = self.clean_path()
        risky["skill_risks"][0]["risk_indexes"] = {"prompt_injection": {"score": 900}}
        process = self.run_check(self.envelope(risky))
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("Snyk reported security risks", process.stderr)
        incomplete = self.clean_path()
        incomplete["skill_risks"].clear()
        process = self.run_check(self.envelope(incomplete))
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("Incomplete skill coverage", process.stderr)

    def test_inventory_remains_blocking_even_with_quota(self):
        (self.skills / "unexpected.txt").write_text("bad inventory", encoding="utf-8")
        process = self.run_check(self.envelope())
        self.assertNotEqual(process.returncode, 0)
        self.assertFalse(self.summary.exists())
