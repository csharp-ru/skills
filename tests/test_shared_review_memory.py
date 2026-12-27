"""Contract smoke test against the trusted pinned shared memory, without models."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = os.environ.get("REVIEW_MEMORY_SCRIPTS")
RECORD = {"cue": "scope", "lesson": "Check the selected scope", "evidence": "Confirmed synthetic observation"}


@unittest.skipUnless(SCRIPTS, "optional pinned shared review-memory checkout")
class SharedMemoryTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.home = self.root / "home"
        self.defaults = self.home / ".review-memory"
        self.defaults.mkdir(parents=True, mode=0o700)
        self.projects = {}
        for name in ("angular", "csharp", "disabled"):
            project = self.root / name
            project.mkdir()
            subprocess.run(["git", "init", "-q", str(project)], check=True,
                           capture_output=True, timeout=15)
            self.projects[name] = project
        # A synthetic previously consented configuration. The CLI must never run.
        # No model or Harness² installation is needed for memory and status.
        self.cli_marker = self.root / "provider-called"
        cli = self.root / "fake-provider"
        cli.write_text(f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(self.cli_marker)!r}).touch()\n")
        cli.chmod(0o700)
        self.config = self.defaults / "defaults.json"
        self.config.write_text(json.dumps({
            "state": "enabled", "provider": "custom", "model": "synthetic-only",
            "rounds": 1, "python": str(self.root / "missing-venv" / "bin" / "python"),
            "cli": str(cli), "daily_limit": 48,
        }))
        self.config.chmod(0o600)
        self.env = dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home),
                        PYTHONDONTWRITEBYTECODE="1")

    def cli(self, project, script, *args, data=None, code=0):
        result = subprocess.run(
            [sys.executable, "-I", str(Path(SCRIPTS) / script), *args],
            cwd=self.projects[project], env=self.env, input=json.dumps(data),
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_same_global_setting_separate_project_lessons_and_local_off(self):
        for project in ("angular", "csharp"):
            status, = self.cli(project, "learn.py", "status")
            self.assertTrue(status["automatic"])
            self.assertEqual(status["model"], "synthetic-only")
            self.assertEqual(status["daily_remaining"], 48)
            recall, = self.cli(project, "memory.py", "--read-only", "recall", project)
            self.assertEqual(recall, {"enabled": True, "lessons": []})
        self.assertEqual(list(self.defaults.iterdir()), [self.config])

        for project in ("angular", "csharp"):
            self.cli(project, "memory.py", "recall", project)
            self.cli(project, "learn.py", "off")
            candidate, = self.cli(project, "memory.py", "propose", project, data=RECORD)
            self.assertEqual(candidate["state"], "candidate")
            topic = "port" if project == "csharp" else "role"
            result, = self.cli(project, "memory.py", "propose", project, "--confirmed-user",
                               "--topic", topic, data=RECORD)
            self.assertEqual(result["state"], "active")
            recalled, = self.cli(project, "memory.py", "--read-only", "recall", project)
            self.assertEqual(recalled["lessons"][0]["source"], "user")
            other = "csharp" if project == "angular" else "angular"
            isolated, = self.cli(project, "memory.py", "--read-only", "recall", other)
            self.assertEqual(isolated["lessons"], [])

        isolated, = self.cli("angular", "memory.py", "--read-only", "recall", "csharp")
        self.assertEqual(isolated["lessons"], [])
        status, = self.cli("csharp", "learn.py", "status", "--global")
        self.assertTrue(status["automatic"])
        self.assertEqual(status["daily_remaining"], 48)
        databases = list(self.defaults.glob("*/memory.sqlite3"))
        self.assertEqual(len(databases), 2)
        snapshot = {p: p.read_bytes() for p in databases}
        self.cli("csharp", "memory.py", "--read-only", "recall", "csharp")
        self.cli("csharp", "memory.py", "--read-only", "propose", "csharp", data=RECORD, code=2)
        self.assertEqual({p: p.read_bytes() for p in databases}, snapshot)
        self.cli("disabled", "memory.py", "disable")
        disabled, = self.cli("disabled", "memory.py", "recall", "csharp")
        self.assertFalse(disabled["enabled"])
        self.assertEqual(len(list(self.defaults.glob("*/memory.sqlite3"))), 2)
        self.cli("csharp", "learn.py", "off", "--global")
        for project in self.projects:
            disabled, = self.cli(project, "memory.py", "recall", "csharp")
            self.assertFalse(disabled["enabled"])
        self.assertFalse(self.cli_marker.exists())
