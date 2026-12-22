import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/csharp-security-audit/scripts"
spec = importlib.util.spec_from_file_location("dotnet_profile", SCRIPTS / "dotnet_profile.py")
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


class ProfileTest(unittest.TestCase):
    def test_counters_and_failures(self):
        data = {"Properties": dict(zip(profile.AUDIT.split(","), ["2", "2", "0"]))}
        self.assertEqual(profile.audit_reason(json.dumps(data).encode(), 0), "completed")
        self.assertEqual(profile.audit_reason(b"MSBuild diagnostic\n" + json.dumps(data).encode(), 0),
                         "completed")
        data["Properties"]["RestoreSkippedCount"] = "1"
        for raw in [json.dumps(data).encode(), b"{}", b"NU1905", b"NU1900"]:
            self.assertEqual(profile.audit_reason(raw, 0), "audit-unavailable")
        self.assertEqual(profile.audit_reason(b"NU1904", 1), "policy-failure")
        self.assertEqual(profile.classify(b"Permission denied NamedPipeServerStream", 1), "ipc-denied")

    def test_runners(self):
        for runner, flag in [("VSTest", "--logger"), ("bridge", "--"),
                             ("Microsoft.Testing.Platform", "--project")]:
            args = profile.test_args("Demo.csproj", runner, "net10.0")
            for arg in [flag, "--no-restore", "{results}", "net10.0"]:
                self.assertIn(arg, args)
            self.assertEqual("--report-trx" in args, runner != "VSTest")

    def test_scoped_readiness(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Example.csproj").touch()
            (root / "global.json").write_text("{}")
            (root / "assets.json").touch()
            plan = {"dotnet": [{"project": "Example.csproj", "profile": group}
                               for group in ("unit", "api", "integration")]}
            props = dict.fromkeys(profile.PROPERTIES.split(","), "")
            props.update(TargetFrameworks="net9.0;net10.0", ProjectAssetsFile="assets.json")
            blocks = {}

            def run(check, cwd, block, inspect):
                blocks[check["id"]] = block
                if check["id"].endswith("properties"):
                    self.assertEqual(inspect(json.dumps({"Properties": props}).encode(), 0), "completed")
                return {"status": "BLOCKED" if block else "PASS"}

            with patch.object(profile, "ipc_available", return_value=False):
                profile.prepare(root, plan, ["unit"], run)
            self.assertEqual(blocks["unit-1-audit"], "restore-not-approved")
            self.assertIsNone(blocks["unit-1-tests-2"])
            self.assertEqual(blocks["api-2-tests-1"], "environment-unconfirmed")
            self.assertEqual(blocks["integration-3-tests-1"], "environment-unconfirmed")

    def test_no_outside_project(self):
        with self.assertRaises(ValueError):
            profile.prepare(Path.cwd(), {"dotnet": [
                {"project": "../outside.csproj", "profile": "unit"}]}, [], None)


@unittest.skipUnless(os.getenv("RUN_DOTNET_SMOKE") == "1", "requires .NET SDK and public NuGet")
class DotnetSmoke(unittest.TestCase):
    def test_both_runners(self):
        for name, runner in [("xunit", "VSTest"), ("mstest", "Microsoft.Testing.Platform")]:
            with self.subTest(runner=runner), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                root = folder / "Demo"
                root.mkdir()
                (root / "global.json").write_text(json.dumps({
                    "sdk": {"version": os.environ["TEST_SDK"], "rollForward": "disable"},
                    "test": {"runner": runner}}))
                args = ["dotnet", "new", name, "--no-restore"]
                if name == "mstest":
                    args += ["--test-runner", runner]
                subprocess.run(args, cwd=root, check=True)
                (root / ".gitignore").write_text("bin/\nobj/\nTestResults/\n")
                for cmd in [["init", "-q"], ["add", "."], ["-c", "user.name=Test",
                            "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"]]:
                    subprocess.run(["git", *cmd], cwd=root, check=True)
                plan, report = folder / "plan.json", folder / "result.json"
                plan.write_text(json.dumps({"dotnet": [{"project": "Demo.csproj", "profile": "unit"}]}))
                result = subprocess.run([sys.executable, "-I", str(SCRIPTS / "dotnet_profile.py"),
                                         "--root", str(root), "--approved", "--plan", str(plan),
                                         "--report", str(report), "--ready", "unit", "--ready", "restore"])
                data = json.loads(report.read_bytes())
                self.assertEqual(result.returncode, 0, data)
                self.assertEqual(data["diagnostics"][0]["runner"], runner)
                self.assertEqual(data["diagnostics"][0]["sdk"], os.environ["TEST_SDK"])
                self.assertGreater(data["checks"][-1]["tests"]["passed"], 0)
