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

    def test_summary(self):
        raw = b"Test run summary: Passed!\n  total: 3\n  succeeded: 3\n  failed: 0\n  skipped: 0\n"
        self.assertEqual(profile.mtp_counts(raw)["passed"], 3)
        for bad in [raw + raw, raw.replace(b"total: 3", b"total: 2"), b"no tests",
                    raw.replace(b"Passed!", b"Failed!"), raw.replace(b"skipped:", b"absent:")]:
            self.assertIsNone(profile.mtp_counts(bad))

    def test_monorepo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "global.json").write_text("{}")
            (src / "Example.slnx").touch()
            (src / "obj").mkdir()
            (src / "obj/Ignored.csproj").touch()
            for i in range(98):
                (src / f"UnitTests{i}.csproj").write_text("<IsTestProject>true</IsTestProject>")
            with patch.object(subprocess, "check_output", side_effect=AssertionError):
                plan = profile.discover(root)
            self.assertEqual(len(plan["dotnet"]), 98)
            self.assertEqual(len(plan["inventory"]["context"]), 2)
            def run(check, cwd, block, inspect):
                return {"status": "BLOCKED"}
            with patch.object(profile, "ipc_available", return_value=False):
                self.assertEqual(len(profile.prepare(root, plan, [], run)[2]), 98)
            (src / "New.csproj").touch()
            with self.assertRaises(ValueError):
                profile.prepare(root, plan, [], run)

    def test_ambiguous_projects_are_visible_without_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "UnitTests.csproj").write_text(
                '<IsTestProject>true</IsTestProject><PackageReference Include="Testcontainers.Redis"/>')
            (root / "Unknown.fsproj").write_text("<Project/>")
            plan = profile.discover(root)
            self.assertEqual(plan["inventory"]["dependencyHints"]["UnitTests.csproj"],
                             ["Redis", "Testcontainers"])
            def blocked(check, cwd, reason, inspect, **kwargs):
                self.assertEqual(check["argv"], [])
                self.assertEqual(reason, "profile-unconfirmed")
                return {"status": "BLOCKED"}
            with patch.object(profile, "ipc_available", return_value=False):
                _, rows, info = profile.prepare(root, plan, ["unit", "restore"], blocked)
            self.assertEqual(len(rows), 2)
            self.assertFalse(any(item["executed"] for item in info))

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
        for name, runner, console in [("xunit", "VSTest", False),
                                      ("mstest", "Microsoft.Testing.Platform", False),
                                      ("mstest", "Microsoft.Testing.Platform", True)]:
            with self.subTest(runner=runner, console=console), tempfile.TemporaryDirectory() as tmp:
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
                if console:
                    (root / "Demo.csproj").write_text(
                        '<Project Sdk="MSTest.Sdk/4.0.1"><PropertyGroup>'
                        '<TargetFramework>net' + os.environ["TEST_SDK"].split(".")[0] + '.0</TargetFramework>'
                        '<ImplicitUsings>enable</ImplicitUsings>'
                        '<TestingExtensionsProfile>None</TestingExtensionsProfile>'
                        '</PropertyGroup></Project>')
                    (root / "GlobalUsings.cs").write_text("global using Microsoft.VisualStudio.TestTools.UnitTesting;")
                (root / ".gitignore").write_text("bin/\nobj/\nTestResults/\n")
                for cmd in [["init", "-q"], ["add", "."], ["-c", "user.name=Test",
                            "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"]]:
                    subprocess.run(["git", *cmd], cwd=root, check=True)
                plan, report = folder / "plan.json", folder / "result.json"
                discovered = profile.discover(root)
                self.assertEqual(len(discovered["dotnet"]), 1)
                discovered["dotnet"][0]["profile"] = "unit"
                discovered["configuration"] = "Release"
                plan.write_text(json.dumps(discovered))
                result = subprocess.run([sys.executable, "-I", str(SCRIPTS / "dotnet_profile.py"),
                                         "--root", str(root), "--approved", "--plan", str(plan),
                                         "--report", str(report), "--ready", "unit", "--ready", "restore"])
                data = json.loads(report.read_bytes())
                self.assertEqual(result.returncode, 0, data)
                if console:
                    self.assertFalse(profile.supports_trx(root / "obj/project.assets.json"))
                    self.assertEqual(data["checks"][-1]["kind"], "summary")
                self.assertEqual(data["diagnostics"][0]["runner"], runner)
                self.assertEqual(data["diagnostics"][0]["sdk"], os.environ["TEST_SDK"])
                self.assertGreater(data["checks"][-1]["tests"]["passed"], 0)
