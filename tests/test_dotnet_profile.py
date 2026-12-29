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

    def test_audit_counters_require_unambiguous_msbuild_strings(self):
        for counters in ([True, True, False], [2, 2, 0], [2.9, 2.1, 0.9],
                         ["2", "2", "-0"], ["2", "2", " 0"], ["2", "2", "０"]):
            with self.subTest(counters=counters):
                data = {"Properties": dict(zip(profile.AUDIT.split(","), counters))}
                info = {}
                self.assertEqual(profile.audit_reason(json.dumps(data).encode(), 0, info), "audit-unavailable")
                self.assertNotIn("restore", info)
        data = (b'{"Properties":{"RestoreProjectsAuditedCount":"1","RestoreProjectCount":"2",'
                b'"RestoreProjectsAuditedCount":"2","RestoreSkippedCount":"0"}}')
        self.assertEqual(profile.audit_reason(data, 0), "audit-unavailable")
        valid = {"Properties": dict(zip(profile.AUDIT.split(","), ["2", "2", "0"]))}
        info = {}
        self.assertEqual(profile.audit_reason(json.dumps(valid).encode(), 0, info), "completed")
        self.assertEqual(info["restore"], {"audited": 2, "total": 2, "skipped": 0})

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

    def test_static_false_test_markers_remain_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ConditionalUnitTests.csproj").write_text(
                '<Project><PropertyGroup Condition="$(Configuration) == Debug">'
                '<IsTestProject>false</IsTestProject></PropertyGroup>'
                '<PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>')
            (root / "ImportedUnitTests.csproj").write_text(
                '<Project><PropertyGroup><IsTestProject>false</IsTestProject></PropertyGroup>'
                '<Import Project="Tests.targets"/></Project>')
            (root / "SimpleUnitTests.csproj").write_text('<IsTestProject>true</IsTestProject>')
            with patch.object(subprocess, "check_output", side_effect=AssertionError):
                plan = profile.discover(root)
            self.assertEqual(plan["inventory"]["nonTests"], [])
            self.assertEqual(plan["inventory"]["unknown"],
                             ["ConditionalUnitTests.csproj", "ImportedUnitTests.csproj"])
            self.assertEqual(plan["dotnet"], [{"project": "SimpleUnitTests.csproj", "profile": "unit"}])

    def test_evaluated_false_outer_build_does_not_exclude_multitarget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Multi.csproj").write_text('<Project/>')
            (root / "Plain.csproj").write_text('<Project/>')
            (root / "ReleaseUnitTests.csproj").write_text('<Project/>')

            def evaluate(args, **kwargs):
                props = dict(IsTestProject="false", IsTestingPlatformApplication="false",
                             EnableMSTestRunner="false", TargetFramework="net10.0", TargetFrameworks="")
                if args[2] == "./Multi.csproj":
                    props.update(TargetFramework="", TargetFrameworks="net9.0;net10.0")
                elif args[2] == "./ReleaseUnitTests.csproj":
                    props.update(IsTestProject="true")
                return json.dumps({"Properties": props}).encode()

            with patch.object(subprocess, "check_output", side_effect=evaluate) as calls:
                plan = profile.discover(root, evaluate=True)
            self.assertEqual(plan["inventory"]["unknown"], ["Multi.csproj"])
            for call in calls.call_args_list:
                self.assertIn("-p:Configuration=Release", call.args[0])
            self.assertEqual(plan["inventory"]["nonTests"], ["Plain.csproj"])
            self.assertEqual(plan["dotnet"], [{"project": "ReleaseUnitTests.csproj", "profile": "unit"}])

    def test_non_test_exclusions_are_configuration_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ReleaseUnitTests.csproj").write_text('<IsTestProject>true</IsTestProject>')
            (root / "DebugUnitTests.csproj").write_text('<Project/>')

            def evaluate(args, **kwargs):
                is_test = args[2] == "./ReleaseUnitTests.csproj"
                return json.dumps({"Properties": dict(
                    IsTestProject=str(is_test).lower(), IsTestingPlatformApplication="false",
                    EnableMSTestRunner="false", TargetFramework="net10.0", TargetFrameworks="")}).encode()

            with patch.object(subprocess, "check_output", side_effect=evaluate):
                plan = profile.discover(root, evaluate=True)
            self.assertEqual(plan["inventory"]["nonTests"], ["DebugUnitTests.csproj"])
            plan["configuration"] = "Debug"
            def run(check, cwd, block, inspect, **kwargs):
                return {"status": "BLOCKED" if block else "PASS"}
            with patch.object(profile, "ipc_available", return_value=True):
                checks, _, _ = profile.prepare(root, plan, [], run)
                self.assertIn("DebugUnitTests.csproj", [c["project"] for c in checks])
                self.assertEqual(checks[-1]["id"], "unclassified-2-classification")
                # Old plans default to the discovery configuration (Release).
                plan["inventory"].pop("nonTestsConfiguration")
                checks, _, _ = profile.prepare(root, plan, [], run)
                self.assertEqual(checks[-1]["id"], "unclassified-2-classification")
                plan["configuration"] = "Release"
                checks, _, _ = profile.prepare(root, plan, [], run)
                self.assertNotIn("DebugUnitTests.csproj", [c["project"] for c in checks])
                # Explicitly reclassified Debug exclusions can be retained.
                plan["configuration"] = "Debug"
                plan["inventory"]["nonTestsConfiguration"] = "Debug"
                checks, _, _ = profile.prepare(root, plan, [], run)
                self.assertNotIn("DebugUnitTests.csproj", [c["project"] for c in checks])

    def test_evaluated_discovery_rejects_incomplete_properties_even_with_static_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "MalformedUnitTests.csproj").write_text("<IsTestProject>true</IsTestProject>")
            (root / "MalformedPlain.csproj").write_text("<Project/>")
            (root / "HealthyUnitTests.csproj").write_text("<Project/>")
            normal = dict(IsTestProject="false", IsTestingPlatformApplication="false",
                          EnableMSTestRunner="false", TargetFramework="net10.0", TargetFrameworks="")
            for invalid in (
                {k: v for k, v in normal.items() if k != "EnableMSTestRunner"},
                dict(normal, EnableMSTestRunner=None),
                dict(normal, TargetFramework=10),
                dict(normal, TargetFrameworks=False),
            ):
                with self.subTest(invalid=invalid):
                    def evaluate(args, **kwargs):
                        props = (dict(normal, IsTestProject="true")
                                 if args[2] == "./HealthyUnitTests.csproj" else invalid)
                        return json.dumps({"Properties": props}).encode()

                    with patch.object(subprocess, "check_output", side_effect=evaluate):
                        plan = profile.discover(root, evaluate=True)
                    self.assertEqual(plan["inventory"]["nonTests"], [])
                    self.assertEqual(plan["inventory"]["unknown"],
                                     ["MalformedPlain.csproj", "MalformedUnitTests.csproj"])
                    self.assertEqual(plan["dotnet"],
                                     [{"project": "HealthyUnitTests.csproj", "profile": "unit"}])

    def test_runners(self):
        for runner, flag in [("VSTest", "--logger"), ("bridge", "--"),
                             ("Microsoft.Testing.Platform", "--project")]:
            args = profile.test_args("Demo.csproj", runner, "net10.0")
            for arg in [flag, "--no-restore", "{results}", "net10.0"]:
                self.assertIn(arg, args)
            self.assertEqual("--report-trx" in args, runner != "VSTest")

    def test_global_json_runner_comments_and_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "nested"
            nested.mkdir()
            config = root / "global.json"
            for document, expected in [
                ('{}', "VSTest"),
                ('{"test":{"runner":"vstest"}}', "VSTest"),
                ('{"test":{"runner":"microsoft.testing.platform"}}', "Microsoft.Testing.Platform"),
                ('// SDK settings\n{"sdk":{"errorMessage":"https://example.test/a/*literal*/ and \\"// quoted\\""},'
                 '/* test settings */"test":{"runner":"Microsoft.Testing.Platform"}}', "Microsoft.Testing.Platform"),
            ]:
                with self.subTest(document=document):
                    config.write_text(document)
                    self.assertEqual(profile.runner(nested), expected)
            (nested / "global.json").write_text('{}')
            self.assertEqual(profile.runner(nested), "VSTest")

    def test_global_json_runner_rejects_invalid_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "global.json"
            for document in [
                '{"test":{"runner":"VSTest","runner":"Microsoft.Testing.Platform"}}',
                '{"test":{},"test":{"runner":"VSTest"}}',
                '{"test":{"runner":"VSTest",}}',
                '{"test":{"runner":"VSTest"}}/* unterminated',
                '{"test":{"runner":"VSTest/*literal*/"}}',
                '{"test":{"runner":"unknown"}}',
                '{"sdk":{"version":1/* comment */0}}',
            ]:
                with self.subTest(document=document):
                    config.write_text(document)
                    with self.assertRaises(ValueError):
                        profile.runner(root)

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

    def test_incomplete_evaluation_blocks_only_affected_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("Incomplete.csproj", "Healthy.csproj", "assets.json"):
                (root / name).touch()
            plan = {"dotnet": [{"project": name, "profile": "unit"}
                               for name in ("Incomplete.csproj", "Healthy.csproj")]}
            valid = dict.fromkeys(profile.PROPERTIES.split(","), "")
            valid.update(TargetFramework="net10.0", ProjectAssetsFile="assets.json")
            for invalid in (
                {k: v for k, v in valid.items() if k != "ProjectAssetsFile"},
                dict(valid, ProjectAssetsFile=None),
                dict(valid, ProjectAssetsFile=[]),
                dict(valid, TargetFramework=None),
            ):
                with self.subTest(invalid=invalid):
                    blocks = {}

                    def run(check, cwd, block, inspect, **kwargs):
                        blocks[check["id"]] = block
                        if block:
                            return {"status": "BLOCKED"}
                        if check["id"].endswith("-sdk"):
                            self.assertEqual(inspect(b"10.0.100", 0), "completed")
                        elif check["id"].endswith("-properties"):
                            props = invalid if check["project"] == "Incomplete.csproj" else valid
                            decision = inspect(json.dumps({"Properties": props}).encode(), 0)
                            self.assertEqual(decision, "evaluation-unavailable" if props is invalid
                                             else "completed")
                            if decision != "completed":
                                return {"status": "BLOCKED"}
                        return {"status": "PASS"}

                    with patch.object(profile, "ipc_available", return_value=True):
                        _, _, info = profile.prepare(root, plan, ["unit"], run)
                    self.assertEqual(blocks["unit-1-build"], "evaluation-unavailable")
                    self.assertEqual(blocks["unit-1-tests-1"], "evaluation-unavailable")
                    self.assertFalse(info[0]["executed"])
                    self.assertIsNone(blocks["unit-2-build"])
                    self.assertIsNone(blocks["unit-2-tests-1"])
                    self.assertEqual(info[1]["frameworks"], ["net10.0"])

    def test_trx_is_selected_per_framework(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Example.csproj").touch()
            (root / "global.json").write_text(
                '// native MTP\n{"test": {/* runner */ "runner": "microsoft.testing.platform"}}')
            extension = "Microsoft.Testing.Extensions.TrxReport/2.0.0"
            (root / "assets.json").write_text(json.dumps({
                "libraries": {extension: {"type": "package"}},
                "targets": {"net9.0": {}, "net10.0": {extension: {"type": "package"}}},
                "project": {"frameworks": {"net9.0": {"targetAlias": "net9.0"},
                                            "net10.0": {"targetAlias": "net10.0"}}},
            }))
            props = dict.fromkeys(profile.PROPERTIES.split(","), "")
            props.update(TargetFrameworks="net9.0;net10.0", ProjectAssetsFile="assets.json")
            planned = []

            def run(check, cwd, block, inspect, **kwargs):
                if check["id"].endswith("sdk"):
                    self.assertEqual(inspect(b"10.0.100", 0), "completed")
                if check["id"].endswith("properties"):
                    self.assertEqual(inspect(json.dumps({"Properties": props}).encode(), 0), "completed")
                if "-tests-" in check["id"]:
                    self.assertIsNone(block)
                    planned.append(check)
                return {"status": "BLOCKED" if block else "PASS"}

            for setting, kinds in [("auto", ["summary", "trx"]), ("trx", ["trx", "trx"]),
                                   ("console", ["summary", "summary"])]:
                with self.subTest(setting=setting):
                    planned.clear()
                    plan = {"dotnet": [{"project": "Example.csproj", "profile": "unit"}],
                            "evidence": setting}
                    with patch.object(profile, "ipc_available", return_value=True):
                        _, _, diagnostics = profile.prepare(root, plan, ["unit"], run)
                    self.assertEqual(diagnostics[0]["evidence"], "mixed" if setting == "auto" else kinds[0])
                    self.assertEqual([x["kind"] for x in planned], kinds)
                    self.assertEqual(["--report-trx" in x["argv"] for x in planned],
                                     [kind == "trx" for kind in kinds])
                    self.assertEqual([x["argv"][x["argv"].index("--framework") + 1] for x in planned],
                                     ["net9.0", "net10.0"])

    def test_trx_target_alias_and_runtime_graphs(self):
        with tempfile.TemporaryDirectory() as tmp:
            assets = Path(tmp) / "project.assets.json"
            extension = "Microsoft.Testing.Extensions.TrxReport/2.0.0"
            graph = {extension: {"type": "package"}}
            target = "net10.0-windows7.0"
            alias = "net10.0-windows"
            data = {"libraries": graph, "targets": {target: graph},
                    "project": {"frameworks": {target: {"targetAlias": alias}}}}
            assets.write_text(json.dumps(data))
            self.assertTrue(profile.supports_trx(assets, alias))
            self.assertFalse(profile.supports_trx(assets, "net9.0"))
            data["targets"][target + "/win-x64"] = {}
            assets.write_text(json.dumps(data))
            self.assertFalse(profile.supports_trx(assets, alias))
            data["targets"][target + "/win-x64"] = graph
            assets.write_text(json.dumps(data))
            self.assertTrue(profile.supports_trx(assets, alias))
            assets.write_text(json.dumps({"libraries": graph}))
            self.assertFalse(profile.supports_trx(assets, alias))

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
                    framework = data["diagnostics"][0]["frameworks"][0]
                    self.assertFalse(profile.supports_trx(root / "obj/project.assets.json", framework))
                    self.assertEqual(data["checks"][-1]["kind"], "summary")
                self.assertEqual(data["diagnostics"][0]["runner"], runner)
                self.assertEqual(data["diagnostics"][0]["sdk"], os.environ["TEST_SDK"])
                self.assertGreater(data["checks"][-1]["tests"]["passed"], 0)
