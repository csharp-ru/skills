"""Approved .NET checks. No sandbox creation, service startup or feed selection."""
import argparse
import importlib.util
import subprocess
import json
import sys
import os
import re
import socket
import tempfile
from pathlib import Path

PROPERTIES = ("RestoreUseStaticGraphEvaluation,TargetFramework,TargetFrameworks,ProjectAssetsFile,NuGetAudit,NuGetAuditMode,"
              "NuGetAuditLevel,IsTestingPlatformApplication,TestingPlatformDotnetTestSupport")
DISCOVERY_PROPERTIES = "IsTestProject,IsTestingPlatformApplication,EnableMSTestRunner,TargetFramework,TargetFrameworks"
AUDIT = "RestoreProjectsAuditedCount,RestoreProjectCount,RestoreSkippedCount"
PROFILES = {"unit", "integration", "api"}


def mtp_counts(data):
    """Parse one English MTP footer, never individual test progress messages."""
    text = re.sub(rb"\x1b\[[0-9;]*m", b"", data).decode("utf-8", errors="replace")
    headers = list(re.finditer(r"(?im)^\s*Test run summary:\s*(Passed|Failed|Succeeded)\b[^\n]*", text))
    if len(headers) != 1:
        return None
    header = headers[0]
    values = {}
    for line in text[header.end():].splitlines():
        match = re.fullmatch(r"\s*(total|passed|succeeded|failed|skipped)\s*:\s*([0-9]+)\s*", line, re.I)
        if match:
            name = match[1].lower().replace("succeeded", "passed")
            if name in values or len(match[2]) > 12:
                return None
            values[name] = int(match[2])
    if set(values) != {"total", "failed", "passed", "skipped"}:
        return None
    if values["total"] != values["failed"] + values["passed"] + values["skipped"]:
        return None
    if (header[1].lower() == "failed") != bool(values["failed"]):
        return None
    return values


def project_files(root):
    for directory, dirs, files in os.walk(root, onerror=raise_error):
        folder = Path(directory)
        dirs[:] = sorted(d for d in dirs if d not in {".git", "obj", "bin", "node_modules", ".vs"}
                         and not (folder / d).is_symlink())
        for name in sorted(files):
            path = folder / name
            if not path.is_symlink():
                yield path


def raise_error(error):
    raise error


def discover(root, evaluate=False):
    """Keep ambiguous projects visible. Never execute MSBuild in static mode."""
    projects, unknown, non_tests, context = [], [], [], []
    hints = {}
    for path in project_files(root):
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() not in {".csproj", ".fsproj", ".vbproj"}:
            if (path.suffix.lower() in {".sln", ".slnx"} or path.name.lower() in {
                    "global.json", "directory.build.props", "directory.build.targets", "nuget.config",
                    ".gitlab-ci.yml", "azure-pipelines.yml", "docker-compose.yml", "compose.yaml"}
                    or rel.startswith(".github/workflows/")):
                context.append(rel)
            continue
        xml = re.sub(r"<!--.*?-->", "", path.read_text(encoding="utf-8-sig", errors="replace"), flags=re.S)
        dependencies = sorted({name for name in ("Testcontainers", "Kafka", "Npgsql", "Redis",
                                "WireMock", "Keycloak", "SqlServer", "RabbitMQ", "MongoDB")
                               if re.search(r"(?i)PackageReference[^>]*" + name, xml)})
        if dependencies:
            hints[rel] = dependencies
        markers = {value.lower() for value in re.findall(
            r"<IsTestProject(?:\s[^>]*)?>\s*(true|false)\s*</IsTestProject>", xml, re.I)}
        test = bool(re.search(r'Microsoft\.NET\.Test\.Sdk|MSTest\.Sdk|Microsoft\.Testing\.Platform|'
                              r'<(?:IsTestingPlatformApplication|EnableMSTestRunner)>\s*true|'
                              r'Include\s*=\s*["\x27](?:xunit(?:\.v3)?|MSTest|NUnit)["\x27]', xml, re.I))
        if markers:
            test = markers == {"true"}
        if evaluate:
            try:
                raw = subprocess.check_output(
                    ["dotnet", "msbuild", "./" + path.name, "-verbosity:quiet",
                     "-p:Configuration=Release",
                     "-getProperty:" + DISCOVERY_PROPERTIES],
                    cwd=path.parent, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
                props = properties(raw, DISCOVERY_PROPERTIES)
                test = test or any(props[key].lower() == "true" for key in (
                    "IsTestProject", "IsTestingPlatformApplication", "EnableMSTestRunner"))
                # The outer build may not apply target-specific test properties.
                if (not test and props["IsTestProject"].lower() == "false"
                        and props["TargetFramework"] and not props["TargetFrameworks"]):
                    non_tests.append(rel)
                    continue
            except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
                unknown.append(rel)
                continue
        if not test:
            unknown.append(rel)
            continue
        name = path.stem.lower()
        group = ("api" if "api" in name else "integration" if re.search("integration|e2e|functional", name)
                 else "unit" if "unit" in name else "unclassified")
        if dependencies and group == "unit":
            group = "unclassified"
        projects.append({"project": rel, "profile": group})
    return {"dotnet": projects, "configuration": "Release", "evidence": "auto",
            "inventory": {"unknown": unknown, "nonTests": non_tests, "nonTestsConfiguration": "Release",
                                             "context": context, "dependencyHints": hints}}


def create_plan():
    parser = argparse.ArgumentParser(description="Discover projects without executing tests")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--discover", required=True, type=Path)
    parser.add_argument("--evaluate", action="store_true")
    parser.add_argument("--approved", action="store_true")
    args = parser.parse_args()
    if args.evaluate and not args.approved:
        parser.error("MSBuild evaluation requires --approved")
    os.umask(0o077)
    root = Path(subprocess.check_output(["git", "-C", str(args.root), "rev-parse", "--show-toplevel"],
                                        text=True).strip()).resolve()
    if args.discover.resolve().is_relative_to(root):
        parser.error("save the plan outside the checkout")
    plan = discover(root, args.evaluate)
    with args.discover.open("x", encoding="utf-8") as output:
        json.dump(plan, output, indent=2)
    print(f"Candidates: {len(plan['dotnet'])}, unresolved: {len(plan['inventory']['unknown'])}")
    return 0 if plan["dotnet"] else 1


def ipc_available():
    if os.name == "nt":
        return None  # Unix sockets do not model Windows named pipes.
    try:
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(Path(tmp) / "probe"))
        return True
    except OSError:
        return False


def runner(directory):
    for parent in (directory, *directory.parents):
        config = parent / "global.json"
        if config.is_file():
            # Match the SDK's comment handling without altering JSON string literals.
            source = re.sub(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*.*?\*/',
                            lambda match: match[0] if match[0].startswith('"') else " ",
                            config.read_text(encoding="utf-8-sig"), flags=re.S)
            name = json.loads(source, object_pairs_hook=unique_fields).get("test", {}).get("runner", "VSTest")
            for known in ("VSTest", "Microsoft.Testing.Platform"):
                if isinstance(name, str) and name.isascii() and name.lower() == known.lower():
                    return known
            raise ValueError("unknown runner")
    return "VSTest"


def supports_trx(assets, framework):
    """Use the restored target graph, not the union of libraries for all TFMs."""
    try:
        lock = json.loads(assets.read_bytes())
        targets = lock["targets"]
        if not framework or not isinstance(targets, dict):
            return False
        # NuGet may normalize a target alias (e.g. net10.0-windows).
        frameworks = lock.get("project", {}).get("frameworks", {})
        aliases = {key for key, value in frameworks.items()
                   if value.get("targetAlias") == framework}
        if len(aliases) > 1:
            return False
        target = next(iter(aliases), framework)
        graphs = [graph for key, graph in targets.items()
                  if key.split("/", 1)[0] == target]
        # If both framework-only and RID-specific graphs exist, do not assume
        # the extension will be available from whichever graph the build uses.
        return bool(graphs) and all(isinstance(graph, dict) and any(
            name.lower().startswith("microsoft.testing.extensions.trxreport/")
            and isinstance(value, dict) and value.get("type") == "package"
            for name, value in graph.items()) for graph in graphs)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def test_args(project, mode, framework, trx=True):
    args = ["dotnet", "test"]
    args += ["--project", project] if mode == "Microsoft.Testing.Platform" else [project]
    args += ["--no-restore", "--results-directory", "{results}"]
    if framework:
        args += ["--framework", framework]
    if not trx:
        return args
    if mode == "Microsoft.Testing.Platform":
        return args + ["--report-trx"]
    if mode == "bridge":
        return args + ["--", "--report-trx"]
    return args + ["--logger", "trx"]


def properties(data, required=None):
    # SDK diagnostics can precede the final MSBuild JSON document.
    start = re.search(rb"(?m)^\{", data)
    if not start:
        raise ValueError("Missing MSBuild response")
    props = json.loads(data[start.start():], object_pairs_hook=unique_fields)["Properties"]
    # Check every requested field before any truthy test marker can short-circuit evaluation.
    if required and (not isinstance(props, dict) or not all(
            isinstance(props.get(key), str) for key in required.split(","))):
        raise ValueError("Incomplete or non-string MSBuild property response")
    return props


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return result


def audit_reason(data, code, info=None):
    if classify(data, code) != "completed":
        return classify(data, code)
    if re.search(rb"\bNU190[34]\b", data):
        return "policy-failure"
    if re.search(rb"\bNU(?:190[05]|130[01])\b", data):
        return "audit-unavailable"
    if code:
        return "restore-error"
    try:
        props = properties(data)
        counts = [props[k] for k in AUDIT.split(",")]
        # Multi-property MSBuild output contains string values. Coercion can
        # turn booleans or fractional JSON numbers into successful counters.
        if not all(isinstance(value, str) and re.fullmatch(r"[0-9]+", value) for value in counts):
            return "audit-unavailable"
        audited, total, skipped = map(int, counts)
        if info is not None:
            info["restore"] = dict(audited=audited, total=total, skipped=skipped)
        if audited == total > 0 and skipped == 0:
            return "completed"
    except (ValueError, KeyError, TypeError):
        pass
    return "audit-unavailable"


def classify(data, code):
    if code and (b"NamedPipeServerStream" in data or b"System.Net.Sockets.SocketException" in data):
        if b"Permission denied" in data or b"Operation not permitted" in data:
            return "ipc-denied"
    if code and b"UnauthorizedAccessException" in data:
        return "filesystem-denied"
    return "completed"


def prepare(root, plan, ready, run):
    """Evaluate each project from its own SDK context. Never infer authorization."""
    if not isinstance(plan, dict) or "dotnet" not in plan:
        raise ValueError("expected dotnet plan")
    projects = plan["dotnet"]
    if (set(plan) - {"dotnet", "inventory", "configuration", "evidence"}
            or not isinstance(projects, list) or not projects):
        raise ValueError("invalid project list")
    configuration = plan.get("configuration", "Debug")
    evidence = plan.get("evidence", "auto")
    if configuration not in ("Debug", "Release") or evidence not in ("auto", "console", "trx"):
        raise ValueError("invalid options")
    specs = []
    for item in projects:
        if (not isinstance(item, dict) or set(item) != {"project", "profile"}
                or item["profile"] not in PROFILES | {"unclassified"}):
            raise ValueError("invalid profile")
        if not isinstance(item["project"], str) or Path(item["project"]).is_absolute():
            raise ValueError("relative project required")
        path = (root / item["project"]).resolve()
        if not path.is_relative_to(root) or path.suffix.lower() not in {".csproj", ".vbproj", ".fsproj"}:
            raise ValueError("invalid project")
        specs.append((path, item["profile"]))
    if "inventory" in plan:
        inventory = plan["inventory"]
        if not isinstance(inventory, dict) or not all(
                isinstance(inventory.get(key), list) and all(isinstance(p, str) for p in inventory[key])
                for key in ("nonTests", "unknown")):
            raise ValueError("invalid inventory")
        listed = [item["project"] for item in projects] + inventory["nonTests"] + inventory["unknown"]
        current = [p.relative_to(root).as_posix() for p in project_files(root)
                   if p.suffix.lower() in {".csproj", ".vbproj", ".fsproj"}]
        if sorted(listed) != sorted(current):
            raise ValueError("inventory changed")
        excluded_configuration = inventory.get("nonTestsConfiguration", "Release")
        if excluded_configuration not in ("Debug", "Release"):
            raise ValueError("invalid non-test classification configuration")
        unresolved = inventory["unknown"]
        if excluded_configuration != configuration:
            unresolved = unresolved + inventory["nonTests"]
        specs.extend((root / rel, "unclassified") for rel in unresolved)
    checks, results, diagnostics = [], [], []
    ipc = ipc_available()
    for i, (path, profile) in enumerate(specs, 1):
        cwd = path.parent
        label = f"{profile}-{i}"
        info = {"profile": profile, "ipc": ipc, "sdk": None, "runner": None,
                "frameworks": [], "audit": "unknown", "mode": "unknown", "level": "unknown"}
        diagnostics.append(info)

        def step(name, args, block=None, inspect=classify, kind="exit"):
            check = dict(id=label + "-" + name, kind=kind, argv=args, timeout=600)
            check["cwd"] = str(cwd.relative_to(root))
            check["project"] = path.name
            check["group"] = (profile if name.startswith("tests-") or name == "classification" else
                              "dependencies" if name == "audit" else
                              "build" if name == "build" else "environment")
            checks.append(check)
            row = (run(check, cwd, block, inspect, parse_counts=mtp_counts)
                   if kind == "summary" else run(check, cwd, block, inspect))
            results.append(row)
            return row["status"] == "PASS"

        def sdk(data, code):
            version = data.decode(errors="replace").strip()
            if code or not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", version):
                return "sdk-unavailable"
            info["sdk"] = version
            return "completed"

        missing = None if path.is_file() else "missing-project"
        if profile == "unclassified":
            step("classification", [], "profile-unconfirmed", kind="summary")
            info["executed"] = False
            continue
        valid = step("sdk", ["dotnet", "--version"], missing, sdk)
        base = ["dotnet", "msbuild", "./" + path.name, "-verbosity:quiet", "-p:Configuration=" + configuration]
        audit = base + ["-t:Restore", "-p:RestoreForce=true", "-getProperty:" + AUDIT,
                        "-warnAsError:NU1900;NU1903;NU1904;NU1905"]
        blocked = None if valid else "sdk-unavailable"
        def inspect_audit(data, code):
            info["nugetCodes"] = sorted(set(x.decode() for x in re.findall(rb"\bNU(?:190[0-5]|130[01])\b", data)))
            return audit_reason(data, code, info)

        step("audit", audit, blocked or (None if "restore" in ready else "restore-not-approved"),
             inspect_audit)
        props = {}

        def evaluate(data, code):
            if code:
                return "evaluation-unavailable"
            try:
                props.update(properties(data, PROPERTIES))
                info["staticGraph"] = props.get("RestoreUseStaticGraphEvaluation", "").lower() == "true"
                mode = runner(cwd)
                if mode == "VSTest" and props["TestingPlatformDotnetTestSupport"].lower() == "true":
                    mode = "bridge"
                info["runner"] = mode
                frameworks = (props["TargetFrameworks"] or props["TargetFramework"]).split(";")
                if not all(re.fullmatch(r"net[\w.-]+", f) for f in frameworks):
                    return "evaluation-unavailable"
                if len(frameworks) > 16:
                    return "evaluation-unavailable"
                info["frameworks"] = frameworks
                for field, key, values in (
                    ("audit", "NuGetAudit", ("true", "false")),
                    ("mode", "NuGetAuditMode", ("direct", "all")),
                    ("level", "NuGetAuditLevel", ("low", "moderate", "high", "critical")),
                ):
                    value = props[key].lower()
                    if value in values:
                        info[field] = value
                return "completed"
            except (ValueError, OSError, TypeError, AttributeError, KeyError):
                return "evaluation-unavailable"

        evaluated = step("properties", base + ["-getProperty:" + PROPERTIES], blocked, evaluate)
        reason = None
        if not evaluated:
            reason = "evaluation-unavailable"
        elif profile not in ready:
            reason = "environment-unconfirmed"
        elif not (cwd / props["ProjectAssetsFile"]).is_file():
            reason = "missing-assets"
        assets = cwd / props.get("ProjectAssetsFile", "")
        native = info["runner"] in ("bridge", "Microsoft.Testing.Platform")
        evidence_kinds = []
        built = step("build", ["dotnet", "build", "./" + path.name, "--no-restore",
                               "--configuration", configuration], reason)
        if not built:
            reason = reason or "build-unavailable"
        elif info["runner"] == "Microsoft.Testing.Platform" and ipc is False:
            reason = "ipc-unavailable"
        for index, framework in enumerate(info["frameworks"] or [None], 1):
            trx = not native or evidence == "trx" or (evidence == "auto" and supports_trx(assets, framework))
            kind = "trx" if trx else "summary"
            evidence_kinds.append(kind)
            args = test_args("./" + path.name, info["runner"], framework, trx)
            args[2:2] = ["--configuration", configuration, "--no-build"]
            step(f"tests-{index}", args, reason, kind=kind)
        info["evidence"] = evidence_kinds[0] if len(set(evidence_kinds)) == 1 else "mixed"
        rows = results[-max(1, len(info["frameworks"])):]
        info["executed"] = all(r.get("tests") and r["tests"]["passed"] + r["tests"]["failed"] > 0
                               for r in rows)
    return checks, results, diagnostics

def main():
    if "--discover" in sys.argv:
        return create_plan()
    # Resolve from the trusted installation, never a project plan or current directory.
    default = Path(__file__).resolve().parents[2] / "execution-harness/scripts/harness.py"
    source = Path(os.environ.get("EXECUTION_HARNESS", str(default)))
    if not source.is_absolute() or not source.is_file():
        raise SystemExit("Install execution-harness or set EXECUTION_HARNESS to its trusted absolute path")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("execution_harness", source)
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    if getattr(harness, "PROFILE_EVIDENCE_VERSION", 0) < 2:
        raise SystemExit("Update execution-harness to a version with profile support")
    return harness.main(prepare, sorted(PROFILES | {"restore"}))


if __name__ == "__main__":
    raise SystemExit(main())
