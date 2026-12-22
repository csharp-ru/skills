"""Approved .NET checks. No sandbox creation, service startup or feed selection."""
import importlib.util
import json
import sys
import os
import re
import socket
import tempfile
from pathlib import Path

PROPERTIES = ("TargetFramework,TargetFrameworks,ProjectAssetsFile,NuGetAudit,NuGetAuditMode,"
              "NuGetAuditLevel,IsTestingPlatformApplication,TestingPlatformDotnetTestSupport")
AUDIT = "RestoreProjectsAuditedCount,RestoreProjectCount,RestoreSkippedCount"
PROFILES = {"unit", "integration", "api"}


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
            name = json.loads(config.read_text(encoding="utf-8-sig")).get("test", {}).get("runner", "VSTest")
            if name not in ("VSTest", "Microsoft.Testing.Platform"):
                raise ValueError("unknown runner")
            return name
    return "VSTest"


def supports_trx(assets):
    try:
        libraries = json.loads(assets.read_bytes())["libraries"]
        return any(k.lower().startswith("microsoft.testing.extensions.trxreport/") for k in libraries)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def test_args(project, mode, framework):
    args = ["dotnet", "test"]
    args += ["--project", project] if mode == "Microsoft.Testing.Platform" else [project]
    args += ["--no-restore", "--results-directory", "{results}"]
    if framework:
        args += ["--framework", framework]
    if mode == "Microsoft.Testing.Platform":
        return args + ["--report-trx"]
    if mode == "bridge":
        return args + ["--", "--report-trx"]
    return args + ["--logger", "trx"]


def properties(data):
    # SDK diagnostics can precede the final MSBuild JSON document.
    start = re.search(rb"(?m)^\{", data)
    if not start:
        raise ValueError("Missing MSBuild response")
    return json.loads(data[start.start():])["Properties"]


def audit_reason(data, code):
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
        audited, total, skipped = (int(props[k]) for k in AUDIT.split(","))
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
    if set(plan) != {"dotnet"} or not isinstance(projects, list) or not 1 <= len(projects) <= 16:
        raise ValueError("invalid project list")
    specs = []
    for item in projects:
        if not isinstance(item, dict) or set(item) != {"project", "profile"} or item["profile"] not in PROFILES:
            raise ValueError("invalid profile")
        if not isinstance(item["project"], str) or Path(item["project"]).is_absolute():
            raise ValueError("relative project required")
        path = (root / item["project"]).resolve()
        if not path.is_relative_to(root) or path.suffix != ".csproj":
            raise ValueError("invalid project")
        specs.append((path, item["profile"]))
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
            checks.append(check)
            row = run(check, cwd, block, inspect)
            results.append(row)
            return row["status"] == "PASS"

        def sdk(data, code):
            version = data.decode(errors="replace").strip()
            if code or not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", version):
                return "sdk-unavailable"
            info["sdk"] = version
            return "completed"

        missing = None if path.is_file() else "missing-project"
        valid = step("sdk", ["dotnet", "--version"], missing, sdk)
        base = ["dotnet", "msbuild", "./" + path.name, "-verbosity:quiet"]
        audit = base + ["-t:Restore", "-p:RestoreForce=true", "-getProperty:" + AUDIT,
                        "-warnAsError:NU1900;NU1903;NU1904;NU1905"]
        blocked = None if valid else "sdk-unavailable"
        step("audit", audit, blocked or (None if "restore" in ready else "restore-not-approved"),
             audit_reason)
        props = {}

        def evaluate(data, code):
            if code:
                return "evaluation-unavailable"
            try:
                props.update(properties(data))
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
        elif info["runner"] in ("bridge", "Microsoft.Testing.Platform") and not supports_trx(
                cwd / props["ProjectAssetsFile"]):
            reason = "mtp-trx-unconfirmed"
        elif info["runner"] == "Microsoft.Testing.Platform" and ipc is False:
            reason = "ipc-unavailable"
        for index, framework in enumerate(info["frameworks"] or [None], 1):
            step(f"tests-{index}", test_args("./" + path.name, info["runner"], framework),
                 reason, kind="trx")
    return checks, results, diagnostics

def main():
    # Resolve from the trusted installation, never a project plan or current directory.
    default = Path(__file__).resolve().parents[2] / "execution-harness/scripts/harness.py"
    source = Path(os.environ.get("EXECUTION_HARNESS", str(default)))
    if not source.is_absolute() or not source.is_file():
        raise SystemExit("Install execution-harness or set EXECUTION_HARNESS to its trusted absolute path")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("execution_harness", source)
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    if not hasattr(harness, "profile_report"):
        raise SystemExit("Update execution-harness to a version with profile support")
    return harness.main(prepare, sorted(PROFILES | {"restore"}))


if __name__ == "__main__":
    raise SystemExit(main())
