"""Validate the public skill pack without importing or executing its contents."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), "Invalid skills directory")
    entries = list(root.rglob("*"))
    require(all(not p.is_symlink() and (p.is_file() or p.is_dir()) for p in entries),
            "Only regular files and directories are allowed")
    names = set()
    for folder in root.iterdir():
        require(folder.is_dir() and re.fullmatch("[a-z0-9-]{1,64}", folder.name),
                "Invalid skill directory")
        manifest = folder / "SKILL.md"
        require(manifest.is_file(), "Missing SKILL.md")
        names.add(folder.name)
    require(names, "Empty skill pack")
    for path in entries:
        if path.is_dir():
            continue
        require(path.suffix in {".md", ".py", ".json", ".yaml", ".yml"}
                and path.stat().st_size <= 1024 * 1024, "Unexpected file type or size")
        data = path.read_text(encoding="utf-8")
        require(not re.search(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
                              r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|AKIA[A-Z0-9]{16})\b", data),
                "Potential credential in skill pack")
    return names


# Agent Scan v0.7.4 maps HTTP 429 to this exact analysis error. Do not ignore
# the general analysis_error category (it also covers authentication and outages).
# See https://github.com/snyk/agent-scan/blob/v0.7.4/src/agent_scan/verify_api.py
QUOTA_MESSAGE = (
    "Daily usage limit reached for the public version of Agent-Scan. "
    "Unlock higher limits and enterprise features by contacting us at "
    "https://evo.ai.snyk.io/#contact-us."
)


def quota_blocked(result, root):
    if not isinstance(result, dict) or set(result) != {"scan_path_responses"}:
        return False
    paths = result["scan_path_responses"]
    if not isinstance(paths, list) or len(paths) != 1:
        return False
    path = paths[0]
    if not isinstance(path, dict) or set(path) - {
        "client", "path", "error", "server_risks", "skill_risks"
    }:
        return False
    expected = {str(root)}
    if root.is_relative_to(Path.home()):
        expected.add("~/" + root.relative_to(Path.home()).as_posix())
    if (path.get("path") not in expected or path.get("server_risks") != []
            or path.get("skill_risks") != []):
        return False
    error = path.get("error")
    if not isinstance(error, dict) or set(error) - {
        "message", "exception", "traceback", "is_failure", "category"
    }:
        return False
    exception = error.get("exception")
    return (error.get("category") == "analysis_error"
            and error.get("is_failure") is True
            and error.get("message") == QUOTA_MESSAGE
            and isinstance(exception, str) and exception.startswith("429,"))


def report_quota():
    message = "Snyk cloud scan BLOCKED: daily usage limit reached; no cloud security verdict."
    print(f"::warning::{message}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as file:
            file.write(f"### {message}\n")
    # No raw response or exception is logged.


def check_response(result, names, cloud):
    paths = result["scan_path_responses"] if cloud else list(result.values())
    require(len(paths) == 1, "Expected exactly one scan path")
    path = paths[0]
    require(not path.get("error") and not path["server_risks" if cloud else "servers"],
            "Unexpected servers or scan error")
    skills = path["skill_risks" if cloud else "skills"]
    require(len(skills) == len(names) and {s["name"] for s in skills} == names,
            "Incomplete skill coverage")
    findings = 0
    for skill in skills:
        require(not skill.get("error") and skill["files"], "Skill inspection failed")
        if cloud:
            for risk in skill["risk_indexes"]:
                print(skill["name"], re.sub("[^a-zA-Z0-9_-]", "", risk))
                findings += 1
    require(not findings, "Snyk reported security risks")
    print(f"Checked {len(names)} skills ({'cloud scan' if cloud else 'local inventory'})")


if __name__ == "__main__":
    root = Path.cwd() / "skills"
    names = inventory(root)
    if len(sys.argv) == 3 and sys.argv[1] == "--response":
        result = json.loads(Path(sys.argv[2]).read_bytes())
        if quota_blocked(result, root):
            report_quota()
        else:
            check_response(result, names, True)
    else:
        require(not sys.argv[1:], "Invalid mode")
        raw = subprocess.check_output(
            ["snyk-agent-scan", "inspect", "--json", str(root)],
            cwd=root.parent.parent, timeout=300, stdin=subprocess.DEVNULL,
        )
        check_response(json.loads(raw), names, False)
