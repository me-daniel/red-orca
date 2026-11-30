"""Guard obvious secret references and format Python files after Codex patches."""

import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PATCH_PATH = re.compile(
    r"^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$", re.MULTILINE
)
SECRET_REFERENCE = re.compile(
    r"(?<![\w.-])(?:\.env(?:\.[\w.-]+)?|\.secrets|"
    r"[\w.-]+\.(?:pem|key|p12|pfx|jks|keystore)|"
    r"[\w.-]*(?:credentials|service-account)[\w.-]*\.json)(?![\w.-])",
    re.IGNORECASE,
)


def references_secret(text: str) -> bool:
    return any(match.group() != ".env.example" for match in SECRET_REFERENCE.finditer(text))


def format_python(paths: list[str], cwd: Path) -> None:
    files = sorted(
        {
            path.relative_to(REPO_ROOT)
            for name in paths
            if (path := (cwd / name).resolve()).suffix == ".py"
            and path.is_relative_to(REPO_ROOT)
            and path.is_file()
        }
    )
    if not files:
        return

    ruff = ["uv", "run", "--no-cache", "--no-sync", "ruff"]
    try:
        subprocess.run(
            [*ruff, "check", "--fix", "--", *files],
            cwd=REPO_ROOT,
            capture_output=True,
            check=False,
            timeout=15,
        )
        subprocess.run(
            [*ruff, "format", "--", *files],
            cwd=REPO_ROOT,
            capture_output=True,
            check=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        print(json.dumps({"systemMessage": "Ruff formatting failed. Run the focused Ruff checks."}))


def main() -> int:
    event = json.load(sys.stdin)
    tool = event["tool_name"]
    command = event["tool_input"]["command"]
    paths = PATCH_PATH.findall(command) if tool == "apply_patch" else []

    if event["hook_event_name"] == "PreToolUse":
        references = paths if tool == "apply_patch" else [command]
        if any(references_secret(text) for text in references):
            print("Secret file reference blocked. Use .env.example for key names.", file=sys.stderr)
            return 2
    elif event["tool_response"].startswith("Exit code: 0\n"):
        format_python(paths, Path(event["cwd"]))

    return 0


if __name__ == "__main__":
    sys.exit(main())
