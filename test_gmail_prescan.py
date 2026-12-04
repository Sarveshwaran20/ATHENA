"""Root pytest entrypoint for ATHENA Gmail Pre-LLM Scanner & OAuth 2.0 tests.

Runs Django's isolated in-memory test runner so local SQLite state is never mutated.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys


def test_gmail_oauth_and_prescan_pipeline() -> None:
    root = Path(__file__).resolve().parent
    manage_py = root / "backend" / "project" / "manage.py"
    proc = subprocess.run(
        [sys.executable, str(manage_py), "test", "guard.tests.test_gmail_prescan", "-v", "2"],
        cwd=str(root),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"guard.tests.test_gmail_prescan failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )


if __name__ == "__main__":
    test_gmail_oauth_and_prescan_pipeline()
    print("test_gmail_prescan OK")
