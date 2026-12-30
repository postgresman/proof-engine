"""Shared fixtures."""

import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

# Runs the installed "proof" command under an audit hook. The hook is installed
# before PROOF is imported and ends the process on a prohibited event, so no
# exception handler can hide the event and the audited operation never happens.
#
# Prohibited, by prefix:
# - processes: subprocess.Popen, os.system, os.exec, os.fork, os.forkpty,
#   os.posix_spawn, os.spawn*, os.startfile*, pty.spawn, _winapi.*
# - network: socket.* (including creation and name resolution), urllib.*, http.*
# - native calls that could bypass the events above: ctypes.* (not on Windows,
#   where terminal libraries use it)
#
# Audit hooks are not a sandbox. Extension modules can start processes or open
# connections without raising an event, as _posixsubprocess.fork_exec does. The
# test shows that PROOF raises no such event for the given input, nothing more.
AUDITED_PYTHON = """
import os, sys

PROHIBITED = (
    "subprocess.", "os.system", "os.exec", "os.fork", "os.posix_spawn", "os.spawn",
    "os.startfile", "pty.", "_winapi.", "socket.", "urllib.", "http.",
)
if sys.platform != "win32":
    PROHIBITED += ("ctypes.",)

def guard(event, args):
    if event.startswith(PROHIBITED):
        os.write(2, f"prohibited event: {event}\\n".encode())
        os._exit(97)

sys.addaudithook(guard)
"""
PROOF_COMMAND = """
from importlib.metadata import entry_points

(script,) = entry_points(group="console_scripts", name="proof")
sys.argv = ["proof", *sys.argv[1:]]
sys.exit(script.load()())
"""

type RunPython = Callable[..., subprocess.CompletedProcess[str]]

EXAMPLE_YAML = """\
version: 1

project:
  name: example-laravel-app
  type: php

verification:
  profile: laravel

  checks:
    - id: php-tests
      name: PHP Tests
      command:
        - php
        - artisan
        - test
      required: true
      timeout: 600

    - id: static-analysis
      name: PHPStan
      command:
        - vendor/bin/phpstan
        - analyse
      required: true
      timeout: 300

    - id: coding-style
      name: Laravel Pint
      command:
        - vendor/bin/pint
        - --test
      required: true
      timeout: 120
"""


@pytest.fixture
def run_audited(tmp_path: Path) -> RunPython:
    """Run code in a child process that dies on process or network activity."""

    def run(
        code: str, *args: str, cwd: Path = tmp_path, python_path: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"}
        if python_path:
            env["PYTHONPATH"] = str(python_path)
        return subprocess.run(
            # -P keeps the working directory out of the import path.
            [sys.executable, "-P", "-c", AUDITED_PYTHON + code, *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            encoding="utf-8",
            timeout=30,
        )

    return run


@pytest.fixture
def run_proof(run_audited: RunPython) -> RunPython:
    """Run the real "proof" command in an audited child process."""

    def run(*args: str, **options: Path) -> subprocess.CompletedProcess[str]:
        return run_audited(PROOF_COMMAND, *args, **options)

    return run


@pytest.fixture
def example_yaml() -> str:
    return EXAMPLE_YAML
