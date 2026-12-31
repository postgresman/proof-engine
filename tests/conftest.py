"""Shared fixtures."""

import os
import shutil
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


class Repository:
    """A temporary Git repository, isolated from the user's configuration."""

    def __init__(self, path: Path, home: Path) -> None:
        self.path = path
        self._env = {
            "PATH": os.environ["PATH"],
            "HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            **{
                f"GIT_{role}_{field}": value
                for role in ("AUTHOR", "COMMITTER")
                for field, value in (
                    ("NAME", "Test"),
                    ("EMAIL", "test@example.invalid"),
                    ("DATE", "2026-01-01T00:00:00Z"),
                )
            },
        }
        path.mkdir(parents=True)
        self.git("init", "--quiet", "--initial-branch=main")

    def git(self, *args: str | bytes, check: bool = True, **env: str) -> str:
        """Run Git without PROOF's protections."""
        result = subprocess.run(
            ["git", *args],
            cwd=self.path,
            env={**self._env, **env},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
        )
        if check:
            assert result.returncode == 0, result.stderr
        return result.stdout.decode("utf-8", "surrogateescape").strip()

    def write(self, name: str, content: str = "", *, executable: bool = False) -> Path:
        path = self.path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode())
        path.chmod(0o755 if executable else 0o644)
        return path

    def commit(self) -> str:
        self.git("add", "--all")
        self.git("commit", "--quiet", "--allow-empty", "--message=test")
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def php(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put a fake PHP first on PATH, so that tests never use an installed one."""
    path = tmp_path / "tools" / "php"
    path.parent.mkdir()
    path.write_text("#!/bin/sh\necho 'PHP 8.3.1 (cli) (built: now)'\n")
    path.chmod(0o755)
    monkeypatch.setenv("PATH", f"{path.parent}{os.pathsep}{os.environ['PATH']}")
    return path


@pytest.fixture
def repository(tmp_path: Path, php: Path) -> Repository:
    """A clean repository with the tracked files a.txt and dir/b.txt."""
    if shutil.which("git") is None:
        pytest.fail("the tests require Git")
    home = tmp_path / "home"
    home.mkdir()
    repository = Repository(tmp_path / "project", home)
    repository.write("a.txt", "a\n")
    repository.write("dir/b.txt", "b\n")
    repository.commit()
    return repository
