"""Tests for the PROOF command-line interface."""

import errno
import os
import platform
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from subprocess import CompletedProcess

import pytest
from typer.testing import CliRunner

import proof.cli.main as cli_main
from proof import __version__
from proof.config import ConfigSystemError
from proof.identity import git, inspect_project

runner = CliRunner()


def test_help_displays_application_description() -> None:
    result = runner.invoke(cli_main.app, ["--help"])

    assert result.exit_code == 0
    assert "Evidence-based software verification" in result.output


def test_version_displays_current_version() -> None:
    result = runner.invoke(cli_main.app, ["version"])

    assert result.exit_code == 0
    assert f"PROOF Engine {__version__}" in result.output


def test_main_invokes_application(monkeypatch) -> None:
    called = False

    def fake_app() -> None:
        nonlocal called
        called = True

    monkeypatch.setattr(cli_main, "app", fake_app)

    cli_main.main()

    assert called


def test_validate_uses_default_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, example_yaml: str
) -> None:
    (tmp_path / "proof.yaml").write_text(example_yaml, encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(cli_main.app, ["validate"])

    assert result.exit_code == 0
    assert result.output == (
        "Configuration is valid: proof.yaml (checks defined: 3, none executed)\n"
    )


def test_validate_reports_missing_default_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(cli_main.app, ["validate"])

    assert result.exit_code == 1
    assert result.stdout == ""
    assert result.stderr == "Configuration error:\n- proof.yaml: file not found\n"


def test_validate_accepts_custom_path(tmp_path: Path, example_yaml: str) -> None:
    path = tmp_path / "custom.yaml"
    path.write_text(example_yaml, encoding="utf-8")

    result = runner.invoke(cli_main.app, ["validate", str(path)])

    assert result.exit_code == 0
    assert "Configuration is valid" in result.output


def test_validate_reports_all_errors_without_traceback(
    tmp_path: Path, example_yaml: str
) -> None:
    path = tmp_path / "proof.yaml"
    path.write_text(
        example_yaml.replace("profile: laravel", "profile: symfony").replace(
            "id: static-analysis", "id: php-tests"
        ),
        encoding="utf-8",
    )

    result = runner.invoke(cli_main.app, ["validate", str(path)])

    # A crash would also give exit code 1, but with another exception.
    assert isinstance(result.exception, SystemExit)
    assert result.exit_code == 1
    assert "verification.profile: unsupported profile 'symfony'" in result.stderr
    assert "verification.checks[1].id: duplicate check ID 'php-tests'" in result.stderr
    assert len(result.stderr.splitlines()) == 3


@pytest.mark.parametrize(
    ("event", "code"),
    [
        ("subprocess.Popen", "import subprocess; subprocess.run(['true'])"),
        ("os.system", "os.system('true')"),
        ("os.posix_spawn", "os.posix_spawn('/bin/true', ['true'], {})"),
        ("os.exec", "os.execv('/bin/true', ['true'])"),
        ("os.fork", "os.fork()"),
        ("pty.spawn", "import pty; pty.spawn(['true'])"),
        ("socket.__new__", "import socket; socket.socket()"),
        ("socket.getaddrinfo", "import socket; socket.getaddrinfo('localhost', 1)"),
    ],
)
@pytest.mark.skipif(os.name != "posix", reason="uses POSIX process functions")
def test_audit_hook_detects_prohibited_activity(
    run_audited: Callable[..., CompletedProcess[str]], event: str, code: str
) -> None:
    result = run_audited(f"try:\n    {code}\nexcept BaseException:\n    pass")

    assert result.returncode == 97
    assert result.stderr == f"prohibited event: {event}\n"


@pytest.mark.parametrize(
    ("extra", "exit_code", "stdout", "stderr"),
    [
        pytest.param(
            "",
            0,
            "Configuration is valid: proof.yaml (checks defined: 4, none executed)\n",
            "",
            id="valid",
        ),
        pytest.param(
            "    - 1\n",
            1,
            "",
            "Configuration error:\n"
            "- verification.checks[4]: must be a mapping, got an integer\n",
            id="invalid",
        ),
        pytest.param(
            "  ]\n",
            1,
            "",
            "Configuration error:\n"
            "- proof.yaml: invalid YAML: expected <block end>, but found ']' "
            "(line 36, column 3)\n",
            id="malformed",
        ),
    ],
)
def test_validate_starts_no_process_and_no_connection(
    run_proof: Callable[..., CompletedProcess[str]],
    tmp_path: Path,
    example_yaml: str,
    extra: str,
    exit_code: int,
    stdout: str,
    stderr: str,
) -> None:
    marker = tmp_path / "executed"
    check = (
        "    - {id: marker, name: Marker, required: true, "
        f"command: [touch, '{marker}']}}\n"
    )
    (tmp_path / "proof.yaml").write_text(example_yaml + check + extra, encoding="utf-8")

    result = run_proof("validate")

    assert (result.returncode, result.stdout, result.stderr) == (
        exit_code,
        stdout,
        stderr,
    )
    assert not marker.exists()


def assert_configuration_error(result: CompletedProcess[str], issue: str) -> None:
    """Check the complete output, so that a crash cannot pass as an error."""
    assert result.stderr == f"Configuration error:\n- {issue}\n"
    assert result.stdout == ""
    assert result.returncode == 1


def test_process_reports_missing_file(
    run_proof: Callable[..., CompletedProcess[str]],
) -> None:
    assert_configuration_error(run_proof("validate"), "proof.yaml: file not found")


def test_process_rejects_empty_path(
    run_proof: Callable[..., CompletedProcess[str]],
) -> None:
    assert_configuration_error(run_proof("validate", ""), "path: must not be empty")


@pytest.mark.skipif(os.name != "posix", reason="Windows cannot open directories")
def test_process_rejects_directory(
    run_proof: Callable[..., CompletedProcess[str]],
) -> None:
    assert_configuration_error(run_proof("validate", "."), ".: not a regular file")


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="file permissions do not apply",
)
def test_process_reports_unreadable_file(
    run_proof: Callable[..., CompletedProcess[str]], tmp_path: Path
) -> None:
    (tmp_path / "proof.yaml").touch(mode=0o000)

    assert_configuration_error(
        run_proof("validate"), "proof.yaml: cannot read file: Permission denied"
    )


@pytest.mark.skipif(os.name != "posix", reason="Windows forbids such file names")
def test_process_escapes_control_characters_in_paths(
    run_proof: Callable[..., CompletedProcess[str]], tmp_path: Path, example_yaml: str
) -> None:
    name = "a\x1b[31m\n\u202eb.yaml"
    escaped = "a\\x1b[31m\\n\\u202eb.yaml"
    assert_configuration_error(
        run_proof("validate", name), f"{escaped}: file not found"
    )

    (tmp_path / name).write_text(example_yaml, encoding="utf-8")
    result = run_proof("validate", name)

    assert result.returncode == 0
    assert result.stdout == (
        f"Configuration is valid: {escaped} (checks defined: 3, none executed)\n"
    )


def test_process_exit_codes_of_other_commands(
    run_proof: Callable[..., CompletedProcess[str]],
) -> None:
    version = run_proof("version")
    assert (version.returncode, version.stdout) == (0, f"PROOF Engine {__version__}\n")

    help_ = run_proof("--help")
    assert help_.returncode == 0
    assert "Evidence-based software verification" in help_.stdout

    assert run_proof("validate", "a", "b").returncode == 2


def test_validate_rejects_empty_path() -> None:
    result = runner.invoke(cli_main.app, ["validate", ""])

    assert isinstance(result.exception, SystemExit)
    assert result.exit_code == 1
    assert result.stderr == "Configuration error:\n- path: must not be empty\n"


def test_validate_reports_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "proof.yaml"

    def deny(*args: object) -> int:
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(os, "open", deny)
    result = runner.invoke(cli_main.app, ["validate", str(path)])
    monkeypatch.undo()

    assert isinstance(result.exception, SystemExit)
    assert result.exit_code == 1
    assert result.stderr == (
        f"Configuration error:\n- {path}: cannot read file: Permission denied\n"
    )


def test_validate_reports_internal_errors_separately(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(path: Path) -> None:
        raise ConfigSystemError("the schema is missing")

    monkeypatch.setattr(cli_main, "load_config", broken)
    result = runner.invoke(cli_main.app, ["validate"])

    assert isinstance(result.exception, SystemExit)
    assert result.exit_code == 3
    assert result.stderr == "Internal error: the schema is missing\n"


def test_validate_does_not_hide_programming_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bug = RuntimeError("bug")

    def broken(path: Path) -> None:
        raise bug

    monkeypatch.setattr(cli_main, "load_config", broken)
    result = runner.invoke(cli_main.app, ["validate"])

    assert result.exception is bug
    assert result.output == ""


def test_validate_states_that_errors_were_omitted(
    tmp_path: Path, example_yaml: str
) -> None:
    path = tmp_path / "proof.yaml"
    path.write_text(example_yaml + "    - 1\n" * 1_000, encoding="utf-8")

    result = runner.invoke(cli_main.app, ["validate", str(path)])

    assert isinstance(result.exception, SystemExit)
    assert result.exit_code == 1
    assert result.stdout == ""
    lines = result.stderr.splitlines()
    assert len(lines) == 102
    assert lines[-1] == (
        "Additional errors were omitted because the validation error limit was reached."
    )


def run_inspect(
    path: Path, monkeypatch: pytest.MonkeyPatch, *arguments: str
) -> tuple[int, str, str]:
    monkeypatch.chdir(path)
    result = runner.invoke(cli_main.app, ["inspect", *arguments])
    assert result.exception is None or isinstance(result.exception, SystemExit)
    return result.exit_code, result.stdout, result.stderr


def test_inspect_clean_repository(repository, monkeypatch: pytest.MonkeyPatch) -> None:
    repository.git("remote", "add", "origin", "https://u:s3cret@example.com/r.git")
    commit = repository.git("rev-parse", "HEAD")

    exit_code, stdout, stderr = run_inspect(repository.path / "dir", monkeypatch)

    assert (exit_code, stderr) == (0, "")
    rows = dict(line.split(":", 1) for line in stdout.splitlines())
    assert {name: value.strip() for name, value in rows.items()} == {
        "Commit": commit,
        "Branch": "main",
        "Remote": "origin https://example.com/r.git",
        "State": "clean",
        "Algorithm": "proof-source-tree-v1",
        "Fingerprint": inspect_project(repository.path).source.digest,
        "Files": "2",
        "Bytes": "4",
        "Python": f"{platform.python_implementation()} {platform.python_version()}",
        "Platform": f"{platform.system()} {platform.machine()}",
        "PHP": "8.3.1",
    }


def test_inspect_dirty_repository_succeeds(
    repository, php: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository.git("checkout", "--quiet", "--detach")
    repository.write("a.txt", "changed")
    repository.write("s3cret-name")
    repository.git("remote", "add", "origin", "/local/s3cret")
    php.write_text("#!/bin/sh\necho s3cret\n")

    exit_code, stdout, stderr = run_inspect(repository.path, monkeypatch)

    assert (exit_code, stderr) == (0, "")
    assert "State:       dirty (tracked_modified, untracked_files)\n" in stdout
    assert "Branch:      detached HEAD\n" in stdout
    assert "Remote:      origin not recorded (remote_url_unrecognized)\n" in stdout
    assert "PHP:         not available (php_output_unrecognized)\n" in stdout
    assert "s3cret" not in stdout
    assert str(repository.path) not in stdout


def test_inspect_unknown_state_fails(
    repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository.git("update-index", "--assume-unchanged", "a.txt")
    repository.git("switch", "--quiet", "--create", "a\u202eb")

    exit_code, stdout, stderr = run_inspect(repository.path, monkeypatch)

    assert exit_code == 1
    assert "State:       unknown (hidden_index_entries)\n" in stdout
    assert "Branch:      a\\u202eb\n" in stdout
    assert "Remote:      not recorded (remote_missing)\n" in stdout
    assert stderr == (
        "Identity error: the working-tree state could not be determined\n"
    )


def test_inspect_outside_a_repository_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run_inspect(tmp_path, monkeypatch) == (
        1,
        "",
        "Identity error: the project is not in a Git working tree\n",
    )


def test_inspect_unreadable_directory_fails(
    repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_execute = git._execute

    def execute(arguments: list[str], *options):
        result = real_execute(arguments, *options)
        if "--others" in arguments:
            result.stderr = b"warning: could not open directory 's3cret/'\n"
        return result

    monkeypatch.setattr(git, "_execute", execute)

    assert run_inspect(repository.path, monkeypatch) == (
        1,
        "",
        "Identity error: Git could not list all untracked files; a directory or "
        ".gitignore file may be unreadable\n",
    )


def test_inspect_project_that_disappears_fails(
    repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = git.find_executable

    def remove_then_find(name: str, project: Path) -> str | None:
        repository.path.rename(tmp_path / "gone")
        return real(name, project)

    monkeypatch.setattr(git, "find_executable", remove_then_find)

    assert run_inspect(repository.path, monkeypatch) == (
        1,
        "",
        "Identity error: the location of the 'git' program could not be checked\n",
    )


def test_inspect_rejects_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run_inspect(tmp_path, monkeypatch, "unexpected")[0] == 2


def test_inspect_process(repository) -> None:
    result = subprocess.run(
        [sys.executable, "-P", "-m", "proof.cli.main", "inspect"],
        cwd=repository.path,
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )

    assert (result.returncode, result.stderr) == (0, "")
    assert "State:       clean\n" in result.stdout
