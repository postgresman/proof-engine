"""Tests for the PROOF command-line interface."""

import errno
import os
from collections.abc import Callable
from pathlib import Path
from subprocess import CompletedProcess

import pytest
from typer.testing import CliRunner

import proof.cli.main as cli_main
from proof import __version__
from proof.config import ConfigSystemError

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
