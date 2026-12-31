"""Tests for runtime facts and the PHP probe."""

import dataclasses
import os
import platform
import resource
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from proof.identity import runtime
from proof.identity.errors import ExecutableInsideProjectError, ExecutableLookupError
from proof.identity.runtime import collect_runtime, find_executable


@pytest.fixture
def project(tmp_path: Path) -> Path:
    path = tmp_path / "project"
    path.mkdir()
    return path


def write_php(path: Path, body: str) -> None:
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)


def test_only_the_approved_facts_are_collected(project: Path, php: Path) -> None:
    assert dataclasses.asdict(collect_runtime(project)) == {
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "os_name": platform.system(),
        "machine": platform.machine(),
        "php_version": "8.3.1",
        "php_reason": None,
    }


@pytest.mark.parametrize(
    ("banner", "version"),
    [
        ("PHP 8.3.6 (cli) (built: Jan 1 2026) (NTS)", "8.3.6"),
        ("PHP 8.1.2-1ubuntu2.14 (cli)", "8.1.2"),
        ("PHP 8.2.7+deb12u1 (cli)", "8.2.7"),
        ("PHP 8.5.0RC2 (cli)", "8.5.0RC2"),
        ("PHP 8.6.0alpha1 (cli)", "8.6.0alpha1"),
        ("PHP 8.6.0-dev (cli)", "8.6.0-dev"),
    ],
)
def test_php_version(project: Path, php: Path, banner: str, version: str) -> None:
    write_php(php, f"echo '{banner}'; echo 'Zend Engine /secret/path'")

    result = collect_runtime(project)

    assert (result.php_version, result.php_reason) == (version, None)


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("exit 0", "php_output_unrecognized"),
        ("echo 'PHP eight (cli)'", "php_output_unrecognized"),
        ("echo 'PHP 8.3 (cli)'", "php_output_unrecognized"),
        ("echo 'PHP 8.3.6secret (cli)'", "php_output_unrecognized"),
        ("echo ' PHP 8.3.6 (cli)'", "php_output_unrecognized"),
        ("echo 'PHP 8.3.6 (cli)'; exit 1", "php_probe_failed"),
        ("echo 'PHP 8.3.6 (cli)' >&2", "php_output_unrecognized"),
        ("echo 'PHP 8.3.6 (cli)'; yes", "php_output_unrecognized"),
    ],
)
def test_unusable_php_output(project: Path, php: Path, body: str, reason: str) -> None:
    write_php(php, body)

    result = collect_runtime(project)

    assert (result.php_version, result.php_reason) == (None, reason)


def test_php_output_is_bounded(php: Path) -> None:
    write_php(php, "yes")

    _, output = runtime._run_php(str(php))

    assert len(output) == 4097


@pytest.mark.parametrize(
    "body",
    [
        pytest.param("exec sleep 60", id="silent"),
        pytest.param("exec >&-; exec sleep 60", id="output-closed"),
    ],
)
def test_php_timeout(
    project: Path, php: Path, monkeypatch: pytest.MonkeyPatch, body: str
) -> None:
    write_php(php, body)
    monkeypatch.setattr(runtime, "PHP_TIMEOUT_SECONDS", 0.2)
    started = time.monotonic()

    assert collect_runtime(project).php_reason == "php_probe_timeout"
    # Only shows that the process was stopped rather than waited for.
    assert time.monotonic() - started < 30


@pytest.fixture
def many_descriptors() -> Iterator[None]:
    """Use up all descriptor numbers that select.select() supports."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    needed = 1200
    if hard != resource.RLIM_INFINITY and hard < needed:
        pytest.skip("the system does not allow enough open files")
    if soft != resource.RLIM_INFINITY and soft < needed:
        resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))
    opened: list[int] = []
    try:
        while not opened or opened[-1] < 1024:
            opened.append(os.open(os.devnull, os.O_RDONLY))
        yield
    finally:
        for descriptor in opened:
            os.close(descriptor)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_php_with_high_descriptor_numbers(
    project: Path, php: Path, many_descriptors: None
) -> None:
    def next_descriptor() -> int:
        descriptor = os.open(os.devnull, os.O_RDONLY)
        os.close(descriptor)
        return descriptor

    before = next_descriptor()
    assert before > 1023

    assert collect_runtime(project).php_version == "8.3.1"
    write_php(php, "yes")
    assert collect_runtime(project).php_reason == "php_output_unrecognized"

    assert next_descriptor() == before


def test_php_not_found(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime.shutil, "which", lambda name: None)

    result = collect_runtime(project)

    assert (result.php_version, result.php_reason) == (None, "php_not_found")


def test_php_cannot_be_started(project: Path, php: Path) -> None:
    php.write_text("#!/does/not/exist\n")

    assert collect_runtime(project).php_reason == "php_probe_failed"


@pytest.mark.parametrize("shell", ["/bin/sh", "/bin/dash", "/bin/bash"])
def test_php_runs_without_connection_to_the_project(
    project: Path,
    php: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    shell: str,
) -> None:
    if not os.path.exists(shell):
        pytest.skip(f"{shell} is not installed")
    report = tmp_path / "report"
    # Not "echo": some shells would take the argument "-n" as an option of "echo".
    php.write_text(
        f"#!{shell}\n"
        f"{{ printf '%s\\n' \"$#\" \"$@\"; pwd; env; }} > '{report}'\n"
        "echo 'PHP 8.3.1 (cli)'\n"
    )
    monkeypatch.setenv("PHPRC", str(project))
    monkeypatch.setenv("SECRET", "s3cret")
    monkeypatch.chdir(project)

    assert collect_runtime(project).php_version == "8.3.1"

    count, *lines = report.read_text().splitlines()
    assert (count, lines[:2]) == ("2", ["-n", "-v"])
    assert lines[2] == "/"
    environment = dict(line.split("=", 1) for line in lines[3:])
    for name in ("PWD", "OLDPWD", "SHLVL", "_"):  # Set by the shell itself.
        environment.pop(name, None)
    assert environment == {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    assert "s3cret" not in report.read_text()


@pytest.mark.parametrize("location", ["direct", "link-to-file", "link-to-directory"])
def test_project_php_is_never_run(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, location: str
) -> None:
    marker = tmp_path / "executed"
    directory = project / "bin"
    directory.mkdir()
    write_php(directory / "php", f"touch '{marker}'; echo 'PHP 8.3.1 (cli)'")
    if location == "link-to-file":
        directory = tmp_path / "links"
        directory.mkdir()
        (directory / "php").symlink_to(project / "bin/php")
    elif location == "link-to-directory":
        (tmp_path / "links").symlink_to(directory)
        directory = tmp_path / "links"
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}/usr/bin:/bin")

    assert collect_runtime(project).php_reason == "php_inside_project"
    assert not marker.exists()
    with pytest.raises(ExecutableInsideProjectError) as caught:
        find_executable("php", project)
    assert str(tmp_path) not in str(caught.value)


def test_relative_path_entry_is_resolved(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_php(project / "php", "exit 1")
    monkeypatch.chdir(project)
    monkeypatch.setenv("PATH", ".")

    assert collect_runtime(project).php_reason == "php_inside_project"


@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError(2, "No such file or directory", "/s3cret"),
        PermissionError(13, "Permission denied", "/s3cret"),
        NotADirectoryError(20, "Not a directory", "/s3cret"),
        OSError(5, "Input/output error", "/s3cret"),
    ],
)
@pytest.mark.parametrize("function", ["stat", "path.realpath"])
def test_unverifiable_program_is_not_run(
    project: Path,
    php: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: OSError,
    function: str,
) -> None:
    marker = tmp_path / "executed"
    write_php(php, f"touch '{marker}'; echo 'PHP 8.3.1 (cli)'")
    monkeypatch.setattr(runtime.shutil, "which", lambda name: str(php))

    def fail(*args, **kwargs):
        raise error

    with monkeypatch.context() as patch:
        patch.setattr(f"proof.identity.runtime.os.{function}", fail)
        with pytest.raises(ExecutableLookupError) as caught:
            find_executable("php", project)
        version, reason = runtime._probe_php(project)

    assert (version, reason) == (None, "php_probe_failed")
    assert "s3cret" not in str(caught.value)
    assert not marker.exists()


def test_programming_errors_are_not_hidden(
    project: Path, php: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(name: str) -> str:
        raise TypeError("a bug")

    monkeypatch.setattr(runtime.shutil, "which", fail)

    with pytest.raises(TypeError, match="a bug"):
        collect_runtime(project)


def test_installed_php_banner_format(project: Path) -> None:
    """Check the real program's output where one is installed."""
    executable = find_executable("php", project)
    if executable is None:
        pytest.skip("PHP is not installed")
    banner = subprocess.run([executable, "-n", "-v"], capture_output=True).stdout

    assert collect_runtime(project).php_version in banner.decode().splitlines()[0]
