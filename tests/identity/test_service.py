"""Tests for the combined project identity."""

import dataclasses
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from proof.identity import IdentityError, inspect_project, service, source_tree
from proof.identity.errors import (
    SourceChangedDuringFingerprintError,
    UnsafePathError,
    UnsupportedFileTypeError,
    UnsupportedPathEncodingError,
    UnsupportedSourceLayoutError,
)

VECTOR_DIGEST = "b6ff39a357cd8f34876ca6f56f33354ac679188b9a951117eb40fe72983c1b37"


def digest(repository) -> str:
    return inspect_project(repository.path).source.digest


def test_complete_identity(repository) -> None:
    repository.git("remote", "add", "origin", "git@example.com:o/r.git")

    identity = inspect_project(repository.path)

    assert identity.schema_version == 1
    assert identity.git.commit == repository.git("rev-parse", "HEAD")
    assert identity.git.branch == "main"
    assert not identity.git.detached
    assert identity.git.remote_name == "origin"
    assert identity.git.remote_url == "ssh://example.com/o/r.git"
    assert identity.git.dirty_state == "clean"
    assert (identity.source.file_count, identity.source.byte_count) == (2, 4)
    assert identity.runtime.php_version == "8.3.1"
    with pytest.raises(dataclasses.FrozenInstanceError):
        identity.schema_version = 2  # type: ignore[misc]


def test_known_vector_from_a_repository(repository) -> None:
    repository.git("rm", "-r", "--quiet", ".")
    repository.write("z.txt", "hello\n")
    repository.write("é.txt", "x")
    repository.write("bin/run", "#!/bin/sh\n", executable=True)
    (repository.path / "link").symlink_to("z.txt")
    repository.commit()
    repository.write("B.txt")  # Untracked files are part of the snapshot.

    identity = inspect_project(repository.path)

    assert identity.source.digest == VECTOR_DIGEST
    assert identity.git.dirty_reasons == ("untracked_files",)


def test_changes_affect_the_fingerprint_but_the_index_does_not(repository) -> None:
    digests = [digest(repository)]
    for name, content in (("a.txt", "changed"), ("new", "untracked")):
        repository.write(name, content)
        digests.append(digest(repository))
        repository.git("add", "--all")
        assert digest(repository) == digests[-1]
    (repository.path / "dir/b.txt").unlink()
    digests.append(digest(repository))

    assert len(set(digests)) == 4
    # The same files give the same fingerprint, whatever the commit.
    repository.commit()
    assert digest(repository) == digests[-1]
    assert inspect_project(repository.path).git.dirty_state == "clean"


def test_ignored_files_are_not_part_of_the_snapshot(repository) -> None:
    repository.write(".gitignore", "ignored\nfifo\nvendor/\n")
    repository.commit()
    before = digest(repository)
    repository.write("ignored", "x")
    repository.write("vendor/package/file", "x")
    repository.git("init", "--quiet", "vendor/package")
    os.mkfifo(repository.path / "fifo")

    assert digest(repository) == before


def test_tracked_files_are_included_even_if_ignored(repository) -> None:
    before = digest(repository)
    repository.write(".gitignore", "*.txt\n")
    repository.write("a.txt", "changed")

    identity = inspect_project(repository.path)

    assert identity.source.file_count == 3
    assert identity.source.digest != before


def test_untracked_special_files_are_a_documented_limitation(repository) -> None:
    before = digest(repository)
    os.mkfifo(repository.path / "fifo")

    identity = inspect_project(repository.path)

    assert identity.source.digest == before
    assert identity.git.dirty_state == "clean"


def test_tracked_file_replaced_by_special_file_is_rejected(repository) -> None:
    (repository.path / "a.txt").unlink()
    os.mkfifo(repository.path / "a.txt")

    with pytest.raises(UnsupportedFileTypeError):
        inspect_project(repository.path)


def test_tracked_directory_replaced_by_link(repository, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "b.txt").write_text("b\n")
    (repository.path / "dir/b.txt").unlink()
    (repository.path / "dir").rmdir()
    (repository.path / "dir").symlink_to(outside)

    identity = inspect_project(repository.path)

    assert identity.git.dirty_reasons == ("tracked_deleted", "untracked_files")
    assert identity.source.file_count == 2  # a.txt and the link itself.


def test_repository_inside_a_tracked_directory_is_rejected(repository) -> None:
    repository.git("init", "--quiet", "dir")
    assert repository.git("status", "--porcelain") == ""

    with pytest.raises(UnsupportedSourceLayoutError, match="nested"):
        inspect_project(repository.path)


@pytest.mark.parametrize(
    ("path", "error"),
    [
        (b"bad\xff", UnsupportedPathEncodingError),
        (b"fine/../../escape", UnsafePathError),
    ],
)
def test_unsupported_index_paths(
    repository, monkeypatch: pytest.MonkeyPatch, path: bytes, error: type[Exception]
) -> None:
    if error is UnsupportedPathEncodingError:
        blob = repository.git("rev-parse", "HEAD:a.txt")
        entry = f"100644,{blob},".encode() + path
        repository.git("update-index", "--add", "--cacheinfo", entry)
    else:
        # Git refuses such names, so imitate a damaged index.
        monkeypatch.setattr(service.GitRepository, "_untracked", lambda self: (path,))

    with pytest.raises(error):
        inspect_project(repository.path)


@pytest.mark.parametrize("change", ["file", "commit", "branch", "stage"])
def test_change_after_fingerprinting_is_noticed(
    repository, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    real = service.fingerprint_source_tree

    def fingerprint_then_change(*args, **kwargs):
        result = real(*args, **kwargs)
        if change == "file":
            repository.write("new")
        elif change == "commit":
            repository.commit()
        elif change == "branch":
            repository.git("switch", "--quiet", "--create", "other")
        else:
            repository.git("update-index", "--chmod=+x", "a.txt")
        return result

    monkeypatch.setattr(service, "fingerprint_source_tree", fingerprint_then_change)

    with pytest.raises(SourceChangedDuringFingerprintError):
        inspect_project(repository.path)


def test_directory_replaced_during_the_run_is_noticed(
    repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "b.txt").write_text("secret")
    real = service.fingerprint_source_tree

    def swap_then_fingerprint(*args, **kwargs):
        (repository.path / "dir").rename(tmp_path / "old")
        (repository.path / "dir").symlink_to(outside)
        return real(*args, **kwargs)

    monkeypatch.setattr(service, "fingerprint_source_tree", swap_then_fingerprint)

    with pytest.raises(SourceChangedDuringFingerprintError):
        inspect_project(repository.path)


@pytest.fixture
def swap_root(repository, tmp_path: Path) -> Callable[[], None]:
    """Exchange the repository with a copy that has other content; twice restores it."""
    other = tmp_path / "other"
    shutil.copytree(repository.path, other, symlinks=True)
    (other / "a.txt").write_text("evil")

    def swap() -> None:
        repository.path.rename(tmp_path / "temporary")
        other.rename(repository.path)
        (tmp_path / "temporary").rename(other)

    return swap


@pytest.mark.parametrize("restore", [False, True])
@pytest.mark.parametrize("moment", ["before", "between passes"])
def test_replaced_root_is_noticed_while_hashing(
    repository,
    monkeypatch: pytest.MonkeyPatch,
    swap_root: Callable[[], None],
    moment: str,
    restore: bool,
) -> None:
    real = service.fingerprint_source_tree
    real_exit = source_tree._Tree.__exit__

    def exit_then_swap(self, *exception) -> None:
        real_exit(self, *exception)
        monkeypatch.setattr(source_tree._Tree, "__exit__", real_exit)
        swap_root()

    def fingerprint(*args, **kwargs):
        if moment == "before":
            swap_root()
        else:
            monkeypatch.setattr(source_tree._Tree, "__exit__", exit_then_swap)
        try:
            return real(*args, **kwargs)
        finally:
            if restore:
                swap_root()

    monkeypatch.setattr(service, "fingerprint_source_tree", fingerprint)

    with pytest.raises(SourceChangedDuringFingerprintError, match="root"):
        inspect_project(repository.path)


def test_root_replaced_at_the_end_is_noticed(
    repository, monkeypatch: pytest.MonkeyPatch, swap_root: Callable[[], None]
) -> None:
    real = service.GitRepository.snapshot
    calls = 0

    def snapshot_then_swap(self):
        nonlocal calls
        calls += 1
        result = real(self)
        if calls == 2:
            swap_root()
        return result

    monkeypatch.setattr(service.GitRepository, "snapshot", snapshot_then_swap)

    with pytest.raises(SourceChangedDuringFingerprintError, match="root"):
        inspect_project(repository.path)


@pytest.mark.parametrize("failure", [False, True])
def test_no_descriptor_stays_open(
    repository, monkeypatch: pytest.MonkeyPatch, failure: bool
) -> None:
    def next_descriptor() -> int:
        descriptor = os.open("/", os.O_RDONLY)
        os.close(descriptor)
        return descriptor

    if failure:
        (repository.path / "a.txt").unlink()
        os.mkfifo(repository.path / "a.txt")
    before = next_descriptor()
    for _ in range(3):
        if failure:
            with pytest.raises(UnsupportedFileTypeError):
                inspect_project(repository.path)
        else:
            inspect_project(repository.path)

    assert next_descriptor() == before


def test_project_removed_before_the_php_probe(
    repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = service.collect_runtime

    def remove_then_collect(project: Path):
        repository.path.rename(tmp_path / "gone")
        return real(project)

    monkeypatch.setattr(service, "collect_runtime", remove_then_collect)

    with pytest.raises(SourceChangedDuringFingerprintError, match="root"):
        inspect_project(repository.path)


def test_ignored_repository_is_outside_the_snapshot(repository) -> None:
    """Accepted for v1: ignored directories are not searched."""
    repository.write(".gitignore", "/vendor/\n")
    repository.commit()
    before = digest(repository)
    repository.write("vendor/package/code.php", "code")
    repository.git("init", "--quiet", "vendor/package")

    assert digest(repository) == before
    assert inspect_project(repository.path).git.dirty_state == "clean"


def test_untracked_ignore_file_can_hide_itself(repository) -> None:
    """Accepted for v1 and documented in the threat model."""
    before = digest(repository)
    repository.write("app/code.php", "code")
    repository.write("app/.gitignore", "*\n")

    assert digest(repository) == before


def test_every_error_is_an_identity_error(tmp_path: Path) -> None:
    with pytest.raises(IdentityError):
        inspect_project(tmp_path)


RECORD_PROCESSES = """
import json, sys
from pathlib import Path

events = []

def record(event, args):
    if event == "subprocess.Popen":
        events.append([event, list(args[1]), str(args[2])])
    elif event.startswith(("os.system", "os.exec", "os.fork", "os.posix_spawn",
                           "os.spawn", "pty.", "socket.")):
        events.append([event])

sys.addaudithook(record)
from proof.identity import inspect_project
inspect_project(Path("."))
print(json.dumps(events))
"""


def test_only_approved_programs_are_started(repository, tmp_path: Path) -> None:
    """Every process is Git with a known command, or the PHP version probe."""
    marker = tmp_path / "executed"
    for name in ("artisan", "vendor/bin/phpunit", "composer", "php", "git"):
        repository.write(name, f"#!/bin/sh\ntouch '{marker}'\n", executable=True)
    repository.write("proof.yaml", "version: 1\n")

    output = subprocess.run(
        [sys.executable, "-P", "-c", RECORD_PROCESSES],
        cwd=repository.path,
        capture_output=True,
        check=True,
        timeout=60,
    ).stdout
    events = json.loads(output)

    assert {event[0] for event in events} == {"subprocess.Popen"}
    root = str(repository.path.resolve())
    commands = set()
    for _, (program, *arguments), directory in events:
        assert Path(program).is_absolute()
        assert not Path(program).is_relative_to(root)
        commands.add(f"{Path(program).name} {' '.join(arguments)}")
        assert directory == ("/" if Path(program).name == "php" else root)
    assert commands == {
        "git version",
        "git rev-parse --show-toplevel",
        "git rev-parse --verify --quiet HEAD^{commit}",
        "git symbolic-ref --quiet --short HEAD",
        "git remote get-url origin",
        "git ls-files -z --stage",
        "git ls-files -z -v",
        "git ls-files -z --others --exclude-per-directory=.gitignore",
        r"git config --null --name-only --get-regexp ^filter\.",
        "git status --porcelain=v1 -z --untracked-files=no --ignore-submodules=none",
        "php -n -v",
    }
    assert not marker.exists()
