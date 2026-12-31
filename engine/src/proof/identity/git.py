"""Read-only collection of Git facts, isolated from untrusted configuration."""

import os
import re
import selectors
import subprocess
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import get_args
from urllib.parse import urlsplit

from proof.identity.errors import (
    GitCommandError,
    GitOutputError,
    GitUnavailableError,
    NotGitRepositoryError,
    UnsupportedSourceLayoutError,
)
from proof.identity.models import DirtyReason, DirtyState, RemoteUrlReason
from proof.identity.runtime import find_executable
from proof.identity.source_tree import PinnedRoot

GIT_TIMEOUT_SECONDS = 30.0
# The longest output lists every tracked file, at about 150 bytes each with a long
# path. The limit therefore allows well over a million files, while memory use stays
# bounded. Diagnostics are never shown and need far less.
GIT_OUTPUT_LIMIT = 256 * 1024 * 1024
GIT_ERROR_LIMIT = 1024 * 1024
_READ_BYTES = 64 * 1024
MINIMUM_GIT_VERSION = (2, 32)

# Git gets nothing from the caller's environment, so variables such as GIT_DIR
# cannot redirect it.
_ENVIRONMENT = {
    "PATH": "/usr/bin:/bin",
    "LC_ALL": "C",
    "LANG": "C",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_TERMINAL_PROMPT": "0",
    # Missing objects must not be fetched: a transport can run any program. An
    # empty list forbids every transport, whatever the repository configures.
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_NO_LAZY_FETCH": "1",
}
# These take precedence over the repository's own configuration.
_CONFIGURATION = {
    # Could run programs.
    "core.fsmonitor": "false",
    "core.hooksPath": os.devnull,
    "core.askPass": "",
    "core.sshCommand": "false",
    "credential.helper": "",
    # Could hide changes or depend on the machine.
    "core.attributesFile": os.devnull,
    "core.checkStat": "default",
    "core.excludesFile": os.devnull,
    "core.fileMode": "true",
    "core.ignoreCase": "false",
    "core.ignoreStat": "false",
    # Only macOS uses this. "true" is what Git itself sets there for new repositories.
    "core.precomposeUnicode": "true",
    "core.symlinks": "true",
    "core.trustctime": "true",
    "core.untrackedCache": "false",
    "status.renames": "true",
}

_OBJECT_ID = re.compile(rb"[0-9a-f]{40,128}")
_GIT_VERSION = re.compile(rb"git version (\d{1,4})\.(\d{1,4})")
_INDEX_ENTRY = re.compile(rb"([0-7]{6}) ([0-9a-f]{40,128}) ([0-3])\t(.+)", re.DOTALL)
_SUBMODULE_MODE = b"160000"
_CONFLICTS = frozenset({b"DD", b"AU", b"UD", b"UA", b"DU", b"AA", b"UU"})
_STATUS_REASONS: dict[bytes, DirtyReason] = {
    b"M": "tracked_modified",
    b"T": "tracked_modified",
    b"A": "tracked_added",
    b"D": "tracked_deleted",
    b"R": "renamed_or_copied",
    b"C": "renamed_or_copied",
}

# The path must contain nothing that could be a misplaced part of a credential.
_URL_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")
_URL_PATH = re.compile(r"[A-Za-z0-9._~/+-]*")
_SCP_URL = re.compile(r"(?:[^@/:]+@)?([^@/:]+):([^:]+)")


@dataclass(frozen=True, slots=True)
class GitSnapshot:
    """What Git reports at one moment. Paths are raw bytes in Git's order."""

    commit: str
    branch: str | None
    index: tuple[bytes, ...]
    untracked: tuple[bytes, ...]
    dirty_state: DirtyState
    dirty_reasons: tuple[DirtyReason, ...]

    @property
    def tracked(self) -> frozenset[bytes]:
        return frozenset(entry.split(b"\t", 1)[1] for entry in self.index)


@dataclass(frozen=True, slots=True)
class GitRemote:
    """The sanitized "origin" remote."""

    name: str | None
    url: str | None
    reason: RemoteUrlReason | None


class GitRepository:
    """A Git working tree that is only ever read.

    Close it, or use it in a "with" statement, to release the root directory.
    """

    def __init__(self, pinned: PinnedRoot, executable: str) -> None:
        self.root = pinned.path
        self.pinned = pinned
        self._executable = executable

    def __enter__(self) -> "GitRepository":
        return self

    def __exit__(self, *exception: object) -> None:
        self.pinned.close()

    @classmethod
    def open(cls, project: Path) -> "GitRepository":
        """Open the repository containing a directory."""
        pinned = PinnedRoot(_find_root(project))
        try:
            executable = find_executable("git", pinned.path)
            if executable is None:
                raise GitUnavailableError("Git is not installed or not on PATH")
            repository = cls(pinned, executable)
            repository._check_version()
            repository._check_root()
        except BaseException:
            pinned.close()
            raise
        return repository

    def snapshot(self) -> GitSnapshot:
        """Collect the commit, the listed paths, and the working-tree state."""
        commit = self._commit()
        branch = self._branch()
        # Reject submodules before "git status", which would run Git inside them.
        index = self._index()
        untracked = self._untracked()
        state, reasons = self._state(bool(untracked))
        return GitSnapshot(commit, branch, index, untracked, state, reasons)

    def remote(self) -> GitRemote:
        """Describe "origin". Other remotes are not guessed at."""
        result = self._run("remote", "get-url", "origin", allowed=(0, 2))
        if result.returncode == 2:
            return GitRemote(None, None, "remote_missing")
        url = sanitize_remote_url(_strip_newline(result.stdout))
        reason: RemoteUrlReason | None = None if url else "remote_url_unrecognized"
        return GitRemote("origin", url, reason)

    def _check_version(self) -> None:
        match = _GIT_VERSION.match(self._run("version").stdout)
        if match is None:
            raise GitOutputError("the Git version could not be determined")
        if (int(match[1]), int(match[2])) < MINIMUM_GIT_VERSION:
            raise GitUnavailableError("Git 2.32 or newer is required")

    def _check_root(self) -> None:
        result = self._run("rev-parse", "--show-toplevel", allowed=(0, 128))
        if result.returncode != 0:
            raise GitCommandError(
                "Git cannot open the repository; it may be damaged, or owned by "
                "another user"
            )
        reported = os.fsdecode(_strip_newline(result.stdout))
        try:
            same = os.path.samefile(reported, self.root)
        except OSError:
            same = False
        if not same:
            raise UnsupportedSourceLayoutError(
                "the Git working tree is configured to be in another directory"
            )

    def _commit(self) -> str:
        result = self._run(
            "rev-parse", "--verify", "--quiet", "HEAD^{commit}", allowed=(0, 1, 128)
        )
        if result.returncode != 0:
            raise GitCommandError("the repository has no readable HEAD commit")
        commit = _strip_newline(result.stdout)
        if not _OBJECT_ID.fullmatch(commit):
            raise GitOutputError("Git returned an invalid commit ID")
        return commit.decode("ascii")

    def _branch(self) -> str | None:
        result = self._run("symbolic-ref", "--quiet", "--short", "HEAD", allowed=(0, 1))
        if result.returncode == 1:
            return None
        try:
            return _strip_newline(result.stdout).decode("utf-8")
        except UnicodeDecodeError as error:
            raise GitOutputError("the branch name is not valid UTF-8") from error

    def _index(self) -> tuple[bytes, ...]:
        entries = _split(self._run("ls-files", "-z", "--stage").stdout)
        for entry in entries:
            match = _INDEX_ENTRY.fullmatch(entry)
            if match is None:
                raise GitOutputError("Git returned an invalid list of tracked files")
            if match[1] == _SUBMODULE_MODE:
                raise UnsupportedSourceLayoutError("submodules are not supported")
        return entries

    def _untracked(self) -> tuple[bytes, ...]:
        result = self._run(
            "ls-files", "-z", "--others", "--exclude-per-directory=.gitignore"
        )
        # Git skips a directory or .gitignore file that it cannot read, prints only a
        # warning, and exits with 0. Any message here can mean an incomplete list. For
        # other commands the exit code is enough: they do not search directories.
        if result.stderr:
            raise GitCommandError(
                "Git could not list all untracked files; a directory or .gitignore "
                "file may be unreadable"
            )
        paths = _split(result.stdout)
        # Git lists a nested repository as a directory and omits its contents.
        if any(path.endswith(b"/") for path in paths):
            raise UnsupportedSourceLayoutError("nested repositories are not supported")
        return paths

    def _state(self, untracked: bool) -> tuple[DirtyState, tuple[DirtyReason, ...]]:
        reasons: set[DirtyReason] = {"untracked_files"} if untracked else set()
        unknown = False
        try:
            if self._has_hidden_entries():
                reasons.add("hidden_index_entries")
                unknown = True
            reasons |= self._changes()
        except (GitCommandError, GitOutputError):
            reasons.add("git_status_unavailable")
            unknown = True
        ordered = tuple(r for r in get_args(DirtyReason) if r in reasons)
        if unknown:
            return "unknown", ordered
        return ("dirty" if ordered else "clean"), ordered

    def _has_hidden_entries(self) -> bool:
        """Detect flags that make "git status" ignore changes to a file."""
        hidden = False
        for entry in _split(self._run("ls-files", "-z", "-v").stdout):
            tag, separator = entry[:1], entry[1:2]
            if separator != b" " or tag.upper() not in b"HSMRCK":
                raise GitOutputError("Git returned invalid index flags")
            # Lowercase means assume-unchanged, and "S" means skip-worktree.
            hidden = hidden or tag.islower() or tag == b"S"
        return hidden

    def _changes(self) -> set[DirtyReason]:
        filters = self._disabled_filters()
        output = self._run(
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=none",
            configuration=filters,
        ).stdout
        return parse_status(output)

    def _disabled_filters(self) -> dict[str, str]:
        """Override every configured filter, because "git status" can run them."""
        result = self._run(
            "config",
            "--null",
            "--name-only",
            "--get-regexp",
            r"^filter\.",
            allowed=(0, 1),
        )
        overrides = {}
        for name in _split(result.stdout):
            driver = os.fsdecode(name).rpartition(".")[0]
            overrides[f"{driver}.clean"] = ""
            overrides[f"{driver}.smudge"] = ""
            overrides[f"{driver}.process"] = ""
            overrides[f"{driver}.required"] = "false"
        return overrides

    def _run(
        self,
        *arguments: str,
        allowed: Iterable[int] = (0,),
        configuration: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        # Git finds the root by its path, so make sure that it is still the same one.
        self.pinned.check()
        # Variables hold any configuration name exactly; "-c" would misread "=".
        settings = {**_CONFIGURATION, **(configuration or {})}
        environment = {**_ENVIRONMENT, "GIT_CONFIG_COUNT": str(len(settings))}
        for number, (key, value) in enumerate(settings.items()):
            environment[f"GIT_CONFIG_KEY_{number}"] = key
            environment[f"GIT_CONFIG_VALUE_{number}"] = value
        command = f"git {arguments[0]}"
        try:
            result = _execute([self._executable, *arguments], self.root, environment)
        except subprocess.TimeoutExpired:
            raise GitCommandError(f"'{command}' took too long") from None
        except OSError:
            raise GitCommandError(f"'{command}' could not be started") from None
        except _OutputLimitExceeded:
            raise GitOutputError(f"'{command}' returned too much output") from None
        if result.returncode not in allowed:
            raise GitCommandError(
                f"'{command}' failed with exit code {result.returncode}"
            )
        return result


class _OutputLimitExceeded(Exception):
    """A program wrote more than PROOF is prepared to keep."""


def _execute(
    arguments: list[str], directory: Path, environment: dict[str, str]
) -> subprocess.CompletedProcess[bytes]:
    """Run a program like subprocess.run(), but stop it if it writes too much.

    Both pipes are read as data arrives, so a full pipe cannot block the program.
    """
    deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
    stdout, stderr = bytearray(), bytearray()
    with (
        subprocess.Popen(
            arguments,
            cwd=directory,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        ) as process,
        selectors.DefaultSelector() as selector,
    ):
        assert process.stdout is not None and process.stderr is not None
        try:
            selector.register(
                process.stdout, selectors.EVENT_READ, (stdout, GIT_OUTPUT_LIMIT)
            )
            selector.register(
                process.stderr, selectors.EVENT_READ, (stderr, GIT_ERROR_LIMIT)
            )
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(arguments, GIT_TIMEOUT_SECONDS)
                for key, _ in selector.select(remaining):
                    output, limit = key.data
                    chunk = os.read(key.fd, _READ_BYTES)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    elif len(output) + len(chunk) > limit:
                        raise _OutputLimitExceeded
                    else:
                        output += chunk
            process.wait(max(0.0, deadline - time.monotonic()))
        finally:
            # No effect if it has ended. Leaving "with" closes the pipes and reaps it.
            process.kill()
    return subprocess.CompletedProcess(
        arguments, process.returncode, bytes(stdout), bytes(stderr)
    )


def parse_status(output: bytes) -> set[DirtyReason]:
    """Parse "git status --porcelain=v1 -z" into reasons, without keeping names."""
    reasons: set[DirtyReason] = set()
    fields = iter(_split(output))
    for field in fields:
        code, separator, path = field[:2], field[2:3], field[3:]
        if separator != b" " or not path:
            raise GitOutputError("Git returned an invalid status")
        if code in _CONFLICTS:
            reasons.add("conflicts")
            continue
        columns = [code[:1], code[1:]]
        found = {_STATUS_REASONS.get(column) for column in columns if column != b" "}
        if not found or None in found:
            raise GitOutputError("Git returned an unknown status")
        reasons |= {reason for reason in found if reason is not None}
        # A rename or copy is followed by the original path.
        if "renamed_or_copied" in found and not next(fields, b""):
            raise GitOutputError("Git returned an incomplete status")
    return reasons


def sanitize_remote_url(raw: bytes) -> str | None:
    """Keep only the scheme, host, port, and path of an HTTPS or SSH URL.

    Returns None for everything else, including URLs in which part of a credential
    could be mistaken for the host or path.
    """
    try:
        text = raw.decode("ascii")
        if "://" not in text:
            return _sanitize_scp_url(text)
        parts = urlsplit(text)
        scheme, host, port = parts.scheme, parts.hostname or "", parts.port
    except ValueError:
        return None
    rest = f"{parts.path}{parts.query}{parts.fragment}"
    if scheme not in ("https", "ssh") or "@" in rest:
        return None
    if not _URL_HOST.fullmatch(host) or not _URL_PATH.fullmatch(parts.path):
        return None
    return f"{scheme}://{host}{f':{port}' if port is not None else ''}{parts.path}"


def _sanitize_scp_url(text: str) -> str | None:
    match = _SCP_URL.fullmatch(text)
    # A single letter before the colon is a Windows drive.
    if match is None or len(match[1]) == 1:
        return None
    host, path = match[1], match[2]
    if not _URL_HOST.fullmatch(host) or not _URL_PATH.fullmatch(path):
        return None
    return f"ssh://{host.lower()}/{path.removeprefix('/')}"


def _find_root(project: Path) -> Path:
    try:
        directory = project.resolve(strict=True)
        if not directory.is_dir():
            raise NotGitRepositoryError("the project is not a directory")
        for candidate in (directory, *directory.parents):
            if os.path.lexists(candidate / ".git"):
                return candidate
    except (OSError, ValueError, RuntimeError) as error:
        raise NotGitRepositoryError("the project directory cannot be read") from error
    raise NotGitRepositoryError("the project is not in a Git working tree")


def _split(output: bytes) -> tuple[bytes, ...]:
    """Split NUL-terminated records."""
    if not output:
        return ()
    if not output.endswith(b"\0"):
        raise GitOutputError("Git returned incomplete output")
    return tuple(output[:-1].split(b"\0"))


def _strip_newline(output: bytes) -> bytes:
    return output.removesuffix(b"\n")
