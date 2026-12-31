"""The proof-source-tree-v1 fingerprint.

See docs/specifications/proof-source-tree-v1.md. The encoding must never change;
a different definition needs a new algorithm identifier.
"""

import errno
import hashlib
import os
import stat
import struct
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from proof.config.errors import quote
from proof.identity.errors import (
    SourceChangedDuringFingerprintError,
    SourceFingerprintError,
    UnsafePathError,
    UnsupportedFileTypeError,
    UnsupportedPathEncodingError,
    UnsupportedPlatformError,
    UnsupportedSourceLayoutError,
)
from proof.identity.models import SourceFingerprint

ALGORITHM: Literal["proof-source-tree-v1"] = "proof-source-tree-v1"
CHUNK_BYTES = 1024 * 1024

_DOMAIN = b"PROOF-SOURCE-TREE-V1\0"
_REQUIRED_FLAGS = ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")
# Opening a path that is missing, or that is no longer what it was, gives these.
_REPLACED = frozenset(
    {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENXIO, errno.EOPNOTSUPP}
)

type _Signature = tuple[int, ...]


@dataclass(frozen=True, slots=True)
class SourceEntry:
    """One file or symbolic link in canonical form."""

    path: bytes
    kind: Literal[b"F", b"L"]
    executable: bool
    size: int
    digest: bytes


def encode_entries(entries: Collection[SourceEntry]) -> Iterator[bytes]:
    """Yield the canonical encoding piece by piece."""
    yield _DOMAIN
    yield _uint64(len(entries))
    for entry in sorted(entries, key=lambda entry: entry.path):
        yield _uint64(len(entry.path))
        yield entry.path
        yield entry.kind
        yield b"1" if entry.executable else b"0"
        yield _uint64(entry.size)
        yield entry.digest


def fingerprint_entries(entries: Collection[SourceEntry]) -> SourceFingerprint:
    """Calculate the fingerprint of already collected entries."""
    hasher = hashlib.sha256()
    for piece in encode_entries(entries):
        hasher.update(piece)
    return SourceFingerprint(
        algorithm=ALGORITHM,
        digest=hasher.hexdigest(),
        file_count=len(entries),
        byte_count=sum(entry.size for entry in entries),
    )


class PinnedRoot:
    """The directory being inspected, identified by more than its path.

    The descriptor stays open so that the system cannot give the same inode number
    to another directory that is created in its place.
    """

    def __init__(self, path: Path) -> None:
        _require_platform_support()
        self.path = path
        try:
            self._descriptor = os.open(path, _directory_flags())
        except OSError as error:
            raise _root_unavailable() from error

    def __enter__(self) -> "PinnedRoot":
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()

    def close(self) -> None:
        os.close(self._descriptor)

    def reopen(self) -> int:
        """Open the path again, refusing any other directory.

        The caller must close the returned descriptor.
        """
        try:
            descriptor = os.open(self.path, _directory_flags())
        except OSError as error:
            if error.errno in _REPLACED:
                raise _root_replaced() from error
            raise _root_unavailable() from error
        try:
            same = os.path.samestat(os.fstat(descriptor), os.fstat(self._descriptor))
            if not same:
                raise _root_replaced()
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def check(self) -> None:
        """Verify that the path still leads to the same directory."""
        os.close(self.reopen())


def fingerprint_source_tree(
    root: PinnedRoot, *, tracked: Iterable[bytes], untracked: Iterable[bytes]
) -> SourceFingerprint:
    """Read the listed paths below a directory and calculate their fingerprint.

    A missing tracked path counts as deleted. A missing untracked path means that
    the project changed after it was listed.
    """
    must_exist = frozenset(untracked)
    paths = sorted(must_exist.union(tracked))
    for path in paths:
        _validate_path(path)

    entries: list[SourceEntry] = []
    signatures: list[_Signature | None] = []
    with _Tree(root) as tree:
        for path in paths:
            status = tree.status(path)
            if status is None and path in must_exist:
                raise _changed(path)
            signatures.append(_signature(status) if status else None)
            if status:
                entries.append(tree.read(path, status))
    # Check everything again through a new descriptor, so that files changed after
    # they were read, and replaced directories, are noticed.
    with _Tree(root) as tree:
        for path, signature in zip(paths, signatures, strict=True):
            status = tree.status(path)
            if (_signature(status) if status else None) != signature:
                raise _changed(path)
    return fingerprint_entries(entries)


class _Tree:
    """Access to files below a root without ever following a symbolic link.

    Each directory is opened relative to its parent's descriptor. Descriptors of the
    current directory and its parents stay open, so their number is limited by the
    depth of the tree.
    """

    def __init__(self, root: PinnedRoot) -> None:
        self._root = root
        self._open: list[tuple[bytes, int]] = []

    def __enter__(self) -> "_Tree":
        self._open.append((b"", self._root.reopen()))
        return self

    def __exit__(self, *exception: object) -> None:
        self._close_below(0)

    def status(self, path: bytes) -> os.stat_result | None:
        """Return the status of a file or link, or None if there is none.

        A directory is not a source entry, so it also counts as missing.
        """
        *directories, name = path.split(b"/")
        parent = self._enter(directories, path)
        if parent is None:
            return None
        status = _status_at(parent, name, path)
        if status is None or stat.S_ISDIR(status.st_mode):
            return None
        return status

    def read(self, path: bytes, status: os.stat_result) -> SourceEntry:
        """Read an entry whose status was just returned by status()."""
        name = path.rpartition(b"/")[2]
        parent = self._open[-1][1]
        if stat.S_ISLNK(status.st_mode):
            return _read_link(parent, name, path, status)
        if stat.S_ISREG(status.st_mode):
            return _read_file(parent, name, path, status)
        raise UnsupportedFileTypeError(f"{_show(path)} is a special file")

    def _enter(self, directories: list[bytes], path: bytes) -> int | None:
        """Open the directory containing a path, reusing open parents."""
        shared = 0
        for (name, _), wanted in zip(self._open[1:], directories, strict=False):
            if name != wanted:
                break
            shared += 1
        self._close_below(shared + 1)
        for name in directories[shared:]:
            parent = self._open[-1][1]
            try:
                descriptor = os.open(name, _directory_flags(), dir_fd=parent)
            except OSError as error:
                if error.errno in _REPLACED:
                    return None
                raise _unreadable(path) from error
            self._open.append((name, descriptor))
            # Git does not report a repository inside a tracked directory.
            if _status_at(descriptor, b".git", path) is not None:
                raise UnsupportedSourceLayoutError(
                    "nested repositories are not supported"
                )
        return self._open[-1][1]

    def _close_below(self, depth: int) -> None:
        while len(self._open) > depth:
            os.close(self._open.pop()[1])


def _status_at(parent: int, name: bytes, path: bytes) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise _unreadable(path) from error


def _read_link(
    parent: int, name: bytes, path: bytes, status: os.stat_result
) -> SourceEntry:
    try:
        target = os.readlink(name, dir_fd=parent)
    except OSError as error:
        raise _changed(path) from error
    after = _status_at(parent, name, path)
    if after is None or _signature(after) != _signature(status):
        raise _changed(path)
    _require_utf8(target, "a symbolic link target")
    return SourceEntry(path, b"L", False, len(target), hashlib.sha256(target).digest())


def _read_file(
    parent: int, name: bytes, path: bytes, status: os.stat_result
) -> SourceEntry:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    try:
        descriptor = os.open(name, flags, dir_fd=parent)
    except OSError as error:
        if error.errno in _REPLACED:
            raise _changed(path) from error
        raise _unreadable(path) from error
    try:
        # The opened file must be the regular file that was examined.
        if _signature(os.fstat(descriptor)) != _signature(status):
            raise _changed(path)
        hasher = hashlib.sha256()
        size = 0
        # Ask for one byte more than should be left. It shows that the file has grown,
        # and reading stops there, however fast the file keeps growing.
        while chunk := os.read(descriptor, min(CHUNK_BYTES, status.st_size - size + 1)):
            size += len(chunk)
            if size > status.st_size:
                raise _changed(path)
            hasher.update(chunk)
        if _signature(os.fstat(descriptor)) != _signature(status):
            raise _changed(path)
    except OSError as error:
        raise _unreadable(path) from error
    finally:
        os.close(descriptor)
    if size != status.st_size:
        raise _changed(path)
    executable = bool(status.st_mode & stat.S_IXUSR)
    return SourceEntry(path, b"F", executable, size, hasher.digest())


def _signature(status: os.stat_result) -> _Signature:
    """Metadata that changes when a file is modified or replaced."""
    return (
        status.st_dev,
        status.st_ino,
        status.st_mode,
        status.st_size,
        status.st_mtime_ns,
        status.st_ctime_ns,
    )


def _validate_path(path: bytes) -> None:
    _require_utf8(path, "a file name")
    components = path.split(b"/")
    if b"\0" in path or any(part in (b"", b".", b"..") for part in components):
        raise UnsafePathError(f"{_show(path)} is not a safe relative path")
    if any(part.lower() == b".git" for part in components):
        raise UnsafePathError(f"{_show(path)} is inside a Git directory")


def _require_utf8(value: bytes, description: str) -> None:
    try:
        value.decode("utf-8")
    except UnicodeDecodeError as error:
        raise UnsupportedPathEncodingError(
            f"{description} is not valid UTF-8"
        ) from error


def _require_platform_support() -> None:
    supported = (
        all(hasattr(os, flag) for flag in _REQUIRED_FLAGS)
        and {os.open, os.stat, os.readlink} <= os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
    )
    if not supported:
        raise UnsupportedPlatformError(
            "this platform cannot read files without following symbolic links"
        )


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK


def _uint64(value: int) -> bytes:
    return struct.pack(">Q", value)


def _show(path: bytes) -> str:
    return quote(path.decode("utf-8", "backslashreplace"))


def _root_unavailable() -> SourceFingerprintError:
    return SourceFingerprintError("the repository root cannot be opened")


def _root_replaced() -> SourceChangedDuringFingerprintError:
    return SourceChangedDuringFingerprintError(
        "the repository root was replaced while the project was being inspected"
    )


def _changed(path: bytes) -> SourceChangedDuringFingerprintError:
    return SourceChangedDuringFingerprintError(
        f"{_show(path)} changed while the project was being inspected"
    )


def _unreadable(path: bytes) -> SourceFingerprintError:
    return SourceFingerprintError(f"{_show(path)} cannot be read")
