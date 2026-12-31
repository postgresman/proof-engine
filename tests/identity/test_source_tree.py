"""Tests for the proof-source-tree-v1 fingerprint."""

import hashlib
import os
import socket
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from proof.identity import source_tree
from proof.identity.errors import (
    SourceChangedDuringFingerprintError,
    SourceFingerprintError,
    UnsafePathError,
    UnsupportedFileTypeError,
    UnsupportedPathEncodingError,
    UnsupportedPlatformError,
    UnsupportedSourceLayoutError,
)
from proof.identity.source_tree import (
    CHUNK_BYTES,
    PinnedRoot,
    SourceEntry,
    SourceFingerprint,
    encode_entries,
)

VECTOR_DIGEST = "b6ff39a357cd8f34876ca6f56f33354ac679188b9a951117eb40fe72983c1b37"
# Deliberately not in canonical order.
VECTOR = [
    ("z.txt", "F0", b"hello\n"),
    ("é.txt", "F0", b"x"),
    ("link", "L0", b"z.txt"),
    ("bin/run", "F1", b"#!/bin/sh\n"),
    ("B.txt", "F0", b""),
]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "root"
    path.mkdir()
    return path


def fingerprint_source_tree(
    root: Path, *, tracked: list[bytes], untracked: list[bytes]
) -> SourceFingerprint:
    with PinnedRoot(root) as pinned:
        return source_tree.fingerprint_source_tree(
            pinned, tracked=tracked, untracked=untracked
        )


def write_vector(root: Path) -> None:
    for name, kind, content in VECTOR:
        path = root / name
        path.parent.mkdir(exist_ok=True)
        if kind == "L0":
            path.symlink_to(content.decode())
        else:
            path.write_bytes(content)
            path.chmod(0o755 if kind == "F1" else 0o644)


def digest(root: Path, *names: str) -> str:
    paths = [os.fsencode(name) for name in names]
    return fingerprint_source_tree(root, tracked=[], untracked=paths).digest


# --- Encoding


def test_known_vector_from_files(root: Path) -> None:
    write_vector(root)

    result = fingerprint_source_tree(
        root, tracked=[name.encode() for name, *_ in VECTOR], untracked=[]
    )

    assert result.algorithm == "proof-source-tree-v1"
    assert result.digest == VECTOR_DIGEST
    assert result.file_count == 5
    assert result.byte_count == 22


def test_known_vector_encoding() -> None:
    entries = [
        SourceEntry(
            path=name.encode(),
            kind=b"L" if kind[0] == "L" else b"F",
            executable=kind[1] == "1",
            size=len(content),
            digest=hashlib.sha256(content).digest(),
        )
        for name, kind, content in VECTOR
    ]

    encoded = b"".join(encode_entries(entries))

    def row(name: bytes, kind: bytes, content: bytes) -> bytes:
        return (
            len(name).to_bytes(8, "big")
            + name
            + kind
            + len(content).to_bytes(8, "big")
            + hashlib.sha256(content).digest()
        )

    assert encoded == (
        b"PROOF-SOURCE-TREE-V1\x00"
        + b"\x00\x00\x00\x00\x00\x00\x00\x05"
        + row(b"B.txt", b"\x46\x30", b"")
        + row(b"bin/run", b"\x46\x31", b"#!/bin/sh\n")
        + row(b"link", b"\x4c\x30", b"z.txt")
        + row(b"z.txt", b"\x46\x30", b"hello\n")
        + row(b"\xc3\xa9.txt", b"\x46\x30", b"x")
    )
    assert len(encoded) == 306
    assert hashlib.sha256(encoded).hexdigest() == VECTOR_DIGEST


def test_empty_source_tree(root: Path) -> None:
    expected = hashlib.sha256(b"PROOF-SOURCE-TREE-V1\0" + bytes(8)).hexdigest()

    assert digest(root) == expected


# --- Determinism


def test_independent_of_location_order_time_and_directory(
    tmp_path: Path, root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_vector(root)
    names = [name for name, *_ in VECTOR]
    other = tmp_path / "deep" / "other"
    other.mkdir(parents=True)
    (other / "bin").mkdir()
    for name, kind, content in reversed(VECTOR):
        if kind == "L0":
            (other / name).symlink_to(content.decode())
        else:
            (other / name).write_bytes(content)
            (other / name).chmod(0o700 if kind == "F1" else 0o600)
            os.utime(other / name, (1, 1))
            os.chown(other / name, -1, [os.getgid(), *os.getgroups()][-1])
    monkeypatch.chdir(tmp_path)

    assert digest(root, *names) == VECTOR_DIGEST
    assert digest(other, *reversed(names), *names) == VECTOR_DIGEST
    # Replacing a file gives it a new inode.
    (root / "copy").write_bytes(b"hello\n")
    (root / "copy").replace(root / "z.txt")
    assert digest(root, *names) == VECTOR_DIGEST


def test_every_included_property_changes_the_digest(root: Path) -> None:
    file, link = root / "file", root / "link"
    file.write_bytes(b"one")
    link.symlink_to("one")
    digests = [digest(root, "file", "link")]

    def record(*names: str) -> None:
        digests.append(digest(root, *names))

    file.write_bytes(b"two")
    record("file", "link")
    file.chmod(0o755)
    record("file", "link")
    link.unlink()
    link.symlink_to("two")
    record("file", "link")
    link.unlink()
    link.write_bytes(b"two")
    record("file", "link")
    file.rename(root / "renamed")
    record("renamed", "link")
    record("renamed")

    assert len(set(digests)) == len(digests) == 7


def test_only_the_owner_execute_bit_counts(root: Path) -> None:
    (root / "f").touch(mode=0o644)
    plain = digest(root, "f")
    (root / "f").chmod(0o655)
    assert digest(root, "f") == plain
    (root / "f").chmod(0o744)
    assert digest(root, "f") != plain


def test_case_and_unicode_form_are_preserved() -> None:
    def encoded(name: str) -> bytes:
        return b"".join(
            encode_entries([SourceEntry(name.encode(), b"F", False, 0, b"")])
        )

    assert len({encoded(name) for name in ("a", "A", "\u00e9", "e\u0301")}) == 4


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        (
            ["\u00e9"],
            "eed8cc5bde9f5f8a0e436f75f8d92c4e11dee92b8d88333ec7b01c4ae1bff4a7",
        ),
        (
            ["e\u0301"],
            "f82c0da425b290350fd096014d1ede00ccaed98b82a26e4e478d357299de8570",
        ),
        (
            ["\u00e9", "e\u0301"],
            "2fb0d4286ca5e7da698abcd32efb04c87587996e1450619094251498a54e4469",
        ),
    ],
    ids=["composed", "decomposed", "both"],
)
def test_unicode_form_vectors(names: list[str], expected: str) -> None:
    """The digests were calculated from the specification, without this code."""
    content = hashlib.sha256(b"x").digest()
    entries = [SourceEntry(name.encode(), b"F", False, 1, content) for name in names]

    assert source_tree.fingerprint_entries(entries).digest == expected


def test_hard_links_are_separate_entries(root: Path) -> None:
    (root / "a").write_bytes(b"x")
    (root / "b").hardlink_to(root / "a")

    result = fingerprint_source_tree(root, tracked=[b"a", b"b"], untracked=[])

    assert (result.file_count, result.byte_count) == (2, 2)


def test_unusual_file_names(root: Path) -> None:
    names = ["with space", "tab\there", 'quote"', "new\nline", "back\\slash", "-rf"]
    for name in names:
        (root / name).write_text(name)

    result = fingerprint_source_tree(
        root, tracked=[name.encode() for name in names], untracked=[]
    )

    assert result.file_count == len(names)


# --- Deleted files and links


def test_missing_tracked_file_is_absent(root: Path) -> None:
    (root / "kept").touch()
    (root / "became-directory").mkdir()

    result = fingerprint_source_tree(
        root,
        tracked=[b"kept", b"deleted", b"became-directory", b"no/such/dir", b"kept/x"],
        untracked=[],
    )

    assert result.digest == digest(root, "kept")


@pytest.mark.parametrize("name", ["missing", "directory", "missing/file"])
def test_missing_untracked_file_is_a_change(root: Path, name: str) -> None:
    (root / "directory").mkdir()

    with pytest.raises(SourceChangedDuringFingerprintError):
        digest(root, name)


def opened_inodes(monkeypatch: pytest.MonkeyPatch) -> set[int]:
    """Record the inode of everything the fingerprint opens."""
    inodes: set[int] = set()
    real_open = os.open

    def recording_open(*args, **kwargs) -> int:
        descriptor = real_open(*args, **kwargs)
        inodes.add(os.fstat(descriptor).st_ino)
        return descriptor

    # The platform check compares function identities.
    monkeypatch.setattr(source_tree, "_require_platform_support", lambda: None)
    monkeypatch.setattr(source_tree.os, "open", recording_open)
    return inodes


def test_links_are_never_followed(
    tmp_path: Path, root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "secret"
    outside.write_text("secret")
    (root / "inside").write_text("inside")
    (root / "to-outside").symlink_to(outside)
    (root / "to-inside").symlink_to("inside")
    (root / "loop").symlink_to("loop")
    (root / "to-directory").symlink_to(tmp_path)
    inodes = opened_inodes(monkeypatch)

    result = fingerprint_source_tree(
        root,
        tracked=[b"to-outside", b"to-inside", b"loop", b"to-directory"],
        untracked=[],
    )

    assert result.file_count == 4
    assert inodes == {root.stat().st_ino}


def test_file_behind_a_linked_directory_is_absent(
    tmp_path: Path, root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_text("secret")
    (root / "d").symlink_to(outside)
    inodes = opened_inodes(monkeypatch)

    result = fingerprint_source_tree(root, tracked=[b"d/f"], untracked=[])

    assert result.file_count == 0
    assert inodes == {root.stat().st_ino}


# --- Rejected input


@pytest.mark.parametrize(
    "path",
    [b"", b"/etc/passwd", b"a//b", b"a/", b".", b"./a", b"..", b"a/../../b", b"a\0b"]
    + [b".git/config", b"a/.GIT/x"],
)
def test_unsafe_paths_are_rejected(root: Path, path: bytes) -> None:
    with pytest.raises(UnsafePathError):
        fingerprint_source_tree(root, tracked=[path], untracked=[])


def test_invalid_utf8_path_is_rejected(root: Path) -> None:
    with pytest.raises(UnsupportedPathEncodingError, match="file name"):
        fingerprint_source_tree(root, tracked=[b"bad\xff"], untracked=[])


def test_invalid_utf8_link_target_is_rejected(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (root / "link").symlink_to("target")
    # Some file systems refuse to store such a target.
    monkeypatch.setattr(source_tree.os, "readlink", lambda *a, **k: b"bad\xff")
    monkeypatch.setattr(source_tree, "_require_platform_support", lambda: None)

    with pytest.raises(UnsupportedPathEncodingError, match="link target"):
        digest(root, "link")


def test_special_files_are_rejected(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.mkfifo(root / "fifo")
    monkeypatch.chdir(root)  # Socket paths have a short length limit.
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("socket")
        for name in ("fifo", "socket"):
            with pytest.raises(UnsupportedFileTypeError, match="special file"):
                digest(root, name)


@pytest.mark.parametrize("empty", [True, False])
def test_repository_inside_a_directory_is_rejected(root: Path, empty: bool) -> None:
    (root / "d").mkdir()
    (root / "d/f").touch()
    if empty:
        (root / "d/.git").touch()
    else:
        (root / "d/.git").mkdir()

    with pytest.raises(UnsupportedSourceLayoutError, match="nested"):
        fingerprint_source_tree(root, tracked=[b"d/f"], untracked=[])


@pytest.mark.skipif(os.geteuid() == 0, reason="permissions do not apply to root")
@pytest.mark.parametrize("target", ["d/f", "d", "."])
def test_unreadable_source_is_an_error(root: Path, target: str) -> None:
    (root / "d").mkdir()
    (root / "d/f").touch()
    path = root / target
    mode = path.stat().st_mode
    path.chmod(0)
    try:
        with pytest.raises(SourceFingerprintError, match="cannot be") as caught:
            digest(root, "d/f")
    finally:
        path.chmod(mode)
    assert str(root) not in str(caught.value)


@pytest.mark.skipif(os.geteuid() == 0, reason="permissions do not apply to root")
def test_directory_without_search_permission_is_an_error(root: Path) -> None:
    (root / "f").touch()
    root.chmod(0o600)
    try:
        with pytest.raises(SourceFingerprintError, match="'f' cannot be read"):
            digest(root, "f")
    finally:
        root.chmod(0o700)


def test_long_names_are_shortened_in_errors(root: Path) -> None:
    with pytest.raises(SourceChangedDuringFingerprintError) as caught:
        digest(root, "\x1b" + "x" * 200)

    assert "\x1b" not in str(caught.value)
    assert len(str(caught.value)) < 200


def test_platform_without_safeguards_is_rejected(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source_tree, "_REQUIRED_FLAGS", ("O_MISSING",))

    with pytest.raises(UnsupportedPlatformError):
        digest(root)


# --- Changes during the run


@contextmanager
def before_call(
    monkeypatch: pytest.MonkeyPatch,
    function: str,
    action: Callable[[], None],
    *,
    name: bytes | None = None,
    after: bool = False,
) -> Iterator[None]:
    """Run an action once, just before or after a matching call to os.<function>."""
    real = getattr(os, function)
    done = False

    def wrapper(*args, **kwargs):
        nonlocal done
        run = not done and (name is None or args[0] == name)
        done = done or run
        if run and not after:
            action()
        result = real(*args, **kwargs)
        if run and after:
            action()
        return result

    monkeypatch.setattr(source_tree, "_require_platform_support", lambda: None)
    with monkeypatch.context() as patch:
        patch.setattr(source_tree.os, function, wrapper)
        yield
    assert done


@pytest.fixture
def swapped(tmp_path: Path, root: Path) -> tuple[Callable[[], None], int]:
    """An action that replaces root/d with a link to a directory outside."""
    (root / "d").mkdir()
    (root / "d/f").write_text("original")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_text("secret")

    def swap() -> None:
        (root / "d").rename(root / "old")
        (root / "d").symlink_to(outside)

    return swap, (outside / "f").stat().st_ino


@pytest.mark.parametrize("after", [False, True])
@pytest.mark.parametrize("tracked", [False, True])
def test_directory_replaced_by_link(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    swapped: tuple[Callable[[], None], int],
    after: bool,
    tracked: bool,
) -> None:
    swap, secret = swapped
    inodes = opened_inodes(monkeypatch)
    paths: dict[str, list[bytes]] = {
        "tracked": [b"d/f"] if tracked else [],
        "untracked": [] if tracked else [b"d/f"],
    }

    with before_call(monkeypatch, "open", swap, name=b"d", after=after):
        if tracked and not after:
            # Indistinguishable from a deletion here; the second Git query of
            # inspect_project() notices the difference.
            assert fingerprint_source_tree(root, **paths).file_count == 0
        else:
            with pytest.raises(SourceChangedDuringFingerprintError):
                fingerprint_source_tree(root, **paths)

    assert secret not in inodes


def test_directory_replaced_and_restored(
    root: Path, monkeypatch: pytest.MonkeyPatch, swapped
) -> None:
    swap, _ = swapped
    real_open = os.open
    calls = 0

    def flickering_open(path, *args, **kwargs) -> int:
        nonlocal calls
        calls += path == b"d"
        if path == b"d" and calls == 1:
            swap()
            try:
                return real_open(path, *args, **kwargs)
            finally:
                (root / "d").unlink()
                (root / "old").rename(root / "d")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(source_tree, "_require_platform_support", lambda: None)
    monkeypatch.setattr(source_tree.os, "open", flickering_open)

    with pytest.raises(SourceChangedDuringFingerprintError):
        fingerprint_source_tree(root, tracked=[b"d/f"], untracked=[])


@pytest.mark.parametrize("replacement", ["link", "fifo", "file", "nothing", "socket"])
def test_file_replaced_before_opening(
    tmp_path: Path, root: Path, monkeypatch: pytest.MonkeyPatch, replacement: str
) -> None:
    (root / "f").write_text("original")
    (tmp_path / "secret").write_text("secret")
    monkeypatch.chdir(root)

    def replace() -> None:
        (root / "f").unlink()
        if replacement == "link":
            (root / "f").symlink_to(tmp_path / "secret")
        elif replacement == "fifo":
            os.mkfifo(root / "f")
        elif replacement == "file":
            (root / "f").write_text("replaced")
        elif replacement == "socket":
            with socket.socket(socket.AF_UNIX) as server:
                server.bind("f")

    with (
        before_call(monkeypatch, "open", replace, name=b"f"),
        pytest.raises(SourceChangedDuringFingerprintError),
    ):
        digest(root, "f")


@pytest.mark.parametrize("change", ["append", "overwrite", "touch", "chmod"])
def test_file_changed_while_reading(
    root: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    path = root / "f"
    path.write_text("original")
    os.utime(path, (1, 1))

    def modify() -> None:
        if change == "append":
            with path.open("a") as file:
                file.write("more")
        elif change == "overwrite":
            path.write_text("replaced")
        elif change == "touch":
            path.touch()
        else:
            path.chmod(0o755)

    with (
        before_call(monkeypatch, "read", modify, after=True),
        pytest.raises(SourceChangedDuringFingerprintError),
    ):
        digest(root, "f")


@pytest.mark.parametrize("moment", ["before opening", "while reading"])
def test_each_file_read_detects_changes_itself(
    root: Path, monkeypatch: pytest.MonkeyPatch, moment: str
) -> None:
    """The final check of the whole tree would hide a missing check here."""
    path = root / "f"
    path.write_text("original")

    def modify() -> None:
        path.write_text("replaced")  # The same length.
        os.utime(path, (1, 1))

    with PinnedRoot(root) as pinned, source_tree._Tree(pinned) as tree:
        status = tree.status(b"f")
        assert status is not None
        function = "open" if moment == "before opening" else "read"
        if function == "open":
            # A replaced file must not even be read.
            monkeypatch.setattr(
                source_tree.os, "read", lambda *args: pytest.fail("file was read")
            )
        with (
            before_call(monkeypatch, function, modify, after=function == "read"),
            pytest.raises(SourceChangedDuringFingerprintError),
        ):
            tree.read(b"f", status)


def test_inconsistent_file_size_is_a_change(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (root / "f").write_text("content")
    monkeypatch.setattr(source_tree.os, "read", lambda descriptor, size: b"")

    with pytest.raises(SourceChangedDuringFingerprintError):
        digest(root, "f")


def test_file_changed_after_reading_is_noticed(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (root / "a").write_text("original")
    (root / "b").touch()

    with (
        before_call(
            monkeypatch,
            "open",
            lambda: (root / "a").write_text("replaced") and None,
            name=b"b",
        ),
        pytest.raises(SourceChangedDuringFingerprintError, match="'a' changed"),
    ):
        digest(root, "a", "b")


@pytest.mark.parametrize("after", [False, True])
@pytest.mark.parametrize("removed", [False, True])
def test_link_changed_while_reading(
    root: Path, monkeypatch: pytest.MonkeyPatch, after: bool, removed: bool
) -> None:
    (root / "link").symlink_to("one")

    def replace() -> None:
        (root / "link").unlink()
        if not removed:
            (root / "link").symlink_to("two")

    with (
        before_call(monkeypatch, "readlink", replace, after=after),
        pytest.raises(SourceChangedDuringFingerprintError),
    ):
        digest(root, "link")


# --- Resources


def test_content_is_read_in_bounded_chunks(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = b"0123456789abcdef" * (CHUNK_BYTES // 16) * 2 + b"end"
    (root / "large").write_bytes(content)
    requested: list[int] = []
    real_read = os.read

    def recording_read(descriptor: int, size: int) -> bytes:
        requested.append(size)
        return real_read(descriptor, size)

    monkeypatch.setattr(source_tree.os, "read", recording_read)
    result = fingerprint_source_tree(root, tracked=[b"large"], untracked=[])

    assert result.byte_count == len(content)
    assert len(requested) >= 4
    assert max(requested) == 1024 * 1024


@pytest.mark.parametrize("size", [0, 1, 10, CHUNK_BYTES, CHUNK_BYTES + 1])
def test_reading_a_growing_file_stops(
    root: Path, monkeypatch: pytest.MonkeyPatch, size: int
) -> None:
    """The file grows before every read, so its end is never reached."""
    path = root / "f"
    path.write_bytes(b"x" * size)
    consumed = 0
    real_read = os.read

    def read_after_growth(descriptor: int, wanted: int) -> bytes:
        nonlocal consumed
        assert consumed <= size, "reading continues after the original size"
        with path.open("ab") as file:
            file.write(b"y" * 2 * CHUNK_BYTES)
        chunk = real_read(descriptor, wanted)
        consumed += len(chunk)
        return chunk

    monkeypatch.setattr(source_tree.os, "read", read_after_growth)

    with pytest.raises(SourceChangedDuringFingerprintError, match="'f' changed"):
        digest(root, "f")

    assert consumed == size + 1


def test_growth_is_noticed_without_metadata(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even if the metadata never changed, additional content would be an error."""
    (root / "f").write_bytes(b"x" * 10)
    monkeypatch.setattr(source_tree.os, "read", lambda descriptor, size: b"x" * size)

    with pytest.raises(SourceChangedDuringFingerprintError, match="'f' changed"):
        digest(root, "f")


@pytest.mark.parametrize("remaining", [0, 4])
def test_truncated_file_is_a_change(
    root: Path, monkeypatch: pytest.MonkeyPatch, remaining: int
) -> None:
    path = root / "f"
    path.write_bytes(b"x" * 10)

    with (
        before_call(monkeypatch, "read", lambda: os.truncate(path, remaining)),
        pytest.raises(SourceChangedDuringFingerprintError, match="'f' changed"),
    ):
        digest(root, "f")


@pytest.mark.parametrize("failure", [None, "read", "layout", "root"])
def test_descriptors_are_closed(
    root: Path, monkeypatch: pytest.MonkeyPatch, failure: str | None
) -> None:
    names = ["a/b/c/one", "a/b/two", "a/x/three", "four"]
    for name in names:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(name)
    if failure == "layout":
        (root / "a/x/.git").touch()
    opened: list[int] = []
    closed: list[int] = []
    real_open, real_close = os.open, os.close

    def recording_open(*args, **kwargs) -> int:
        opened.append(real_open(*args, **kwargs))
        return opened[-1]

    def recording_close(descriptor: int) -> None:
        closed.append(descriptor)
        real_close(descriptor)

    def failing_read(descriptor: int, size: int) -> bytes:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(source_tree, "_require_platform_support", lambda: None)
    monkeypatch.setattr(source_tree.os, "open", recording_open)
    monkeypatch.setattr(source_tree.os, "close", recording_close)
    if failure == "read":
        monkeypatch.setattr(source_tree.os, "read", failing_read)
    if failure == "root":
        monkeypatch.setattr(source_tree.os.path, "samestat", lambda a, b: False)

    if failure:
        with pytest.raises((SourceFingerprintError, UnsupportedSourceLayoutError)):
            digest(root, *names)
    else:
        digest(root, *names)

    assert opened
    assert sorted(opened) == sorted(closed)


# --- The repository root


@pytest.mark.parametrize("replacement", ["directory", "link", "file", "nothing"])
def test_replaced_root_is_refused(root: Path, tmp_path: Path, replacement: str) -> None:
    (root / "f").write_text("original")
    other = tmp_path / "other"
    other.mkdir()
    (other / "f").write_text("secret")

    with PinnedRoot(root) as pinned:
        pinned.check()
        root.rename(tmp_path / "old")
        if replacement == "directory":
            other.rename(root)
        elif replacement == "link":
            root.symlink_to(other)
        elif replacement == "file":
            root.touch()

        with pytest.raises(SourceChangedDuringFingerprintError, match="root") as caught:
            pinned.check()
        with pytest.raises(SourceChangedDuringFingerprintError, match="root"):
            source_tree.fingerprint_source_tree(pinned, tracked=[b"f"], untracked=[])

    assert str(tmp_path) not in str(caught.value)


def test_recreated_root_is_refused(root: Path) -> None:
    """The open descriptor prevents the inode number from being used again."""
    with PinnedRoot(root) as pinned:
        root.rmdir()
        root.mkdir()

        with pytest.raises(SourceChangedDuringFingerprintError, match="root"):
            pinned.check()


def test_original_root_is_accepted_after_a_rename(root: Path, tmp_path: Path) -> None:
    with PinnedRoot(root) as pinned:
        root.rename(tmp_path / "moved")
        (tmp_path / "moved").rename(root)
        pinned.check()


def test_root_that_becomes_unreadable_is_an_error(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def denied(*args, **kwargs) -> int:
        raise PermissionError(13, "Permission denied", str(root))

    with PinnedRoot(root) as pinned, monkeypatch.context() as patch:
        patch.setattr(source_tree.os, "open", denied)
        with pytest.raises(SourceFingerprintError, match="cannot be opened"):
            pinned.check()


def test_root_replaced_between_the_two_passes(root: Path, tmp_path: Path) -> None:
    (root / "f").write_text("original")

    def replace() -> None:
        root.rename(tmp_path / "old")
        root.mkdir()
        os.link(tmp_path / "old/f", root / "f")

    class ReplacedLater(PinnedRoot):
        opened = 0

        def reopen(self) -> int:
            self.opened += 1
            if self.opened == 2:
                replace()
            return super().reopen()

    with (
        ReplacedLater(root) as pinned,
        pytest.raises(SourceChangedDuringFingerprintError, match="root"),
    ):
        source_tree.fingerprint_source_tree(pinned, tracked=[b"f"], untracked=[])
