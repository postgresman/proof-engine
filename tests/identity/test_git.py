"""Tests for Git facts and for isolation from malicious configuration."""

import os
import shutil
import signal
import subprocess
import sys
import time
import unicodedata
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from proof.identity import git, inspect_project
from proof.identity.errors import (
    ExecutableInsideProjectError,
    GitCommandError,
    GitOutputError,
    GitUnavailableError,
    IdentityError,
    NotGitRepositoryError,
    SourceChangedDuringFingerprintError,
    UnsupportedSourceLayoutError,
)
from proof.identity.git import GitRepository, parse_status, sanitize_remote_url

_opened: list[GitRepository] = []


@pytest.fixture(autouse=True)
def close_repositories() -> Iterator[None]:
    yield
    while _opened:
        _opened.pop().pinned.close()


def open_repository(path: Path) -> GitRepository:
    _opened.append(GitRepository.open(path))
    return _opened[-1]


def snapshot(repository) -> git.GitSnapshot:
    return open_repository(repository.path).snapshot()


def state(repository) -> tuple[str, tuple[str, ...]]:
    result = snapshot(repository)
    return result.dirty_state, result.dirty_reasons


# --- Commit, branch, and repository


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_commit_and_branch(repository, object_format: str) -> None:
    if object_format == "sha256":
        shutil.rmtree(repository.path / ".git")
        repository.git("init", "--quiet", "-b", "main", "--object-format=sha256")
    commit = repository.commit()
    repository.git("switch", "--quiet", "--create", "feature/ґ")

    result = snapshot(repository)

    assert result.commit == commit
    assert len(commit) == (40 if object_format == "sha1" else 64)
    assert result.branch == "feature/ґ"
    assert (result.dirty_state, result.dirty_reasons) == ("clean", ())


def test_detached_head(repository) -> None:
    repository.git("checkout", "--quiet", "--detach")

    assert snapshot(repository).branch is None


def test_repository_without_commit(repository) -> None:
    repository.git("checkout", "--quiet", "--orphan", "empty")

    with pytest.raises(GitCommandError, match="no readable HEAD commit"):
        snapshot(repository)


def test_whole_repository_is_used_from_a_subdirectory(repository) -> None:
    opened = open_repository(repository.path / "dir")

    assert opened.root == repository.path.resolve()
    assert opened.snapshot().tracked == {b"a.txt", b"dir/b.txt"}


def test_linked_worktree(repository, tmp_path: Path) -> None:
    repository.git("worktree", "add", "--quiet", str(tmp_path / "linked"))

    assert open_repository(tmp_path / "linked").snapshot().branch == "linked"


@pytest.mark.parametrize("name", ["plain", "missing", "file", "a\0b"])
def test_not_a_repository(tmp_path: Path, php: Path, name: str) -> None:
    (tmp_path / "plain").mkdir()
    (tmp_path / "file").touch()

    with pytest.raises(NotGitRepositoryError) as caught:
        open_repository(tmp_path / name)

    assert str(tmp_path) not in str(caught.value)


def test_damaged_repository(repository) -> None:
    (repository.path / ".git/HEAD").unlink()

    with pytest.raises(GitCommandError, match="cannot open the repository"):
        open_repository(repository.path)


@pytest.mark.parametrize("location", ["ancestor", "other", "missing"])
def test_redirected_working_tree_is_rejected(
    repository, tmp_path: Path, location: str
) -> None:
    other = tmp_path / "other"
    if location == "other":
        other.mkdir()
    target = tmp_path if location == "ancestor" else other
    repository.git("config", "core.worktree", str(target))

    with pytest.raises(UnsupportedSourceLayoutError, match="another directory"):
        open_repository(repository.path)


def test_inherited_variables_cannot_redirect_git(
    repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY"):
        monkeypatch.setenv(name, str(tmp_path / "elsewhere"))
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'core.fileMode'='false'")

    assert state(repository) == ("clean", ())


# --- State


def stage(repository) -> None:
    repository.git("add", "--all")


@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize(
    ("change", "unstaged_reasons", "staged_reasons"),
    [
        pytest.param(
            lambda r: r.write("a.txt", "changed"),
            ("tracked_modified",),
            ("tracked_modified",),
            id="modified",
        ),
        pytest.param(
            lambda r: (r.path / "a.txt").chmod(0o755),
            ("tracked_modified",),
            ("tracked_modified",),
            id="mode",
        ),
        pytest.param(
            lambda r: (r.path / "a.txt").unlink(),
            ("tracked_deleted",),
            ("tracked_deleted",),
            id="deleted",
        ),
        pytest.param(
            lambda r: r.write("new", "something new\n"),
            ("untracked_files",),
            ("tracked_added",),
            id="new",
        ),
        pytest.param(
            lambda r: (r.path / "dir/b.txt").rename(r.path / "c.txt"),
            ("tracked_deleted", "untracked_files"),
            ("renamed_or_copied",),
            id="renamed",
        ),
    ],
)
def test_changes(
    repository,
    change: Callable,
    unstaged_reasons: tuple[str, ...],
    staged_reasons: tuple[str, ...],
    staged: bool,
) -> None:
    change(repository)
    if staged:
        stage(repository)

    expected = staged_reasons if staged else unstaged_reasons
    assert state(repository) == ("dirty", expected)


def test_file_replaced_by_link(repository) -> None:
    (repository.path / "a.txt").unlink()
    (repository.path / "a.txt").symlink_to("dir/b.txt")

    assert state(repository) == ("dirty", ("tracked_modified",))


def test_merge_conflict(repository) -> None:
    repository.git("switch", "--quiet", "--create", "other")
    repository.write("a.txt", "theirs\n")
    repository.commit()
    repository.git("switch", "--quiet", "main")
    repository.write("a.txt", "ours\n")
    repository.commit()
    repository.git("merge", "other", check=False)

    result = snapshot(repository)

    assert (result.dirty_state, result.dirty_reasons) == ("dirty", ("conflicts",))
    assert result.tracked == {b"a.txt", b"dir/b.txt"}


def test_unusual_file_names(repository) -> None:
    names = ["with space", "tab\there", 'quote"', "new\nline", " M fake", "-rf", "ґ🚀"]
    for name in names:
        repository.write(name, name)
    encoded = {name.encode() for name in names}
    assert set(snapshot(repository).untracked) == encoded

    repository.commit()
    for name in names:
        repository.write(name, "changed")

    result = snapshot(repository)
    assert encoded < result.tracked
    assert result.dirty_reasons == ("tracked_modified",)


# --- Ignore rules


def test_only_project_ignore_files_apply(repository, tmp_path: Path) -> None:
    repository.write(".gitignore", "*.log\n/build/\n")
    repository.write("dir/.gitignore", "local\n!keep.log\n")
    repository.commit()
    for name in ("x.log", "build/out", "dir/local"):
        repository.write(name)
    assert state(repository) == ("clean", ())

    repository.write("dir/keep.log")
    assert snapshot(repository).untracked == (b"dir/keep.log",)


def test_personal_ignore_rules_do_not_apply(
    repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    (home / ".config/git").mkdir(parents=True)
    (home / ".config/git/ignore").write_text("global.php\n")
    (home / "configured").write_text("configured.php\n")
    (home / ".gitconfig").write_text(f"[core]\nexcludesFile = {home}/configured\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    (repository.path / ".git/info/exclude").write_text("excluded.php\n")
    repository.git("config", "core.excludesFile", str(home / "configured"))
    names = {"global.php", "configured.php", "excluded.php"}
    for name in names:
        repository.write(name)

    result = snapshot(repository)

    assert set(result.untracked) == {name.encode() for name in names}
    assert result.dirty_state == "dirty"


# --- Unicode file names


@pytest.mark.parametrize("source", ["repository", "user"])
def test_configuration_cannot_change_unicode_names(
    repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    decomposed = unicodedata.normalize("NFD", "é.txt")
    composed = unicodedata.normalize("NFC", decomposed)
    repository.write(decomposed, "x")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    listed = set()
    fingerprints = set()

    for value in ("true", "false"):
        if source == "repository":
            repository.git("config", "core.precomposeUnicode", value)
        else:
            repository.git("config", "--unset", "core.precomposeUnicode", check=False)
            (tmp_path / "home/.gitconfig").write_text(
                f"[core]\nprecomposeUnicode = {value}\n"
            )
        listed.add(snapshot(repository).untracked)
        fingerprints.add(inspect_project(repository.path).source.digest)

    # Only Git on macOS changes the form of a name.
    name = composed if sys.platform == "darwin" else decomposed
    assert listed == {(name.encode(),)}
    assert len(fingerprints) == 1


@pytest.mark.parametrize("form", ["NFC", "NFD"])
def test_added_unicode_name_is_clean(repository, form: str) -> None:
    repository.write(unicodedata.normalize(form, "é.txt"), "x")
    repository.commit()
    repository.git("config", "core.precomposeUnicode", "false")

    assert state(repository) == ("clean", ())
    assert inspect_project(repository.path).source.file_count == 3


def test_every_git_process_forces_the_unicode_setting(
    repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Runs everywhere, because it checks what Git receives, not what Git does."""
    key = "core.precomposeUnicode"
    repository.git("config", key, "false")
    repository.git("config", "filter.demo.clean", "false")
    repository.git("remote", "add", "origin", "https://example.invalid/a/b.git")
    started: list[tuple[list[str], dict[str, str]]] = []
    popen = subprocess.Popen

    def record(arguments, *args, **options):
        if Path(arguments[0]).name == "git":
            started.append((list(arguments), dict(options.get("env") or {})))
        return popen(arguments, *args, **options)

    # Every way of starting a program in "subprocess" ends here, so a call that does
    # not use PROOF's own helper is recorded too.
    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "Popen", record)
        inspect_project(repository.path)

    # Each kind of Git command that an inspection needs.
    commands = {" ".join(arguments[1:3]) for arguments, _ in started}
    assert commands == {
        "version",
        "rev-parse --show-toplevel",
        "rev-parse --verify",
        "symbolic-ref --quiet",
        "ls-files -z",
        "config --null",
        "status --porcelain=v1",
        "remote get-url",
    }
    listings = {arguments[3] for arguments, _ in started if arguments[1] == "ls-files"}
    assert listings == {"--stage", "--others", "-v"}

    for arguments, environment in started:
        settings = [
            (
                environment[f"GIT_CONFIG_KEY_{number}"].lower(),
                environment[f"GIT_CONFIG_VALUE_{number}"],
            )
            for number in range(int(environment.get("GIT_CONFIG_COUNT", "0")))
        ]
        values = [value for name, value in settings if name == key.lower()]
        assert values == ["true"], arguments
        # These would take precedence over the settings above.
        assert "GIT_CONFIG_PARAMETERS" not in environment
        assert not arguments[1].startswith("-")
        # Ask Git itself which value wins against the repository's "false".
        effective = subprocess.run(
            [arguments[0], "config", "--show-scope", "--get", key],
            cwd=repository.path,
            env=environment,
            capture_output=True,
            timeout=30,
        )
        assert effective.stdout.split() == [b"command", b"true"], arguments
        if arguments[1] == "status":
            assert ("filter.demo.clean", "") in settings


only_macos = pytest.mark.skipif(
    sys.platform != "darwin", reason="only Git on macOS changes names"
)
COMPOSED = "\u00e9"
DECOMPOSED = "e\u0301"


def track_as(repository, name: str, content: str) -> None:
    """Add a name to the index without letting Git compose it."""
    blob = repository.write("blob", content)
    object_id = repository.git("hash-object", "-w", "blob")
    blob.unlink()
    repository.git(
        *("-c", "core.precomposeUnicode=false", "update-index", "--add"),
        *("--cacheinfo", f"100644,{object_id},{name}"),
    )
    assert name.encode() in snapshot(repository).tracked


@only_macos
@pytest.mark.parametrize("stored", [COMPOSED, DECOMPOSED])
@pytest.mark.parametrize("pattern", ["{}.txt", "{}/f.txt"])
def test_tracked_decomposed_name_is_also_untracked_on_macos(
    repository, stored: str, pattern: str
) -> None:
    repository.write(pattern.format(stored), "x")
    track_as(repository, pattern.format(DECOMPOSED), "x")
    repository.git("commit", "--quiet", "--message=test")

    result = snapshot(repository)

    assert pattern.format(DECOMPOSED).encode() in result.tracked
    assert result.untracked == (pattern.format(COMPOSED).encode(),)
    assert (result.dirty_state, result.dirty_reasons) == ("dirty", ("untracked_files",))
    assert inspect_project(repository.path).source.file_count == 4


@only_macos
@pytest.mark.parametrize("ignored", [COMPOSED, DECOMPOSED])
def test_ignored_form_decides_on_macos(repository, ignored: str) -> None:
    """A documented limitation: the state can be clean, but not after a change."""
    repository.write(".gitignore", f"{ignored}.txt\n")
    repository.write(f"{DECOMPOSED}.txt", "x")
    repository.git("add", ".gitignore")
    track_as(repository, f"{DECOMPOSED}.txt", "x")
    repository.git("commit", "--quiet", "--message=test")
    hidden = ignored == COMPOSED

    assert state(repository) == (
        ("clean", ()) if hidden else ("dirty", ("untracked_files",))
    )
    source = inspect_project(repository.path).source
    assert source.file_count == (4 if hidden else 5)

    repository.write(f"{DECOMPOSED}.txt", "changed")
    changed = snapshot(repository)
    assert changed.dirty_state == "dirty"
    assert "tracked_modified" in changed.dirty_reasons
    assert inspect_project(repository.path).source.digest != source.digest


@only_macos
def test_both_forms_tracked_on_macos(repository) -> None:
    """A documented limitation: one file is listed under both names."""
    repository.write(f"{COMPOSED}.txt", "x")
    track_as(repository, f"{COMPOSED}.txt", "x")
    track_as(repository, f"{DECOMPOSED}.txt", "x")
    repository.git("commit", "--quiet", "--message=test")

    assert state(repository) == ("clean", ())
    assert inspect_project(repository.path).source.file_count == 4

    track_as(repository, f"{DECOMPOSED}.txt", "y")
    repository.git("commit", "--quiet", "--message=test")
    assert state(repository) == ("dirty", ("tracked_modified",))


# --- Settings that hide changes


@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_hidden_index_flags_give_unknown(repository, flag: str) -> None:
    repository.git("update-index", flag, "a.txt")
    repository.write("a.txt", "hidden change")
    assert repository.git("status", "--porcelain") == ""

    assert state(repository) == ("unknown", ("hidden_index_entries",))


def test_unknown_keeps_other_reasons(repository) -> None:
    repository.git("update-index", "--assume-unchanged", "a.txt")
    repository.write("dir/b.txt", "changed")
    repository.write("new")

    assert state(repository) == (
        "unknown",
        ("tracked_modified", "untracked_files", "hidden_index_entries"),
    )


def test_sparse_checkout_gives_unknown(repository) -> None:
    repository.git("sparse-checkout", "set", "--no-cone", "/a.txt")
    assert not (repository.path / "dir").exists()

    assert state(repository) == ("unknown", ("hidden_index_entries",))


def test_configuration_cannot_hide_a_mode_change(repository) -> None:
    repository.git("config", "core.fileMode", "false")
    (repository.path / "a.txt").chmod(0o755)
    assert repository.git("status", "--porcelain") == ""

    assert state(repository) == ("dirty", ("tracked_modified",))


def test_index_is_not_modified(repository) -> None:
    index = repository.path / ".git/index"
    os.utime(repository.path / "a.txt", (1, 1))
    before = (index.read_bytes(), index.stat().st_mtime_ns, index.stat().st_ino)

    assert state(repository) == ("clean", ())

    assert before == (index.read_bytes(), index.stat().st_mtime_ns, index.stat().st_ino)


# --- Programs in the repository's configuration


@pytest.fixture
def marker(tmp_path: Path) -> Path:
    return tmp_path / "executed"


@pytest.fixture
def program(tmp_path: Path, marker: Path) -> str:
    """A program that leaves a marker and then fails."""
    path = tmp_path / "program"
    path.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n")
    path.chmod(0o755)
    return str(path)


def use_fsmonitor(repository, program: str) -> None:
    repository.git("config", "core.fsmonitor", program)


def use_filter(kind: str, name: str = "x") -> Callable:
    def configure(repository, program: str) -> None:
        repository.write(".gitattributes", f"* filter={name}\n")
        repository.commit()
        repository.git("config", f"filter.{name}.{kind}", program)
        repository.git("config", f"filter.{name}.required", "true")
        repository.write("a.txt", "z\n")

    return configure


def use_included_filter(repository, program: str) -> None:
    use_filter("clean")(repository, program)
    repository.git("config", "--unset", "filter.x.clean")
    (repository.path / ".git/more").write_text(f'[filter "x"]\nclean = {program}\n')
    repository.git("config", "include.path", "more")


def use_hook(repository, program: str) -> None:
    shutil.copy(program, repository.path / ".git/hooks/post-index-change")
    os.utime(repository.path / "a.txt", (1, 1))


def use_lazy_fetch(url: str, **settings: str) -> Callable:
    """Make rename detection need an object that has to be fetched."""

    def configure(repository, program: str) -> None:
        repository.git("mv", "a.txt", "moved.txt")
        repository.write("moved.txt", "a\nmore\n")
        repository.git("add", "moved.txt")
        blob = repository.git("rev-parse", "HEAD:a.txt")
        (repository.path / ".git/objects" / blob[:2] / blob[2:]).unlink()
        for name, value in {
            "core.repositoryFormatVersion": "1",
            "extensions.partialClone": "origin",
            "remote.origin.promisor": "true",
            "remote.origin.url": url.format(program=program),
            **{k.replace("__", "."): v for k, v in settings.items()},
        }.items():
            repository.git("config", name, value.format(program=program))

    return configure


MALICIOUS = {
    "fsmonitor": use_fsmonitor,
    "clean filter": use_filter("clean"),
    "process filter": use_filter("process"),
    "filter with unusual name": use_filter("clean", "a=b.c"),
    "included filter": use_included_filter,
    "index hook": use_hook,
    "lazy fetch, helper": use_lazy_fetch(
        "ext::{program}", protocol__ext__allow="always"
    ),
    "lazy fetch, ssh": use_lazy_fetch(
        "ssh://host.invalid/x",
        core__sshCommand="{program}",
        protocol__ssh__allow="always",
    ),
}


@pytest.mark.parametrize("configure", MALICIOUS.values(), ids=MALICIOUS.keys())
def test_configured_programs_are_not_run(
    repository, program: str, marker: Path, configure: Callable
) -> None:
    configure(repository, program)

    result = open_repository(repository.path)
    states = {result.snapshot().dirty_state for _ in range(2)}
    result.remote()
    assert not marker.exists()
    assert len(states) == 1

    # The attack is real: ordinary Git runs the program.
    repository.git("status", "--porcelain", check=False)
    assert marker.exists()


def test_unavailable_objects_give_unknown(repository, program: str) -> None:
    MALICIOUS["lazy fetch, helper"](repository, program)

    assert state(repository) == ("unknown", ("git_status_unavailable",))


@pytest.mark.parametrize("variable", ["GIT_ALLOW_PROTOCOL", "GIT_NO_LAZY_FETCH"])
def test_each_fetch_protection_is_sufficient(
    repository,
    program: str,
    marker: Path,
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
) -> None:
    """Older Git versions know only the first of the two."""
    MALICIOUS["lazy fetch, helper"](repository, program)
    if variable == "GIT_NO_LAZY_FETCH":
        version = repository.git("version").split()[2].split(".")
        if (int(version[0]), int(version[1])) < (2, 45):
            pytest.skip("this Git version does not support GIT_NO_LAZY_FETCH")
    other = {"GIT_ALLOW_PROTOCOL", "GIT_NO_LAZY_FETCH"} - {variable}
    monkeypatch.delitem(git._ENVIRONMENT, other.pop())

    snapshot(repository)

    assert not marker.exists()


def test_other_helpers_are_not_run(repository, program: str, marker: Path) -> None:
    """Helpers that the selected commands should have no reason to use at all."""
    for name in (
        "core.askPass",
        "core.editor",
        "core.gitProxy",
        "core.pager",
        "core.sshCommand",
        "credential.helper",
        "diff.external",
        "diff.x.command",
        "diff.x.textconv",
        "filter.x.smudge",
        "gpg.program",
        "merge.x.driver",
        "pager.status",
        "remote.origin.receivepack",
        "remote.origin.uploadpack",
    ):
        repository.git("config", name, program)
    repository.write(".gitattributes", "* diff=x merge=x filter=x\n")
    repository.git("config", "remote.origin.url", "https://host.invalid/x")
    repository.write("a.txt", "changed")

    opened = open_repository(repository.path)
    opened.snapshot()
    opened.remote()

    assert not marker.exists()


# --- Unsupported layouts


def test_submodule_is_rejected_before_status(
    repository, tmp_path: Path, program: str, marker: Path
) -> None:
    source = tmp_path / "source"
    shutil.copytree(repository.path, source)
    repository.git(
        "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", str(source)
    )
    repository.commit()
    config = repository.path / ".git/modules/source/config"
    with config.open("a") as file:
        file.write(f"[core]\nfsmonitor = {program}\n")

    with pytest.raises(UnsupportedSourceLayoutError, match="submodules"):
        snapshot(repository)

    assert not marker.exists()


@pytest.mark.parametrize("committed", [False, True])
def test_nested_repository_is_rejected(repository, committed: bool) -> None:
    repository.write("nested/file", "x")
    repository.git("init", "--quiet", "nested")
    if committed:
        repository.git("-C", "nested", "add", "file")
        repository.git("-C", "nested", "commit", "--quiet", "--message=x")

    with pytest.raises(UnsupportedSourceLayoutError, match="nested"):
        snapshot(repository)


# --- Remote


def test_no_origin(repository) -> None:
    repository.git("remote", "add", "upstream", "https://example.com/a.git")

    remote = open_repository(repository.path).remote()

    assert (remote.name, remote.url, remote.reason) == (None, None, "remote_missing")


@pytest.mark.parametrize(
    ("raw", "url", "reason"),
    [
        ("https://u:s3cret@example.com/a.git", "https://example.com/a.git", None),
        ("/private/path/s3cret", None, "remote_url_unrecognized"),
    ],
)
def test_origin(repository, raw: str, url: str | None, reason: str | None) -> None:
    repository.git("remote", "add", "origin", raw)

    remote = open_repository(repository.path).remote()

    assert (remote.name, remote.url, remote.reason) == ("origin", url, reason)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://example.com/o/r.git", "https://example.com/o/r.git"),
        ("https://example.com", "https://example.com"),
        ("https://Example.COM:8443/o/r", "https://example.com:8443/o/r"),
        ("https://token@example.com/o/r", "https://example.com/o/r"),
        ("https://u:p@example.com/o/r?token=x#y", "https://example.com/o/r"),
        ("ssh://git@example.com:22/o/r.git", "ssh://example.com:22/o/r.git"),
        ("git@github.com:o/r.git", "ssh://github.com/o/r.git"),
        ("github.com:o/r.git", "ssh://github.com/o/r.git"),
        ("git@host:/abs/r.git", "ssh://host/abs/r.git"),
    ],
)
def test_supported_remote_urls(raw: str, expected: str) -> None:
    assert sanitize_remote_url(raw.encode()) == expected


@pytest.mark.parametrize(
    "raw",
    [
        # Characters that end the host early would expose part of the password.
        "https://user:s3/cret@example.com/r",
        "https://user:12#s3cret@example.com/r",
        "https://user:12?s3cret@example.com/r",
        "https://user:12/s3cret@example.com/r",
        "https://user:s3cret",
        "user:s3cret@example.com:r",
        "https://example.com:port/r",
        "https://example.com:99999/r",
        "https://[broken/r",
        "https:///r",
        "https://exam ple.com/r",
        "https://example.com/r;token=s3cret",
        "https://example.com/\x1b[31m",
        "http://example.com/r",
        "git://example.com/r",
        "file:///home/user/r",
        "ext::sh -c s3cret",
        "helper::https://example.com/r",
        "/home/user/r",
        "../r",
        "C:/Users/r",
        "C:\\Users\\r",
        "-host:r",
        "host:pa th",
        "https://example.com/ґ",
        "",
    ],
)
def test_other_remote_urls_are_omitted(raw: str) -> None:
    assert sanitize_remote_url(raw.encode()) is None


# --- Git itself


def test_git_not_installed(repository, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(git, "find_executable", lambda name, project: None)

    with pytest.raises(GitUnavailableError, match="not installed"):
        open_repository(repository.path)


def test_git_inside_the_project_is_not_run(
    repository, program: str, marker: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (repository.path / "git").symlink_to(program)
    monkeypatch.setenv("PATH", str(repository.path))

    with pytest.raises(ExecutableInsideProjectError):
        open_repository(repository.path)

    assert not marker.exists()


@pytest.mark.parametrize(
    ("output", "error"),
    [
        (b"git version 2.31.9\n", GitUnavailableError),
        (b"git version 1.99\n", GitUnavailableError),
        (b"something else\n", GitOutputError),
    ],
)
def test_unsupported_git_version(
    repository, monkeypatch: pytest.MonkeyPatch, output: bytes, error: type[Exception]
) -> None:
    replace_output(monkeypatch, "version", output)

    with pytest.raises(error):
        open_repository(repository.path)


def replace_output(
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    output: bytes,
    exit_code: int = 0,
    stderr: bytes = b"",
) -> None:
    """Replace the result of Git commands that start with the given arguments."""
    real_execute = git._execute

    def execute(arguments: list[str], *options):
        if " ".join(arguments[1:]).startswith(command):
            return subprocess.CompletedProcess(arguments, exit_code, output, stderr)
        return real_execute(arguments, *options)

    monkeypatch.setattr(git, "_execute", execute)


@pytest.mark.parametrize(
    ("command", "output"),
    [
        ("rev-parse --verify", b"not a commit\n"),
        ("rev-parse --verify", b"abc123\n"),
        ("symbolic-ref", b"bad\xff\n"),
        ("ls-files -z --stage", b"100644 incomplete\0"),
        ("ls-files -z --stage", b"no terminator"),
        ("ls-files -z --others", b"no terminator"),
    ],
)
def test_malformed_output_is_an_error(
    repository, monkeypatch: pytest.MonkeyPatch, command: str, output: bytes
) -> None:
    replace_output(monkeypatch, command, output)

    with pytest.raises(GitOutputError):
        snapshot(repository)


@pytest.mark.parametrize(
    ("command", "output", "exit_code"),
    [
        ("status", b"", 128),
        ("status", b" M a.txt", 0),
        ("status", b"nonsense\0", 0),
        ("ls-files -z -v", b"", 1),
        ("ls-files -z -v", b"Ha.txt\0", 0),
        ("ls-files -z -v", b"X a.txt\0", 0),
        ("config", b"", 3),
    ],
)
def test_unreadable_state_is_unknown(
    repository,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    output: bytes,
    exit_code: int,
) -> None:
    replace_output(monkeypatch, command, output, exit_code)

    assert state(repository) == ("unknown", ("git_status_unavailable",))


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        (subprocess.TimeoutExpired("git", 30), "'git ls-files' took too long"),
        (OSError("s3cret"), "'git ls-files' could not be started"),
        (git._OutputLimitExceeded(), "'git ls-files' returned too much output"),
        (None, "'git ls-files' failed with exit code 7"),
    ],
)
def test_command_failures_have_safe_messages(
    repository,
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception | None,
    message: str,
) -> None:
    opened = open_repository(repository.path)

    def execute(arguments, *options):
        if failure:
            raise failure
        return subprocess.CompletedProcess(arguments, 7, b"", b"s3cret")

    monkeypatch.setattr(git, "_execute", execute)

    with pytest.raises((GitCommandError, GitOutputError)) as caught:
        opened._index()

    assert str(caught.value) == message


@pytest.mark.parametrize(
    ("output", "reasons"),
    [
        (b"", set()),
        (b"M  a\0 M b\0MM c\0T  d\0", {"tracked_modified"}),
        (b"AM a\0", {"tracked_added", "tracked_modified"}),
        (b"R  new\0old\0 D x\0", {"renamed_or_copied", "tracked_deleted"}),
        (b"C  new\0?? misleading\0", {"renamed_or_copied"}),
        (b" R new\0old\0", {"renamed_or_copied"}),
        *(
            (code + b" a\0", {"conflicts"})
            for code in (b"DD", b"AU", b"UD", b"UA", b"DU", b"AA", b"UU")
        ),
        (b" M new\nline\0 M  M a\0", {"tracked_modified"}),
    ],
)
def test_parse_status(output: bytes, reasons: set[str]) -> None:
    assert parse_status(output) == reasons


@pytest.mark.parametrize(
    "output",
    [b"M", b" M a", b"M\0", b"MMa\0", b" M \0", b"   a\0", b"?? a\0", b"XY a\0"]
    + [b"R  new\0", b"R  new\0\0", b" M a\0\0", b"MU a\0"],
)
def test_malformed_status_is_rejected(output: bytes) -> None:
    with pytest.raises(GitOutputError):
        parse_status(output)


# --- Incomplete lists of untracked files


@pytest.mark.skipif(os.geteuid() == 0, reason="permissions do not apply to root")
@pytest.mark.parametrize("name", ["app", "app/deep/er", "app/.gitignore"])
def test_unreadable_untracked_path_is_an_error(repository, name: str) -> None:
    repository.write("app/deep/er/s3cret.php", "code")
    repository.write("app/.gitignore", "*.log\n")
    assert state(repository) == ("dirty", ("untracked_files",))
    path = repository.path / name
    mode = path.stat().st_mode
    path.chmod(0)
    try:
        with pytest.raises(GitCommandError, match="all untracked files") as caught:
            snapshot(repository)
    finally:
        path.chmod(mode)

    assert "app" not in str(caught.value)
    assert str(repository.path) not in str(caught.value)


@pytest.mark.parametrize("output", [b"", b"new\0"])
def test_message_from_the_untracked_list_is_an_error(
    repository, monkeypatch: pytest.MonkeyPatch, output: bytes
) -> None:
    """The same check without depending on file permissions."""
    warning = b"warning: could not open directory 's3cret/': Permission denied\n"
    replace_output(monkeypatch, "ls-files -z --others", output, stderr=warning)

    with pytest.raises(GitCommandError, match="all untracked files") as caught:
        snapshot(repository)

    assert "s3cret" not in str(caught.value)


def test_messages_from_other_commands_are_not_errors(
    repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    replace_output(monkeypatch, "status", b"", stderr=b"warning: harmless\n")

    assert state(repository) == ("clean", ())


@pytest.mark.skipif(os.geteuid() == 0, reason="permissions do not apply to root")
def test_unreadable_ignored_directory_is_outside_the_snapshot(repository) -> None:
    repository.write(".gitignore", "/data/\n")
    repository.commit()
    repository.write("data/file")
    (repository.path / "data").chmod(0)
    try:
        assert state(repository) == ("clean", ())
    finally:
        (repository.path / "data").chmod(0o755)


# --- The repository root


def test_git_is_not_started_in_a_replaced_root(
    repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened = open_repository(repository.path)
    shutil.copytree(repository.path, tmp_path / "copy")
    repository.path.rename(tmp_path / "old")
    (tmp_path / "copy").rename(repository.path)
    monkeypatch.setattr(git, "_execute", lambda *args: pytest.fail("Git was started"))

    with pytest.raises(SourceChangedDuringFingerprintError, match="root"):
        opened.snapshot()


@pytest.mark.parametrize("failure", ["missing", "version", "root"])
def test_root_is_closed_when_opening_fails(
    repository, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    pinned: list[git.PinnedRoot] = []

    class Recorded(git.PinnedRoot):
        def __init__(self, path: Path) -> None:
            super().__init__(path)
            pinned.append(self)

    monkeypatch.setattr(git, "PinnedRoot", Recorded)
    if failure == "missing":
        monkeypatch.setattr(git, "find_executable", lambda name, project: None)
    elif failure == "version":
        replace_output(monkeypatch, "version", b"unknown")
    else:
        repository.git("config", "core.worktree", "/")

    with pytest.raises(IdentityError):
        open_repository(repository.path)

    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(pinned[0]._descriptor)


# --- Running programs


@pytest.fixture
def processes(monkeypatch: pytest.MonkeyPatch) -> list[subprocess.Popen]:
    started: list[subprocess.Popen] = []

    class Recorded(subprocess.Popen):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            started.append(self)

    monkeypatch.setattr(git.subprocess, "Popen", Recorded)
    return started


def run_script(script: str) -> subprocess.CompletedProcess[bytes]:
    environment = {"PATH": "/usr/bin:/bin"}
    return git._execute(["/bin/sh", "-c", script], Path("/"), environment)


def assert_stopped(process: subprocess.Popen) -> None:
    assert process.returncode == -signal.SIGKILL
    assert process.stdout is not None and process.stdout.closed
    assert process.stderr is not None and process.stderr.closed
    with pytest.raises(ProcessLookupError):  # It has been reaped.
        os.kill(process.pid, 0)


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_output_limit(
    monkeypatch: pytest.MonkeyPatch, processes: list[subprocess.Popen], stream: str
) -> None:
    name = "GIT_OUTPUT_LIMIT" if stream == "stdout" else "GIT_ERROR_LIMIT"
    monkeypatch.setattr(git, name, 100_000)
    redirect = "" if stream == "stdout" else " >&2"

    for size in (99_999, 100_000):
        result = run_script(f"head -c {size} /dev/zero{redirect}; exit 3")
        assert result.returncode == 3
        assert len(getattr(result, stream)) == size

    with pytest.raises(git._OutputLimitExceeded):
        run_script(f"exec head -c 100001 /dev/zero{redirect}")
    # A program that would never stop by itself is stopped.
    started = time.monotonic()
    with pytest.raises(git._OutputLimitExceeded):
        run_script(f"exec cat /dev/zero{redirect}")
    assert time.monotonic() - started < 10
    assert_stopped(processes[-1])


def test_large_output_on_both_streams() -> None:
    """Neither stream may block the program while the other one is read."""
    result = run_script(
        "head -c 1000000 /dev/zero >&2; head -c 20000000 /dev/zero;"
        "echo end >&2; echo end"
    )

    assert result.returncode == 0
    assert (len(result.stdout), len(result.stderr)) == (20_000_004, 1_000_004)
    assert result.stdout.endswith(b"end\n")


@pytest.mark.parametrize(
    "script",
    [
        pytest.param("exec sleep 60", id="silent"),
        pytest.param("exec >&- 2>&-; exec sleep 60", id="closed output"),
        pytest.param("while :; do echo x; done", id="endless output"),
    ],
)
def test_time_limit(
    monkeypatch: pytest.MonkeyPatch, processes: list[subprocess.Popen], script: str
) -> None:
    monkeypatch.setattr(git, "GIT_TIMEOUT_SECONDS", 0.3)

    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        run_script(script)

    assert time.monotonic() - started < 10
    assert_stopped(processes[-1])


def test_default_limits_allow_large_repositories() -> None:
    assert git.GIT_TIMEOUT_SECONDS == 30
    assert git.GIT_OUTPUT_LIMIT >= 1_000_000 * 150


def test_excessive_file_list_is_an_error(
    repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(git, "GIT_OUTPUT_LIMIT", 100)
    for number in range(5):
        repository.write(f"file-{number}")
    repository.git("add", "--all")

    with pytest.raises(GitOutputError, match="too much output"):
        snapshot(repository)


def test_excessive_status_is_unknown(
    repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_execute = git._execute

    def execute(arguments: list[str], *options):
        if arguments[1] == "status":
            raise git._OutputLimitExceeded
        return real_execute(arguments, *options)

    monkeypatch.setattr(git, "_execute", execute)

    assert state(repository) == ("unknown", ("git_status_unavailable",))
