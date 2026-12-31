"""Immutable description of an inspected project."""

from dataclasses import dataclass
from typing import Literal

IDENTITY_SCHEMA_VERSION = 1

DirtyState = Literal["clean", "dirty", "unknown"]
DirtyReason = Literal[
    "tracked_modified",
    "tracked_deleted",
    "tracked_added",
    "renamed_or_copied",
    "conflicts",
    "untracked_files",
    "hidden_index_entries",
    "git_status_unavailable",
]
RemoteUrlReason = Literal["remote_missing", "remote_url_unrecognized"]
PhpReason = Literal[
    "php_not_found",
    "php_inside_project",
    "php_probe_failed",
    "php_probe_timeout",
    "php_output_unrecognized",
]


@dataclass(frozen=True, slots=True)
class GitIdentity:
    """The commit and working-tree state, as reported by Git.

    ``branch`` is None for a detached HEAD. The remote is descriptive only and is
    not proof of where the source came from.
    """

    commit: str
    branch: str | None
    remote_name: str | None
    remote_url: str | None
    remote_url_reason: RemoteUrlReason | None
    dirty_state: DirtyState
    dirty_reasons: tuple[DirtyReason, ...]

    @property
    def detached(self) -> bool:
        return self.branch is None


@dataclass(frozen=True, slots=True)
class SourceFingerprint:
    """Digest of the source files that Git lists under PROOF's rules.

    PROOF reads the contents and link targets itself, but the list of paths comes from
    Git. Files that Git does not list are not covered.
    """

    algorithm: Literal["proof-source-tree-v1"]
    digest: str
    file_count: int
    byte_count: int


@dataclass(frozen=True, slots=True)
class RuntimeIdentity:
    """The environment that identified the project; not part of the source."""

    python_version: str
    python_implementation: str
    os_name: str
    machine: str
    php_version: str | None
    php_reason: PhpReason | None


@dataclass(frozen=True, slots=True)
class ProjectIdentity:
    """Everything PROOF records about a project before verifying it."""

    schema_version: int
    git: GitIdentity
    source: SourceFingerprint
    runtime: RuntimeIdentity
