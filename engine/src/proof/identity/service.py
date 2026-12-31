"""Combines the collectors into one identity."""

from pathlib import Path

from proof.identity.errors import SourceChangedDuringFingerprintError
from proof.identity.git import GitRepository
from proof.identity.models import (
    IDENTITY_SCHEMA_VERSION,
    GitIdentity,
    ProjectIdentity,
)
from proof.identity.runtime import collect_runtime
from proof.identity.source_tree import fingerprint_source_tree


def inspect_project(root: Path) -> ProjectIdentity:
    """Identify the whole repository that contains a directory.

    The result can have the working-tree state "unknown"; callers must not treat it
    as clean.

    PROOF does not modify the project and does not intentionally run its code. This is
    not a sandbox: Git reads the repository's own configuration, and a filter that is
    added there during the inspection can still run. The Git facts and the fingerprint
    can also disagree if the repository is changed meanwhile. See the threat model.

    Raises:
        IdentityError: If the source cannot be identified reliably.
    """
    with GitRepository.open(root) as repository:
        before = repository.snapshot()
        source = fingerprint_source_tree(
            repository.pinned, tracked=before.tracked, untracked=before.untracked
        )
        remote = repository.remote()
        runtime = collect_runtime(repository.root)
        if repository.snapshot() != before:
            raise SourceChangedDuringFingerprintError(
                "the repository changed while the project was being inspected"
            )
        repository.pinned.check()
    return ProjectIdentity(
        schema_version=IDENTITY_SCHEMA_VERSION,
        git=GitIdentity(
            commit=before.commit,
            branch=before.branch,
            remote_name=remote.name,
            remote_url=remote.url,
            remote_url_reason=remote.reason,
            dirty_state=before.dirty_state,
            dirty_reasons=before.dirty_reasons,
        ),
        source=source,
        runtime=runtime,
    )
