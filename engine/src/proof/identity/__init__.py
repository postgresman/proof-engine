"""Project identity: Git state, source fingerprint, and runtime facts."""

from proof.identity.errors import IdentityError
from proof.identity.models import (
    GitIdentity,
    ProjectIdentity,
    RuntimeIdentity,
    SourceFingerprint,
)
from proof.identity.service import inspect_project

__all__ = [
    "GitIdentity",
    "IdentityError",
    "ProjectIdentity",
    "RuntimeIdentity",
    "SourceFingerprint",
    "inspect_project",
]
