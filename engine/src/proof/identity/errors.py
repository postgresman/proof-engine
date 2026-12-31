"""Errors raised while identifying a project.

Messages are safe to display: they contain no absolute paths, Git output, or
credentials, and any repeated file name is shortened and escaped.
"""


class IdentityError(Exception):
    """Base class: the project could not be identified reliably."""


class UnsupportedPlatformError(IdentityError):
    """The platform lacks a safeguard that PROOF requires."""


class ExecutableInsideProjectError(IdentityError):
    """A required program would be run from inside the inspected project."""


class ExecutableLookupError(IdentityError):
    """The location of a required program could not be checked."""


class GitUnavailableError(IdentityError):
    """Git is not installed or is too old."""


class NotGitRepositoryError(IdentityError):
    """The project is not in a Git working tree."""


class GitCommandError(IdentityError):
    """A Git command failed or took too long."""


class GitOutputError(IdentityError):
    """Git returned output that PROOF does not understand, or too much of it."""


class UnsupportedSourceLayoutError(IdentityError):
    """The repository has a layout that v1 cannot represent completely."""


class SourceFingerprintError(IdentityError):
    """The source fingerprint could not be calculated."""


class UnsafePathError(SourceFingerprintError):
    """A listed path could refer to something outside the source tree."""


class UnsupportedPathEncodingError(SourceFingerprintError):
    """A path or symbolic link target is not valid UTF-8."""


class UnsupportedFileTypeError(SourceFingerprintError):
    """A listed path is neither a regular file nor a symbolic link."""


class SourceChangedDuringFingerprintError(SourceFingerprintError):
    """The project changed while it was being inspected."""
