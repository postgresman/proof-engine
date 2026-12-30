"""Typed representation of a validated PROOF configuration."""

from dataclasses import dataclass
from typing import Literal

DEFAULT_TIMEOUT_SECONDS = 300

ProjectType = Literal["php"]
Profile = Literal["php", "laravel"]


@dataclass(frozen=True, slots=True)
class ProjectConfig:
    """Project metadata."""

    name: str
    type: ProjectType


@dataclass(frozen=True, slots=True)
class CheckConfig:
    """A single verification check."""

    id: str
    name: str
    command: tuple[str, ...]
    required: bool
    timeout: int = DEFAULT_TIMEOUT_SECONDS


@dataclass(frozen=True, slots=True)
class VerificationConfig:
    """The verification context and the complete list of checks."""

    profile: Profile
    checks: tuple[CheckConfig, ...]


@dataclass(frozen=True, slots=True)
class ProofConfig:
    """Root PROOF configuration."""

    version: Literal[1]
    project: ProjectConfig
    verification: VerificationConfig
