"""PROOF configuration: loading, validation, and typed models."""

from pathlib import Path

from proof.config.errors import ConfigError, ConfigIssue, ConfigSystemError
from proof.config.loader import read_config
from proof.config.models import (
    CheckConfig,
    ProjectConfig,
    ProofConfig,
    VerificationConfig,
)
from proof.config.validator import validate_config

__all__ = [
    "CheckConfig",
    "ConfigError",
    "ConfigIssue",
    "ConfigSystemError",
    "ProjectConfig",
    "ProofConfig",
    "VerificationConfig",
    "load_config",
    "read_config",
    "validate_config",
]


def load_config(path: Path) -> ProofConfig:
    """Load and validate a configuration file without executing anything.

    Raises:
        ConfigError: If the file cannot be loaded or is invalid.
        ConfigSystemError: If this installation has no usable schema.
    """
    return validate_config(read_config(path))
