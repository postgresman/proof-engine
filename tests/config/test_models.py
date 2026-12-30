"""Tests for the typed configuration models."""

import dataclasses

import pytest

from proof.config.models import (
    CheckConfig,
    ProjectConfig,
    ProofConfig,
    VerificationConfig,
)


def make_check(**overrides) -> CheckConfig:
    values = {
        "id": "php-tests",
        "name": "PHP Tests",
        "command": ("php", "artisan", "test"),
        "required": True,
    }
    return CheckConfig(**{**values, **overrides})


def test_constructs_complete_configuration() -> None:
    check = make_check(timeout=600)
    config = ProofConfig(
        version=1,
        project=ProjectConfig(name="app", type="php"),
        verification=VerificationConfig(profile="laravel", checks=(check,)),
    )

    assert config.version == 1
    assert config.project.name == "app"
    assert config.project.type == "php"
    assert config.verification.profile == "laravel"
    assert config.verification.checks == (check,)
    assert check.command == ("php", "artisan", "test")
    assert check.required is True
    assert check.timeout == 600


def test_default_timeout() -> None:
    assert make_check().timeout == 300


def test_required_has_no_default() -> None:
    with pytest.raises(TypeError, match="required"):
        CheckConfig(id="a", name="A", command=("a",))


def test_models_are_immutable() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        make_check().timeout = 1
