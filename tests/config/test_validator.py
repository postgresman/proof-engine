"""Tests for schema validation, semantic validation, and model conversion."""

import json
import re
from pathlib import Path
from typing import Any, get_args

import pytest
import yaml
from jsonschema import Draft202012Validator

from proof.config import load_config, validator
from proof.config.errors import (
    MAX_REPORTED_ISSUES,
    TRUNCATION_NOTICE,
    ConfigError,
    ConfigIssue,
)
from proof.config.models import DEFAULT_TIMEOUT_SECONDS, Profile, ProjectType
from proof.config.validator import validate_config

ROOT = Path(__file__).parents[2]
SCHEMA_PATH = ROOT / "schemas" / "proof-config-v1.schema.json"
SPECIFICATION_PATH = ROOT / "docs" / "specifications" / "proof-config-v1.md"

CHECK = "verification.checks[0]"


@pytest.fixture
def data(example_yaml: str) -> dict[str, Any]:
    return yaml.safe_load(example_yaml)


@pytest.fixture
def check(data: dict[str, Any]) -> dict[str, Any]:
    return data["verification"]["checks"][0]


def failure(data: object) -> ConfigError:
    with pytest.raises(ConfigError) as caught:
        validate_config(data)
    return caught.value


def issues(data: object) -> list[str]:
    error = failure(data)
    assert not error.truncated
    return [str(issue) for issue in error.issues]


def test_schema_is_valid_draft_2020_12() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(schema)


def test_schema_and_models_agree() -> None:
    definitions = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))["$defs"]

    assert definitions["project"]["properties"]["type"]["enum"] == list(
        get_args(ProjectType)
    )
    assert definitions["verification"]["properties"]["profile"]["enum"] == list(
        get_args(Profile)
    )
    timeout = definitions["check"]["properties"]["timeout"]
    assert timeout["default"] == DEFAULT_TIMEOUT_SECONDS


def test_specification_example_is_valid(tmp_path: Path) -> None:
    text = SPECIFICATION_PATH.read_text(encoding="utf-8")
    example = re.search(r"```yaml\n(.*?)```", text, re.DOTALL)
    assert example
    path = tmp_path / "proof.yaml"
    path.write_text(example.group(1), encoding="utf-8")

    assert load_config(path).version == 1


def test_valid_configuration_is_converted(data: dict[str, Any]) -> None:
    config = validate_config(data)

    assert config.version == 1
    assert config.project.name == "example-laravel-app"
    assert config.project.type == "php"
    assert config.verification.profile == "laravel"
    # The profile must not add checks to those listed explicitly.
    assert [c.id for c in config.verification.checks] == [
        "php-tests",
        "static-analysis",
        "coding-style",
    ]
    assert config.verification.checks[2].command == ("vendor/bin/pint", "--test")
    assert config.verification.checks[2].timeout == 120


def test_omitted_timeout_uses_default(
    data: dict[str, Any], check: dict[str, Any]
) -> None:
    del check["timeout"]

    assert validate_config(data).verification.checks[0].timeout == 300


@pytest.mark.parametrize("timeout", [1, 3600])
def test_timeout_boundaries(
    data: dict[str, Any], check: dict[str, Any], timeout: int
) -> None:
    check["timeout"] = timeout

    assert validate_config(data).verification.checks[0].timeout == timeout


def test_arguments_may_be_empty_or_multiline(
    data: dict[str, Any], check: dict[str, Any]
) -> None:
    check["command"] = ["php", "", "line 1\nline 2\n"]

    assert validate_config(data).verification.checks[0].command[1] == ""


@pytest.mark.parametrize("version", [0, 2])
def test_unsupported_version(data: dict[str, Any], version: int) -> None:
    data["version"] = version

    assert issues(data) == ["version: unsupported version (supported: 1)"]


@pytest.mark.parametrize("version", ["1", 1.0, True, None])
def test_version_must_be_an_integer(data: dict[str, Any], version: object) -> None:
    data["version"] = version

    (issue,) = issues(data)
    assert issue.startswith("version: must be an integer, got ")


def test_missing_required_properties() -> None:
    assert issues({}) == [
        "version: required property is missing",
        "project: required property is missing",
        "verification: required property is missing",
    ]


@pytest.mark.parametrize(
    ("section", "key"),
    [
        ("project", "name"),
        ("project", "type"),
        ("verification", "profile"),
        ("verification", "checks"),
    ],
)
def test_missing_section_property(data: dict[str, Any], section: str, key: str) -> None:
    del data[section][key]

    assert issues(data) == [f"{section}.{key}: required property is missing"]


def test_name_length_limits(data: dict[str, Any], check: dict[str, Any]) -> None:
    data["project"]["name"] = check["name"] = "n" * 128
    config = validate_config(data)
    assert config.project.name == config.verification.checks[0].name == "n" * 128

    data["project"]["name"] = check["name"] = "n" * 129
    assert issues(data) == [
        "project.name: must be at most 128 characters long",
        f"{CHECK}.name: must be at most 128 characters long",
    ]

    data["project"]["name"] = check["name"] = ""
    assert issues(data) == [
        "project.name: must not be empty",
        f"{CHECK}.name: must not be empty",
    ]


def test_command_item_length_limits(
    data: dict[str, Any], check: dict[str, Any]
) -> None:
    check["command"] = ["c" * 4096, "a" * 4096]
    assert validate_config(data).verification.checks[0].command == (
        "c" * 4096,
        "a" * 4096,
    )

    check["command"] = ["c" * 4097, "a" * 4097]
    assert issues(data) == [
        f"{CHECK}.command[0]: must be at most 4096 characters long",
        f"{CHECK}.command[1]: must be at most 4096 characters long",
    ]


@pytest.mark.parametrize("profile", ["", "PHP", "php ", "laravel\n"])
def test_profile_must_match_exactly(data: dict[str, Any], profile: str) -> None:
    data["verification"]["profile"] = profile

    assert issues(data) == [
        f"verification.profile: unsupported profile {profile!r} "
        "(supported: php, laravel)"
    ]


@pytest.mark.parametrize("key", ["id", "name", "command", "required"])
def test_missing_check_property(
    data: dict[str, Any], check: dict[str, Any], key: str
) -> None:
    del check[key]

    assert issues(data) == [f"{CHECK}.{key}: required property is missing"]


def test_unknown_properties(data: dict[str, Any], check: dict[str, Any]) -> None:
    data["extra"] = 1
    data["project"]["bad\x1bkey"] = 1
    data["verification"]["mode"] = 1
    check["shell"] = True

    assert issues(data) == [
        "extra: unknown property (allowed: version, project, verification)",
        "project['bad\\x1bkey']: unknown property (allowed: name, type)",
        "verification.mode: unknown property (allowed: profile, checks)",
        f"{CHECK}.shell: unknown property "
        "(allowed: id, name, command, required, timeout)",
    ]


@pytest.mark.parametrize("value", [None, [], "text", 1])
def test_root_must_be_a_mapping(value: object) -> None:
    (issue,) = issues(value)
    assert issue.startswith("configuration: must be a mapping, got ")


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("id", 5, "id: must be a string, got an integer; quote the value"),
        ("id", "", "id: must not be empty"),
        ("id", "PHP Tests", "id: must start with a lowercase letter or digit"),
        ("id", "tests\n", "id: must start with a lowercase letter or digit"),
        ("id", "a" * 65, "id: must be at most 64 characters long"),
        ("name", {}, "name: must be a string, got a mapping"),
        ("name", "   ", "name: must not start with whitespace"),
        ("name", "a\n", "name: must not start with whitespace or contain control"),
        ("command", "php test", "command: must be a list, got a string"),
        ("command", [], "command: must not be empty"),
        ("command", [""], "command[0]: must not be empty"),
        ("command", ["php", 80], "command[1]: must be a string, got an integer"),
        ("command", ["php", "a\0"], "command[1]: argument must not contain NUL"),
        ("command", ["php\0"], "command[0]: executable must not"),
        ("required", "yes", "required: must be a boolean (true or false), got a str"),
        ("timeout", 0, "timeout: must be between 1 and 3600"),
        ("timeout", 3601, "timeout: must be between 1 and 3600"),
        ("timeout", 1.5, "timeout: must be an integer, got a number"),
        ("timeout", 300.0, "timeout: must be an integer, got a number"),
        ("timeout", True, "timeout: must be an integer, got a boolean"),
    ],
)
def test_invalid_check_values(
    data: dict[str, Any], check: dict[str, Any], key: str, value: object, expected: str
) -> None:
    check[key] = value

    (issue,) = issues(data)
    assert issue.startswith(f"{CHECK}.{expected}")


def test_empty_checks(data: dict[str, Any]) -> None:
    data["verification"]["checks"] = []

    assert issues(data) == ["verification.checks: must not be empty"]


def test_unsupported_project_type(data: dict[str, Any]) -> None:
    data["project"]["type"] = "node"

    assert issues(data) == ["project.type: unsupported type 'node' (supported: php)"]


def test_long_values_are_truncated_in_errors(data: dict[str, Any]) -> None:
    data["verification"]["profile"] = "x" * 10_000

    (issue,) = issues(data)
    assert len(issue) < 200


def test_command_values_are_not_echoed_in_errors(
    data: dict[str, Any], check: dict[str, Any]
) -> None:
    check["command"] = ["php", "--token=s3cret\0"]

    assert "s3cret" not in "\n".join(issues(data))


def test_hundreds_of_checks_are_accepted(
    data: dict[str, Any], check: dict[str, Any], tmp_path: Path
) -> None:
    # Copy the command: PyYAML would write a shared list as an alias.
    data["verification"]["checks"] = [
        {**check, "id": f"check-{i}", "command": list(check["command"])}
        for i in range(500)
    ]
    path = tmp_path / "proof.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")

    assert len(load_config(path).verification.checks) == 500


def test_every_duplicate_id_is_reported(data: dict[str, Any]) -> None:
    for item in data["verification"]["checks"]:
        item["id"] = "php-tests"

    suffix = "duplicate check ID 'php-tests' (first used by verification.checks[0])"
    assert issues(data) == [
        f"verification.checks[1].id: {suffix}",
        f"verification.checks[2].id: {suffix}",
    ]


def test_schema_and_semantic_errors_are_reported_together(
    data: dict[str, Any],
) -> None:
    data["verification"]["profile"] = "symfony"
    data["verification"]["checks"][1]["id"] = "php-tests"
    data["verification"]["checks"].append("not a mapping")

    with pytest.raises(ConfigError) as caught:
        validate_config(data)

    assert str(caught.value) == (
        "Configuration error:\n"
        "- verification.profile: unsupported profile 'symfony' "
        "(supported: php, laravel)\n"
        "- verification.checks[3]: must be a mapping, got a string\n"
        "- verification.checks[1].id: duplicate check ID 'php-tests' "
        "(first used by verification.checks[0])"
    )


@pytest.mark.parametrize(
    ("invalid", "truncated"),
    [(MAX_REPORTED_ISSUES, False), (MAX_REPORTED_ISSUES + 1, True)],
)
def test_error_limit_boundary(
    data: dict[str, Any], invalid: int, truncated: bool
) -> None:
    data["verification"]["checks"] = [1] * invalid

    error = failure(data)

    assert MAX_REPORTED_ISSUES == 100
    assert len(error.issues) == 100
    assert error.truncated is truncated
    assert (TRUNCATION_NOTICE in str(error)) is truncated


def test_many_missing_properties_are_limited(data: dict[str, Any]) -> None:
    data["verification"]["checks"] = [{}] * 5_000

    error = failure(data)

    assert len(error.issues) == 100
    assert error.truncated


def test_many_unknown_properties_are_limited(data: dict[str, Any]) -> None:
    data["project"].update({f"key{i}": i for i in range(5_000)})

    error = failure(data)

    assert len(error.issues) == 100
    assert error.truncated


def with_duplicate_ids(check: dict[str, Any], duplicates: int) -> list[dict[str, Any]]:
    return [check] * (duplicates + 1)


@pytest.mark.parametrize(
    ("duplicates", "reported", "truncated"),
    [(100, 100, False), (101, 100, True), (5_000, 100, True)],
)
def test_many_duplicate_ids_are_limited(
    data: dict[str, Any],
    check: dict[str, Any],
    duplicates: int,
    reported: int,
    truncated: bool,
) -> None:
    data["verification"]["checks"] = with_duplicate_ids(check, duplicates)

    error = failure(data)

    assert len(error.issues) == reported
    assert error.truncated is truncated


@pytest.mark.parametrize(("duplicates", "truncated"), [(40, False), (41, True)])
def test_schema_and_semantic_errors_share_the_limit(
    data: dict[str, Any], check: dict[str, Any], duplicates: int, truncated: bool
) -> None:
    data["verification"]["checks"] = [
        *with_duplicate_ids(check, duplicates),
        *[1] * 60,
    ]

    error = failure(data)

    messages = [issue.message for issue in error.issues]
    assert sum(m.startswith("must be a mapping") for m in messages) == 60
    assert sum(m.startswith("duplicate check ID") for m in messages) == 40
    assert error.truncated is truncated


def test_validation_stops_at_the_limit(
    data: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    created = 0
    original = validator.ConfigIssue

    def counting_issue(location: str, message: str) -> ConfigIssue:
        nonlocal created
        created += 1
        return original(location, message)

    monkeypatch.setattr(validator, "ConfigIssue", counting_issue)
    data["verification"]["checks"] = [1] * 5_000

    failure(data)

    assert created == 101  # One extra proves that errors were omitted.


def test_error_output_is_bounded(data: dict[str, Any]) -> None:
    data["project"] = {f"{i:05}{'k' * 10_000}": 1 for i in range(200)}

    error = failure(data)

    assert len(str(error)) < 20_000


def test_long_keys_with_a_common_prefix_are_reported_separately(
    data: dict[str, Any],
) -> None:
    data["project"].update({"k" * 200 + "a": 1, "k" * 200 + "b": 1})

    assert len(issues(data)) == 2
