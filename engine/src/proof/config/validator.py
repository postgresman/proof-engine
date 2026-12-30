"""Validation of configuration data and conversion into typed models.

Nothing here executes, resolves, or inspects the configured commands.
"""

import json
import re
import tomllib
from collections.abc import Iterator
from functools import cache
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from jsonschema.validators import extend

from proof.config.errors import (
    ConfigIssue,
    ConfigSystemError,
    collect_issues,
    quote,
    shorten,
)
from proof.config.models import (
    CheckConfig,
    ProjectConfig,
    ProofConfig,
    VerificationConfig,
)

type _Location = tuple[str | int, ...]

_SCHEMA_NAME = "proof-config-v1.schema.json"
_PLAIN_KEY = re.compile(r"[A-Za-z0-9_-]+")
_TYPE_NAMES = {
    "object": "a mapping",
    "array": "a list",
    "string": "a string",
    "integer": "an integer",
    "boolean": "a boolean (true or false)",
}

# JSON Schema treats 300.0 as an integer. Reject it rather than convert it.
_StrictValidator = extend(  # type: ignore[no-untyped-call]
    Draft202012Validator,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
        "integer",
        lambda _, value: isinstance(value, int) and not isinstance(value, bool),
    ),
)


def validate_config(data: object) -> ProofConfig:
    """Validate plain configuration data and convert it into typed models.

    Raises:
        ConfigError: Listing the problems found, up to the reporting limit.
        ConfigSystemError: If this installation has no usable schema.
    """
    error = collect_issues(_schema_issues(data), _duplicate_id_issues(data))
    if error:
        raise error
    return _build_config(data)


@cache
def _load_schema() -> dict[str, Any]:
    try:
        schema: dict[str, Any] = json.loads(_find_schema().read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ConfigSystemError(
            "the PROOF configuration schema cannot be read; reinstall proof-engine"
        ) from error
    return schema


def _find_schema() -> Traversable:
    packaged = files("proof.config").joinpath(_SCHEMA_NAME)
    if packaged.is_file():
        return packaged
    # The schema is copied into the package only when a wheel is built.
    checkout = _find_source_checkout()
    if checkout is not None:
        return checkout / "schemas" / _SCHEMA_NAME
    raise ConfigSystemError(
        "the PROOF configuration schema is missing from this installation; "
        "reinstall proof-engine"
    )


def _find_source_checkout() -> Path | None:
    """Return the repository root if this module belongs to a PROOF source tree."""
    module = Path(__file__).resolve()
    if module.parts[-5:] != ("engine", "src", "proof", "config", "validator.py"):
        return None
    root = module.parents[4]
    try:
        pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    is_proof = pyproject.get("project", {}).get("name") == "proof-engine"
    return root if is_proof else None


def _schema_issues(data: object) -> Iterator[ConfigIssue]:
    # Report one issue per location: a value of the wrong type also violates
    # "const", for example. Keywords are evaluated in schema order, type first.
    # Compare exact locations: displayed ones are shortened and may coincide.
    seen: set[_Location] = set()
    for error in _StrictValidator(_load_schema()).iter_errors(data):
        for location, message in _translate(error):
            if location not in seen:
                seen.add(location)
                yield _issue(location, message)


def _translate(error: ValidationError) -> Iterator[tuple[_Location, str]]:
    path = tuple(error.absolute_path)
    schema: Any = error.schema
    limit: Any = error.validator_value
    instance: Any = error.instance

    match error.validator:
        case "required":
            for key in limit:
                if key not in instance:
                    yield (*path, key), "required property is missing"
            return
        case "additionalProperties":
            allowed = ", ".join(schema["properties"])
            for key in instance:
                if key not in schema["properties"]:
                    yield (*path, key), f"unknown property (allowed: {allowed})"
            return
        case "type":
            message = f"must be {_TYPE_NAMES[limit]}, got {_describe(instance)}"
            if limit == "string" and isinstance(instance, (bool, int, float)):
                message += "; quote the value"
        case "const":
            message = f"unsupported {path[-1]} (supported: {limit})"
        case "enum":
            message = (
                f"unsupported {path[-1]} {quote(instance)} "
                f"(supported: {', '.join(limit)})"
            )
        case "minLength" | "minItems":
            message = "must not be empty"
        case "maxLength":
            message = f"must be at most {limit} characters long"
        case "minimum" | "maximum":
            message = f"must be between {schema['minimum']} and {schema['maximum']}"
        case "pattern":
            message = schema["description"]
        case _:  # pragma: no cover - every keyword in the schema is handled above
            message = f"violates schema rule '{error.validator}'"
    yield path, message


def _duplicate_id_issues(data: Any) -> Iterator[ConfigIssue]:
    """Find duplicate check IDs, tolerating data that failed schema validation."""
    try:
        checks = enumerate(data["verification"]["checks"])
    except (KeyError, TypeError):
        return
    first_seen: dict[str, int] = {}
    for index, check in checks:
        check_id = check.get("id") if isinstance(check, dict) else None
        if not isinstance(check_id, str):
            continue
        first = first_seen.setdefault(check_id, index)
        if first != index:
            yield _issue(
                ("verification", "checks", index, "id"),
                f"duplicate check ID {quote(check_id)} "
                f"(first used by verification.checks[{first}])",
            )


def _build_config(data: Any) -> ProofConfig:
    verification = data["verification"]
    return ProofConfig(
        version=data["version"],
        project=ProjectConfig(**data["project"]),
        verification=VerificationConfig(
            profile=verification["profile"],
            checks=tuple(
                CheckConfig(**{**check, "command": tuple(check["command"])})
                for check in verification["checks"]
            ),
        ),
    )


def _issue(path: _Location, message: str) -> ConfigIssue:
    location = ""
    for part in path:
        if isinstance(part, int):
            location += f"[{part}]"
        elif _PLAIN_KEY.fullmatch(part):
            location += f".{shorten(part)}" if location else shorten(part)
        else:
            location += f"[{quote(part)}]"
    return ConfigIssue(location or "configuration", message)


def _describe(value: object) -> str:
    match value:
        case None:
            return "null"
        case bool():
            return "a boolean"
        case int():
            return "an integer"
        case float():
            return "a number"
        case str():
            return "a string"
        case list():
            return "a list"
        case _:
            return "a mapping"
