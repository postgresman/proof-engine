"""Tests for locating the JSON Schema in every supported installation layout.

Wheels are simulated by applying the project's own packaging rules to a copy of the
package. Building a real wheel would need network access.
"""

import shutil
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from proof.config import (
    ConfigError,
    ConfigSystemError,
    validate_config,
    validator,
)

ROOT = Path(__file__).parents[2]
SCHEMA_NAME = "proof-config-v1.schema.json"
MISSING = (
    "Internal error: the PROOF configuration schema is missing from this "
    "installation; reinstall proof-engine\n"
)
PERMISSIVE_SCHEMA = "{}"

type Install = Callable[..., Path]


@pytest.fixture
def install(tmp_path: Path) -> Install:
    """Copy the package as the wheel would, below a deep installation root."""

    def copy(*, schema: bool, zipped: bool = False, at: str = "lib/py/site") -> Path:
        target = tmp_path / at
        shutil.copytree(
            ROOT / "engine/src/proof",
            target / "proof",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        if schema:
            pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
            wheel = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]
            for source, destination in wheel["force-include"].items():
                shutil.copy(ROOT / source, target / destination)
        if zipped:
            return Path(shutil.make_archive(str(tmp_path / "proof"), "zip", target))
        return target

    return copy


@pytest.fixture
def work_dir(tmp_path: Path, example_yaml: str) -> Path:
    path = tmp_path / "work"
    path.mkdir()
    (path / "proof.yaml").write_text(example_yaml, encoding="utf-8")
    return path


def plant_schema(directory: Path) -> None:
    (directory / "schemas").mkdir(parents=True, exist_ok=True)
    (directory / "schemas" / SCHEMA_NAME).write_text(PERMISSIVE_SCHEMA, "utf-8")


def test_source_checkout_from_another_directory(
    run_proof: Callable[..., CompletedProcess[str]], work_dir: Path
) -> None:
    result = run_proof("validate", cwd=work_dir)

    assert (result.returncode, result.stderr) == (0, "")


@pytest.mark.parametrize("zipped", [False, True], ids=["directory", "zip"])
def test_installed_package_uses_its_own_schema(
    run_proof: Callable[..., CompletedProcess[str]],
    install: Install,
    work_dir: Path,
    zipped: bool,
) -> None:
    location = install(schema=True, zipped=zipped)

    valid = run_proof("validate", cwd=work_dir, python_path=location)
    assert (valid.returncode, valid.stderr) == (0, "")

    (work_dir / "proof.yaml").write_text("version: 1\n", encoding="utf-8")
    invalid = run_proof("validate", cwd=work_dir, python_path=location)
    assert invalid.returncode == 1
    assert "project: required property is missing" in invalid.stderr


@pytest.mark.parametrize("zipped", [False, True], ids=["directory", "zip"])
def test_missing_schema_is_an_internal_error_despite_planted_ones(
    run_proof: Callable[..., CompletedProcess[str]],
    install: Install,
    work_dir: Path,
    tmp_path: Path,
    zipped: bool,
) -> None:
    location = install(schema=False, zipped=zipped)
    for directory in (work_dir, *(work_dir / "x").parents[:3], *location.parents[:4]):
        if directory.is_relative_to(tmp_path):
            plant_schema(directory)
    (work_dir / SCHEMA_NAME).write_text(PERMISSIVE_SCHEMA, encoding="utf-8")

    result = run_proof("validate", cwd=work_dir, python_path=location)

    assert (result.returncode, result.stdout, result.stderr) == (3, "", MISSING)


@pytest.mark.parametrize(
    "pyproject", [None, "[project]\nname = 'other'\n", "[project", "a = 1\n"]
)
def test_similar_directory_layout_is_not_a_source_checkout(
    run_proof: Callable[..., CompletedProcess[str]],
    install: Install,
    work_dir: Path,
    tmp_path: Path,
    pyproject: str | None,
) -> None:
    location = install(schema=False, at="other/engine/src")
    plant_schema(tmp_path / "other")
    if pyproject is not None:
        (tmp_path / "other/pyproject.toml").write_text(pyproject, encoding="utf-8")

    result = run_proof("validate", cwd=work_dir, python_path=location)

    assert (result.returncode, result.stderr) == (3, MISSING)


@pytest.fixture
def package_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Replace the package's resources with an empty directory."""
    monkeypatch.setattr(validator, "files", lambda package: tmp_path)
    validator._load_schema.cache_clear()
    yield tmp_path
    validator._load_schema.cache_clear()


def test_packaged_schema_takes_precedence(package_dir: Path) -> None:
    (package_dir / SCHEMA_NAME).write_text('{"type": "string"}', encoding="utf-8")

    with pytest.raises(ConfigError, match="must be a string, got a mapping"):
        validate_config({})


@pytest.mark.parametrize("content", [b"{", b"\xff"])
def test_damaged_schema_is_an_internal_error(package_dir: Path, content: bytes) -> None:
    (package_dir / SCHEMA_NAME).write_bytes(content)

    with pytest.raises(ConfigSystemError, match="cannot be read"):
        validate_config({})


@pytest.mark.parametrize(
    "location",
    ["site/proof/config/validator.py", "engine/src/proof/config/validator.py"],
)
def test_missing_schema_outside_a_checkout(
    package_dir: Path, monkeypatch: pytest.MonkeyPatch, location: str
) -> None:
    monkeypatch.setattr(validator, "__file__", str(package_dir / location))

    with pytest.raises(ConfigSystemError, match="missing from this installation"):
        validate_config({})
