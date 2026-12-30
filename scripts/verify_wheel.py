"""Verify that a built wheel works on its own, away from this repository.

Usage:
    python -m build --wheel
    python scripts/verify_wheel.py dist/*.whl

The wheel is installed with its dependencies into a new virtual environment in a
temporary directory. All commands run there, without access to the source tree
through the working directory or PYTHONPATH. Any failed check ends the script with a
non-zero exit code.
"""

import argparse
import json
import os
import subprocess
import tempfile
import venv
import zipfile
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
SCHEMA_NAME = "proof-config-v1.schema.json"
SCHEMA_IN_WHEEL = f"proof/config/{SCHEMA_NAME}"

VALID_CONFIG = """\
version: 1

project:
  name: wheel-check
  type: php

verification:
  profile: php
  checks:
    - id: php-tests
      name: PHP Tests
      command: [vendor/bin/phpunit]
      required: true
"""
INVALID_CONFIG = VALID_CONFIG.replace("profile: php", "profile: symfony")
INVALID_CONFIG_ERROR = (
    "Configuration error:\n"
    "- verification.profile: unsupported profile 'symfony' (supported: php, laravel)\n"
)

LOCATE_PACKAGE = """\
# locate the installed package
import json, sysconfig
from importlib.metadata import version
import proof
print(json.dumps({
    "package": proof.__file__,
    "site": sysconfig.get_path("purelib"),
    "version": version("proof-engine"),
}))
"""


class VerificationError(Exception):
    """Raised when the wheel does not behave as required."""


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify a built PROOF wheel.")
    parser.add_argument("wheel", type=Path, help="exactly one wheel file")
    wheel = parser.parse_args().wheel.resolve(strict=True)

    with tempfile.TemporaryDirectory(prefix="proof-wheel-") as temporary:
        root = Path(temporary).resolve()
        if root.is_relative_to(REPOSITORY):
            raise SystemExit(f"FAILED: {root} is inside the repository")
        try:
            verify(wheel, root)
        except VerificationError as error:
            raise SystemExit(f"FAILED: {error}") from None
    print(f"Wheel verified: {wheel.name}")


def verify(wheel: Path, root: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        check(
            f"wheel contains {SCHEMA_IN_WHEEL}",
            SCHEMA_IN_WHEEL in archive.namelist(),
        )

    environment = root / "venv"
    venv.create(environment, with_pip=True)
    scripts = environment / ("Scripts" if os.name == "nt" else "bin")
    python = str(scripts / "python")
    proof = str(scripts / "proof")
    work = root / "work"
    work.mkdir()

    expect(work, [python, "-m", "pip", "install", "--quiet", str(wheel)], 0)
    expect(work, [python, "-m", "pip", "check"], 0)

    located = json.loads(expect(work, [python, "-c", LOCATE_PACKAGE], 0).stdout)
    site = Path(located["site"]).resolve()
    check("site-packages is in the new environment", site.is_relative_to(environment))
    check(
        "proof is imported from the new environment",
        Path(located["package"]).resolve() == site / "proof" / "__init__.py",
    )

    valid = work / "valid.yaml"
    invalid = work / "invalid.yaml"
    valid.write_text(VALID_CONFIG, encoding="utf-8")
    invalid.write_text(INVALID_CONFIG, encoding="utf-8")
    plant_decoy_schemas(work, environment, site)

    version = expect(work, [proof, "version"], 0)
    check(
        "proof version matches the package version",
        version.stdout == f"PROOF Engine {located['version']}\n",
    )
    help_text = expect(work, [proof, "--help"], 0).stdout
    check("proof --help lists the validate command", "validate" in help_text)

    accepted = expect(work, [proof, "validate", str(valid)], 0)
    check(
        "valid configuration is confirmed", "Configuration is valid" in accepted.stdout
    )
    rejected = expect(work, [proof, "validate", str(invalid)], 1)
    check("invalid configuration is explained", rejected.stderr == INVALID_CONFIG_ERROR)

    # Without its own schema the package must fail. If it still works, it is using
    # one of the decoys, the repository, or another copy.
    (site / SCHEMA_IN_WHEEL).unlink()
    broken = expect(work, [proof, "validate", str(valid)], 3)
    check(
        "only the packaged schema is used",
        "schema is missing from this installation" in broken.stderr,
    )


def plant_decoy_schemas(work: Path, environment: Path, site: Path) -> None:
    """Place schemas that accept everything where a careless lookup would find them."""
    directories = [work, site]
    while directories[-1] != environment:
        directories.append(directories[-1].parent)
    for directory in directories:
        for decoy in (directory / SCHEMA_NAME, directory / "schemas" / SCHEMA_NAME):
            decoy.parent.mkdir(exist_ok=True)
            decoy.write_text("{}", encoding="utf-8")


def expect(
    work: Path, command: list[str], exit_code: int
) -> subprocess.CompletedProcess[str]:
    """Run a command outside the repository and require an exact exit code."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env |= {"NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"}
    result = subprocess.run(
        command,
        cwd=work,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=300,
    )
    shown = " ".join([Path(command[0]).name, *command[1:]]).split("\n")[0]
    if result.returncode != exit_code:
        raise VerificationError(
            f"{shown}: expected exit code {exit_code}, got {result.returncode}\n"
            f"{result.stdout}{result.stderr}"
        )
    print(f"ok: {shown} (exit code {exit_code})")
    return result


def check(description: str, passed: bool) -> None:
    if not passed:
        raise VerificationError(description)
    print(f"ok: {description}")


if __name__ == "__main__":
    main()
