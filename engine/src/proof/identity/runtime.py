"""Facts about the environment, collected without running project code."""

import os
import platform
import re
import selectors
import shutil
import subprocess
import time
from pathlib import Path

from proof.identity.errors import ExecutableInsideProjectError, ExecutableLookupError
from proof.identity.models import PhpReason, RuntimeIdentity

PHP_TIMEOUT_SECONDS = 10.0
PHP_OUTPUT_LIMIT = 4096

# Distribution suffixes such as "-1ubuntu2" are packaging details and are dropped.
_PHP_VERSION = re.compile(
    rb"PHP (\d{1,3}\.\d{1,3}\.\d{1,3}(?:(?:alpha|beta|RC)\d{1,3}|-dev)?)(?=[ +-])"
)


def collect_runtime(project: Path) -> RuntimeIdentity:
    """Describe the environment. A missing PHP is recorded, not an error."""
    php_version, php_reason = _probe_php(project)
    return RuntimeIdentity(
        python_version=platform.python_version(),
        python_implementation=platform.python_implementation(),
        os_name=platform.system(),
        machine=platform.machine(),
        php_version=php_version,
        php_reason=php_reason,
    )


def find_executable(name: str, project: Path) -> str | None:
    """Find a program on PATH, refusing one that the project could control.

    A location that cannot be checked, for example because a directory has just
    disappeared, is an error: the program must not run unchecked.
    """
    try:
        return _find_outside(name, project)
    except OSError as error:
        raise ExecutableLookupError(
            f"the location of the '{name}' program could not be checked"
        ) from error


def _find_outside(name: str, project: Path) -> str | None:
    found = shutil.which(name)
    if found is None:
        return None
    path = os.path.abspath(found)
    directory, filename = os.path.split(path)
    locations = (
        path,
        os.path.join(os.path.realpath(directory), filename),
        os.path.realpath(path),
    )
    # Compare file identities, because spellings differ on some file systems.
    project_status = os.stat(project)
    for location in locations:
        for parent in Path(location).parents:
            if os.path.samestat(os.stat(parent), project_status):
                raise ExecutableInsideProjectError(
                    f"the '{name}' program found on PATH is inside the project"
                )
    return path


def _probe_php(project: Path) -> tuple[str | None, PhpReason | None]:
    try:
        executable = find_executable("php", project)
    except ExecutableInsideProjectError:
        return None, "php_inside_project"
    except ExecutableLookupError:
        return None, "php_probe_failed"
    if executable is None:
        return None, "php_not_found"
    try:
        exit_code, output = _run_php(executable)
    except TimeoutError:
        return None, "php_probe_timeout"
    except OSError:
        return None, "php_probe_failed"
    if len(output) > PHP_OUTPUT_LIMIT:
        return None, "php_output_unrecognized"
    if exit_code != 0:
        return None, "php_probe_failed"
    match = _PHP_VERSION.match(output)
    if match is None:
        return None, "php_output_unrecognized"
    return match[1].decode("ascii"), None


def _run_php(executable: str) -> tuple[int | None, bytes]:
    """Run "php -n -v", reading at most one byte more than the output limit.

    "-n" ignores php.ini, which could load extensions. The working directory and
    environment give PHP no connection to the project.
    """
    deadline = time.monotonic() + PHP_TIMEOUT_SECONDS
    output = b""
    with (
        subprocess.Popen(
            [executable, "-n", "-v"],
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        ) as process,
        # Unlike select.select(), this accepts descriptors above 1023.
        selectors.DefaultSelector() as selector,
    ):
        assert process.stdout is not None
        try:
            selector.register(process.stdout, selectors.EVENT_READ)
            while len(output) <= PHP_OUTPUT_LIMIT:
                remaining = max(0.0, deadline - time.monotonic())
                if not selector.select(remaining):
                    raise TimeoutError
                chunk = process.stdout.read(PHP_OUTPUT_LIMIT + 1 - len(output))
                if not chunk:
                    process.wait(max(0.0, deadline - time.monotonic()))
                    break
                output += chunk
        except subprocess.TimeoutExpired as error:
            raise TimeoutError from error
        finally:
            process.kill()
    return process.returncode, output
