"""PROOF command-line application."""

from pathlib import Path
from typing import Annotated

import typer

from proof import __version__
from proof.config import ConfigError, ConfigIssue, ConfigSystemError, load_config
from proof.config.errors import escape
from proof.identity import IdentityError, ProjectIdentity, inspect_project

app = typer.Typer(
    name="proof",
    help="Evidence-based software verification.",
    no_args_is_help=True,
    add_completion=False,
)


@app.callback()
def main_callback() -> None:
    """Evidence-based software verification."""


@app.command()
def version() -> None:
    """Display the PROOF Engine version."""
    typer.echo(f"PROOF Engine {__version__}")


@app.command()
def validate(
    # A string, because Path("") would silently mean the current directory. This
    # also leaves all file checks to the loader.
    path: Annotated[
        str, typer.Argument(help="Configuration file to validate.")
    ] = "proof.yaml",
) -> None:
    """Validate a PROOF configuration without executing its checks."""
    try:
        if not path:
            raise ConfigError([ConfigIssue("path", "must not be empty")])
        config = load_config(Path(path))
    except ConfigError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1) from error
    except ConfigSystemError as error:
        typer.echo(f"Internal error: {error}", err=True)
        raise typer.Exit(code=3) from error

    typer.echo(
        f"Configuration is valid: {escape(path)} "
        f"(checks defined: {len(config.verification.checks)}, none executed)"
    )


@app.command()
def inspect() -> None:
    """Identify the source in the current Git repository without running it."""
    try:
        identity = inspect_project(Path("."))
    except IdentityError as error:
        typer.echo(f"Identity error: {error}", err=True)
        raise typer.Exit(code=1) from error

    typer.echo(_format_identity(identity))
    if identity.git.dirty_state == "unknown":
        typer.echo(
            "Identity error: the working-tree state could not be determined", err=True
        )
        raise typer.Exit(code=1)


def _format_identity(identity: ProjectIdentity) -> str:
    git, source, runtime = identity.git, identity.source, identity.runtime
    state: str = git.dirty_state
    if git.dirty_reasons:
        state += f" ({', '.join(git.dirty_reasons)})"
    remote = git.remote_url or f"not recorded ({git.remote_url_reason})"
    if git.remote_name:
        remote = f"{git.remote_name} {remote}"
    rows = {
        "Commit": git.commit,
        "Branch": "detached HEAD" if git.branch is None else escape(git.branch),
        "Remote": remote,
        "State": state,
        "Algorithm": source.algorithm,
        "Fingerprint": source.digest,
        "Files": str(source.file_count),
        "Bytes": str(source.byte_count),
        "Python": f"{runtime.python_implementation} {runtime.python_version}",
        "Platform": f"{runtime.os_name} {runtime.machine}",
        "PHP": runtime.php_version or f"not available ({runtime.php_reason})",
    }
    return "\n".join(f"{name + ':':<13}{value}" for name, value in rows.items())


def main() -> None:
    """Run the PROOF command-line application."""
    app()


if __name__ == "__main__":
    main()
