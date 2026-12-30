"""PROOF command-line application."""

from pathlib import Path
from typing import Annotated

import typer

from proof import __version__
from proof.config import ConfigError, ConfigIssue, ConfigSystemError, load_config
from proof.config.errors import escape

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


def main() -> None:
    """Run the PROOF command-line application."""
    app()


if __name__ == "__main__":
    main()
