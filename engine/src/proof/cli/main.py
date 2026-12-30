"""PROOF command-line application."""

import typer

from proof import __version__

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


def main() -> None:
    """Run the PROOF command-line application."""
    app()


if __name__ == "__main__":
    main()
