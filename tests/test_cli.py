"""Tests for the PROOF command-line interface."""

from typer.testing import CliRunner

import proof.cli.main as cli_main
from proof import __version__

runner = CliRunner()


def test_help_displays_application_description() -> None:
    result = runner.invoke(cli_main.app, ["--help"])

    assert result.exit_code == 0
    assert "Evidence-based software verification" in result.output


def test_version_displays_current_version() -> None:
    result = runner.invoke(cli_main.app, ["version"])

    assert result.exit_code == 0
    assert f"PROOF Engine {__version__}" in result.output


def test_main_invokes_application(monkeypatch) -> None:
    called = False

    def fake_app() -> None:
        nonlocal called
        called = True

    monkeypatch.setattr(cli_main, "app", fake_app)

    cli_main.main()

    assert called
