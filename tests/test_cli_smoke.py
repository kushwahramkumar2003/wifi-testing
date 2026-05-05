from typer.testing import CliRunner

from netrecon.cli import app


runner = CliRunner()


def test_cli_help_loads():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "mitm" in result.stdout
    assert "scan" in result.stdout
    assert "report" in result.stdout
    assert "dashboard" in result.stdout
