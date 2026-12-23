import pytest

from lychyna import __version__
from lychyna.cli import main


def test_version(capsys):
    with pytest.raises(SystemExit) as stop:
        main(["--version"])
    assert stop.value.code == 0
    assert __version__ == "0.1.0"
    assert capsys.readouterr().out == "lychyna 0.1.0\n"
