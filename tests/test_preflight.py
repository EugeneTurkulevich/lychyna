"""`preflight`: what to read before the first export, in one report, with nothing written."""
import subprocess

import pytest

from lychyna.cli import main

POLICY = """
[[entity]]
words = ["acme"]
pseudo = ["norvi"]
"""


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=Dev", "-c", "user.email=d@x.test", *args],
                   cwd=repo, check=True, capture_output=True)


def snapshot(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


@pytest.fixture
def places(tmp_path):
    project, vault = tmp_path / "project", tmp_path / "vault"
    project.mkdir(), vault.mkdir()
    (vault / "policy.toml").write_text(POLICY)
    (project / "app.py").write_text("NAME = 'acme'\nOWNER = 'dana@brightmail.io'\n")
    git(project, "init", "-q")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "one")
    return project, vault


def run(project, vault, capsys):
    code = main(["preflight", "--project", str(project), "--vault", str(vault)])
    return code, capsys.readouterr().out


def test_a_clean_project_passes_and_the_vault_is_untouched(places, capsys):
    project, vault = places
    before = snapshot(vault)
    code, out = run(project, vault, capsys)
    assert code == 0
    assert out.startswith("1. values that identify") and "e-mail 'dana@brightmail.io'" in out
    assert "export would pass: 1 files" in out
    assert "the vault was not written to" in out
    assert snapshot(vault) == before
    assert not list(vault.parent.glob(".lychyna-preflight-mirror"))


def test_what_export_would_refuse_comes_first_and_the_exit_code_says_so(places, capsys):
    project, vault = places
    (project / "notes.md").write_text("see %61cme\n")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "two")
    before = snapshot(vault)
    code, out = run(project, vault, capsys)
    assert code == 1
    assert out.startswith("1. export would refuse")
    assert "notes.md" in out and "export would pass" not in out
    assert snapshot(vault) == before


def test_a_policy_that_cannot_be_read_is_the_whole_report(places, capsys):
    project, vault = places
    (vault / "policy.toml").write_text(POLICY + '[[stub]]\npath = "gone.py"\n')
    code, out = run(project, vault, capsys)
    assert code == 1 and "1. export would refuse" in out and "gone.py" in out


def test_an_active_export_is_neither_a_reason_to_refuse_nor_changed(places, capsys, tmp_path):
    project, vault = places
    assert main(["export", "--project", str(project), "--mirror", str(tmp_path / "m"), "--vault", str(vault)]) == 0
    capsys.readouterr()
    before = snapshot(vault)
    code, out = run(project, vault, capsys)
    assert code == 0 and "export would pass" in out
    assert snapshot(vault) == before


def test_files_that_name_a_stubbed_module_are_a_point_of_their_own(places, capsys):
    project, vault = places
    (project / "rules.py").write_text("def price(x):\n    return x * 3\n")
    (project / "test_rules.py").write_text("from rules import price\n\n\ndef test_price():\n    assert price(2) == 6\n")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "two")
    (vault / "stubs").mkdir()
    (vault / "stubs" / "rules.py").write_text("def price(x):\n    raise NotImplementedError\n")
    (vault / "policy.toml").write_text(POLICY + '[[stub]]\npath = "rules.py"\n')
    code, out = run(project, vault, capsys)
    assert code == 0
    assert "exported files that name the stubbed rules.py" in out
    assert "its own test: test_rules.py (uses 1 of its names" in out
