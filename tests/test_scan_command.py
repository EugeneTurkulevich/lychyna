"""`scan`: the rule scanner over what the policy exports, with nothing written anywhere.

The scanner itself is replaced in every test: only what it is given and what becomes of its
answer is checked here.
"""
import subprocess
import types

import pytest

from lychyna import cli, codebook, workflow


FINGERPRINT_KEY = "ab" * 32


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=Dev", "-c", "user.email=d@x.test", *args],
                   cwd=repo, check=True, capture_output=True)


def snapshot(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


@pytest.fixture
def places(tmp_path):
    project, vault = tmp_path / "project", tmp_path / "vault"
    project.mkdir(), vault.mkdir()
    (vault / "policy.toml").write_text('withhold = ["private/*"]\nallow_secret = ["f00d"]\n')
    for path, data in {"app.py": b"A = 1\r\n", "docs/note.md": "ключ".encode(), "logo.bin": b"\0\1",
                       "latin.txt": b"\xff\xfe", "deploy.pem": b"pem", "private/a.txt": b"home"}.items():
        (project / path).parent.mkdir(exist_ok=True)
        (project / path).write_bytes(data)
    (project / "link").symlink_to("app.py")
    git(project, "init", "-q")
    git(project, "add", "-A", "-f")
    git(project, "commit", "-qm", "one")
    # Neither an edit nor a new file that is not committed is scanned.
    (project / "app.py").write_text("A = 2\n")
    (project / "new.py").write_text("B = 1\n")
    return project, vault


@pytest.fixture
def key_file(tmp_path):
    path = tmp_path / "vault.key"
    path.write_text("11" * 32 + "\n")
    return path


@pytest.fixture
def scanner(monkeypatch):
    """Replaces the scanner; `answer` is what it reports, `calls` what it was given."""
    fake = types.SimpleNamespace(answer=[], calls=[])

    def secret_problems(files, key, allowed=(), shown=None):
        fake.calls.append((dict(files), key, list(allowed), shown))
        return list(fake.answer)

    monkeypatch.setattr(workflow, "secret_problems", secret_problems)
    return fake


def run(places, *more):
    return cli.main(["scan", "--project", str(places[0]), "--vault", str(places[1]), *more])


@pytest.fixture(autouse=True)
def no_key_from_outside(monkeypatch):
    monkeypatch.delenv("LYCHYNA_KEY_FILE", raising=False)


def test_clean_project(places, scanner, capsys):
    assert run(places) == 0
    assert capsys.readouterr().out == "no secrets found\n"
    (files, _, allowed, _), = scanner.calls
    assert files == {"app.py": "A = 1\r\n", "docs/note.md": "ключ"}
    assert allowed == ["f00d"]


def test_findings_are_printed_as_reported(places, scanner, capsys):
    answer = ["possible secret b: app.py: line 1", "possible secret a: docs/note.md: line 1"]
    scanner.answer = list(answer)
    assert run(places) == 1
    out = capsys.readouterr()
    # A new vault has no fingerprint key, and scan does not make one: it says so.
    assert out.out == "\n".join(answer) + "\nthis vault has no fingerprint key yet, so these fingerprints " \
                      "will not match later: take the ones `export` prints for allow_secret\n" and out.err == ""


def test_reads_the_same_files_as_identifiers(places, scanner, monkeypatch):
    seen = []
    monkeypatch.setattr(workflow, "identifiers", lambda files, visible: seen.append(dict(files)) or [])
    workflow.visible_identifiers(*places)
    workflow.scan_secrets(*places)
    assert seen == [scanner.calls[0][0]]


@pytest.mark.parametrize("encrypted", [False, True])
@pytest.mark.parametrize("answer", [[], ["possible secret"]])
def test_new_vault_and_project_are_left_untouched(places, scanner, key_file, encrypted, answer):
    scanner.answer = answer
    before = [snapshot(p) for p in places]
    assert run(places, *(["--key", str(key_file)] if encrypted else [])) == len(answer)
    assert [snapshot(p) for p in places] == before
    assert len(scanner.calls[0][1]) == 32


@pytest.mark.parametrize("encrypted", [False, True])
def test_existing_fingerprint_key_is_used(places, scanner, key_file, encrypted):
    # Fingerprints in allow_secret were made with the vault's own key.
    key = key_file if encrypted else None
    workflow.Vault(places[1], need_entities=False, key=key).write("fingerprint.key", FINGERPRINT_KEY)
    before = snapshot(places[1])
    assert run(places, *(["--key", str(key)] if key else [])) == 0
    assert scanner.calls[0][1] == bytes.fromhex(FINGERPRINT_KEY)
    assert snapshot(places[1]) == before


def test_other_commands_still_save_the_key_and_the_mark(places, key_file):
    vault = workflow.Vault(places[1], need_entities=False, key=key_file)
    assert vault.secret_key() == vault.secret_key()
    assert set(snapshot(places[1])) == {"policy.toml", "vault.sealed", "fingerprint.key.enc"}


def test_refusal_is_not_a_clean_result(places, scanner, key_file, capsys):
    workflow.Vault(places[1], need_entities=False, key=key_file)
    assert run(places) == 1
    out = capsys.readouterr()
    assert out.out == "" and "STOP: scan refused" in out.err and "pass --key" in out.err
    assert scanner.calls == []


def test_report_only_commands_leave_a_new_vault_untouched(places, key_file, capsys):
    """identifiers, fields and status say they save nothing: with a key on a new vault they
    used to write the key mark."""
    before = snapshot(places[1])
    for command in (["identifiers", "--project", str(places[0])],
                    ["fields", "--project", str(places[0]), "--keys", "label"], ["status"]):
        assert cli.main([*command, "--vault", str(places[1]), "--key", str(key_file)]) == 0
        assert snapshot(places[1]) == before, command
