import base64
import os

import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.vaultcrypt import new_key_file
from lychyna.workflow import Vault, encrypt_vault, export, import_changes, verify
from test_workflow import commit, edit, env, sh  # noqa: F401  (fixture)

REAL = (b"acme", b"blue", b"river", b"norvi", b"tarno", b"gudep")


@pytest.fixture
def key(tmp_path):
    path = tmp_path / "keys" / "vault.key"
    path.parent.mkdir()
    new_key_file(path)
    return path


def state_bytes(vault):
    """Everything in the vault except the hand-written policy, as the bytes that were sealed.

    The sealed audit log is base64 text: in a few kilobytes of it a four-letter name turns
    up by chance once in a few hundred runs, which says nothing about a leak. Its lines are
    decoded back to ciphertext, where such a coincidence does not happen in practice.
    """
    parts = []
    for p in vault.iterdir():
        if p.name == "audit.jsonl.enc":
            parts += [base64.b64decode(line) for line in p.read_bytes().splitlines()]
        elif p.name != "policy.toml":
            parts.append(p.read_bytes())
    return b"".join(parts)


def test_key_file_is_private_and_never_overwritten(key):
    assert key.stat().st_mode & 0o777 == 0o600 and len(key.read_text().strip()) == 64
    with pytest.raises(Stop, match="already exists"):
        new_key_file(key)


def test_encrypted_cycle_leaves_no_name_or_pseudonym_in_the_vault(env, key):
    r, m, v = env
    export(r, m, v, key=key)
    verify(m, v, key=key)
    edit(m / "tarno_vokel/norvi_client.py", "sum(items)", "sum(items, 0)")
    branch = import_changes(r, m, v, key=key)["branch"]
    sh(r, "git", "merge", "-q", branch)
    assert "sum(items, 0)" in (r / "blue_river/acme_client.py").read_text()
    data = state_bytes(v).lower()
    assert not any(word in data for word in REAL)
    assert sorted(p.name for p in v.iterdir()) == [
        "audit.jsonl.enc", "fingerprint.key.enc", "manifest.json.enc", "map.json.enc",
        "policy.toml", "vault.sealed"]
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in v.iterdir() if p.name != "policy.toml")
    assert [row["event"] for row in Vault(v, key=key).audit_rows()] == ["export", "import"]
    # The map survives: a second export gives the same mirror names.
    export(r, m.with_name("mirror2"), v, replace=True, key=key)
    assert (m.with_name("mirror2") / "tarno_vokel/norvi_client.py").exists()


def test_encrypted_vault_fails_closed(env, key, tmp_path):
    r, m, v = env
    export(r, m, v, key=key)
    with pytest.raises(Stop, match="encrypted: pass --key"):
        import_changes(r, m, v)
    other = tmp_path / "keys" / "other.key"
    new_key_file(other)
    with pytest.raises(Stop, match="wrong key"):
        verify(m, v, key=other)
    with pytest.raises(Stop, match="cannot read a key"):
        verify(m, v, key=tmp_path / "keys" / "missing.key")

    sealed = (v / "map.json.enc").read_bytes()
    (v / "map.json.enc").write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    with pytest.raises(Stop, match="map.json: cannot be opened"):
        verify(m, v, key=key)
    (v / "map.json.enc").write_bytes((v / "manifest.json.enc").read_bytes())  # a valid file, wrong role
    with pytest.raises(Stop, match="map.json: cannot be opened"):
        verify(m, v, key=key)
    (v / "map.json.enc").unlink()  # a lost map must not read as "nothing exported"
    with pytest.raises(Stop, match="incomplete"):
        export(r, m.with_name("mirror2"), v, replace=True, key=key)
    (v / "map.json.enc").write_bytes(sealed)
    verify(m, v, key=key)

    (v / "map.json").write_text("[]")  # a planted plain file beside the sealed one
    with pytest.raises(Stop, match="unencrypted files"):
        verify(m, v, key=key)
    (v / "map.json").unlink()
    (v / "vault.sealed").unlink()
    with pytest.raises(Stop, match="no key mark"):
        verify(m, v, key=key)


def test_key_must_stay_outside_vault_mirror_and_project(env, key):
    r, m, v = env
    for place in (v, r):
        inside = place / "vault.key"
        inside.write_text(key.read_text())
        with pytest.raises(Stop, match="outside"):
            export(r, m, v, key=inside)
        inside.unlink()
    assert not m.exists() and not (v / "vault.sealed").exists()


def test_plain_vault_is_converted_in_place_and_keeps_its_map(env, key, capsys):
    r, m, v = env
    export(r, m, v)
    before = (v / "map.json").read_text()
    with pytest.raises(Stop, match="not encrypted yet"):
        verify(m, v, key=key)
    assert main(["encrypt", "--vault", str(v), "--key", str(key)]) == 0
    assert "sealed: map.json, manifest.json, audit.jsonl, fingerprint.key" in capsys.readouterr().out
    assert not any(word in state_bytes(v).lower() for word in REAL)
    assert Vault(v, key=key).read("map.json") == before
    assert main(["encrypt", "--vault", str(v), "--key", str(key)]) == 1  # already encrypted
    args = ["--mirror", str(m), "--vault", str(v)]
    assert main(["verify", *args]) == 1 and main(["verify", *args, "--key", str(key)]) == 0
    os.environ["LYCHYNA_KEY_FILE"] = str(key)
    try:
        assert main(["import", "--project", str(r), *args]) == 0
    finally:
        del os.environ["LYCHYNA_KEY_FILE"]
    assert [row["event"] for row in Vault(v, key=key).audit_rows()] == ["export"]


def test_keygen_command(tmp_path, capsys):
    path = tmp_path / "k"
    assert main(["keygen", "--key", str(path)]) == 0 and path.stat().st_mode & 0o777 == 0o600
    assert main(["keygen", "--key", str(path)]) == 1
