import base64
import os
import subprocess
import sys
import unicodedata

import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.workflow import export, import_changes, verify

POLICY = """
allow = ["search", "archive"]
[[entity]]
words = ["blue", "river"]
pseudo = ["tarno", "vokel"]
[[entity]]
words = ["acme"]
pseudo = ["norvi"]
[[entity]]
words = ["arc"]
mode = "word"
pseudo = ["gudep"]
"""
FILES = {
    "blue_river/__init__.py": b"",
    "blue_river/acme_client.py":
        b"class AcmeClient:\n    URL = 'https://acmebilling.test'\n\n"
        b"    def total(self, items):\n        return sum(items)\n\n\n"
        b"class ArcIndex:\n    def search(self, archive, q):\n"
        b"        return [a for a in archive if q in a]\n",
    "blue_river/legacy.py": b"OLD = 'BLUERIVER'\n",
    "tests/test_blue_river.py":
        b"import unittest\n\nfrom blue_river.acme_client import AcmeClient, ArcIndex\n\n\n"
        b"class BlueRiverTest(unittest.TestCase):\n    def test_total(self):\n"
        b"        self.assertEqual(AcmeClient().total([1, 2]), 3)\n\n    def test_search(self):\n"
        b"        self.assertEqual(ArcIndex().search(['ab', 'c'], 'a'), ['ab'])\n",
    "tests/__init__.py": b"",
    "crlf.txt": b"Blue River\r\nacme\r\n",
    "raw.txt": b"Blue River\r\nacme\r\n",
    "no_newline.md": "Проєкт blueRiver для Acme — blue-river".encode(),
    "run.sh": b"#!/bin/sh\necho ACME\n",
    "logo.bin": b"\x00\x01acme",
    "deploy.pem": b"tracked key of acme\n",
    ".gitignore": b".env\n__pycache__/\n",
    ".gitattributes": b"* text=auto\nraw.txt -text\n",
}


def sh(cwd, *args, ok=True):
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    assert not ok or r.returncode == 0, r.stdout + r.stderr
    return r


def commit(repo, message="change"):
    sh(repo, "git", "add", "-A")
    sh(repo, "git", "-c", "user.name=Dev", "-c", "user.email=d@acme.test", "commit", "-qm", message)


@pytest.fixture
def env(tmp_path):
    r, m, v = tmp_path / "acme-real", tmp_path / "mirror", tmp_path / "vault"
    r.mkdir(), v.mkdir()
    (v / "policy.toml").write_text(POLICY)
    sh(r, "git", "init", "-q", "-b", "main")
    sh(r, "git", "config", "core.autocrlf", "false")
    sh(r, "git", "config", "user.name", "Dev")
    sh(r, "git", "config", "user.email", "d@acme.test")
    for path, data in FILES.items():
        (r / path).parent.mkdir(exist_ok=True)
        (r / path).write_bytes(data)
    (r / "run.sh").chmod(0o755)
    commit(r, "secret acme history")
    (r / ".env").write_text("ACME_TOKEN=1")
    return r, m, v


def edit(path, old, new):
    text = path.read_bytes().decode()
    assert old in text
    path.write_bytes(text.replace(old, new).encode())


def suite(repo):
    return sh(repo, sys.executable, "-m", "unittest", "discover", "-q")


def test_mirror_is_clean_and_works(env):
    r, m, v = env
    result = export(r, m, v)
    assert set(result["withheld"]) == {"logo.bin", "deploy.pem"}
    assert not (m / ".env").exists()
    assert (m / "tarno_vokel/norvi_client.py").exists()
    assert (m / "raw.txt").read_bytes() == b"Tarno Vokel\r\nnorvi\r\n"
    # text=auto: git stores LF, and export works on what git stores.
    assert (m / "crlf.txt").read_bytes() == b"Tarno Vokel\nnorvi\n"
    assert os.access(m / "run.sh", os.X_OK)
    verify(m, v)
    log = sh(m, "git", "log", "--all", "--format=%an %ae %s").stdout
    assert "acme" not in log.lower() and "lychyna" not in log.lower()
    suite(r), suite(m)
    assert import_changes(r, m, v)["branch"] is None


def test_agent_work_merges_with_parallel_edits(env):
    r, m, v = env
    export(r, m, v)
    client = m / "tarno_vokel/norvi_client.py"
    edit(client, "return sum(items)", "return sum(items, 0)")
    (m / "tarno_vokel/norvi_billing_v2.py").write_text("class NorviBillingV2:\n    pass\n")
    (m / "tarno_vokel/legacy.py").unlink()
    suite(m)

    edit(r / "blue_river/acme_client.py", "if q in a]", "if q == a or q in a]")
    commit(r)
    head = sh(r, "git", "rev-parse", "HEAD").stdout
    result = import_changes(r, m, v)
    assert sh(r, "git", "rev-parse", "HEAD").stdout == head
    assert not sh(r, "git", "status", "--porcelain").stdout

    sh(r, "git", "-c", "user.name=Dev", "-c", "user.email=d@x", "merge", "-q", "--no-edit", result["branch"])
    merged = (r / "blue_river/acme_client.py").read_text()
    assert "sum(items, 0)" in merged and "q == a or q in a" in merged
    assert (r / "blue_river/acme_billing_v2.py").read_text() == "class AcmeBillingV2:\n    pass\n"
    assert not (r / "blue_river/legacy.py").exists()
    for path in ("logo.bin", "deploy.pem", "crlf.txt", "raw.txt", "no_newline.md"):
        assert (r / path).read_bytes() == FILES[path]
    suite(r)


def test_conflicting_edits_become_a_git_conflict(env):
    r, m, v = env
    export(r, m, v)
    edit(m / "tarno_vokel/norvi_client.py", "sum(items)", "sum(items, 0)")
    edit(r / "blue_river/acme_client.py", "sum(items)", "sum(list(items))")
    commit(r)
    branch = import_changes(r, m, v)["branch"]
    assert sh(r, "git", "merge", branch, ok=False).returncode == 1
    assert "<<<<<<<" in (r / "blue_river/acme_client.py").read_text()


@pytest.mark.parametrize("text", [
    "BLUEriver", "blue/river", "blue  river", "monarch", "aCmE", "%61cme",
    "\\u0061cme", base64.b64encode(b"host=acme;").decode(), b"xx acme".hex(),
    # Inside bytes that are not text as a whole, and in a block wrapped over lines.
    base64.b64encode(b"\x30\x82\xff\x0c\x04acme1\x0b").decode(), (b"\xff\x0c\x04acme\x0b\xff").hex(),
    # A wrapped block one character too long for base64 is still read up to that character.
    "\n".join((lambda s: [s[:44], s[44:] + "A"])(base64.b64encode(b"\x30\x82" + b"k" * 28 + b" acme corp" + b"\x01" * 20).decode())),
    base64.b64encode(b"\xff\xfe\x00host=acme;\xff\x01").decode(), (b"\xff\xfe issued to acme \xff").hex(),
    "\n".join((lambda s: [s[:44], s[44:]])(base64.b64encode(b"\x30\x82" + b"k" * 28 + b" acme corp" + b"\x01" * 20).decode())),
])
def test_export_refuses_what_it_cannot_hide(env, text):
    r, m, v = env
    (r / "odd.txt").write_text(text)
    commit(r)
    with pytest.raises(Stop, match="odd.txt"):
        export(r, m, v)
    assert not m.exists()


def test_verify_sees_names_added_later(env):
    r, m, v = env
    export(r, m, v)
    (m / "note.txt").write_text("ask ACME")
    with pytest.raises(Stop, match="note.txt"):
        verify(m, v)


@pytest.mark.parametrize("name, data, message", [
    ("a.py", b"NorvClient()", "damaged"),
    ("norvx.py", b"", "damaged"),
    ("a.py", b"AcmeClient()", "mask back"),
    ("a.py", b"researchgudeps", "mask back"),
    ("a.dat", b"\x00", "binary"),
    ("logo.bin", b"text", "not exported"),
    (".env", b"x", None),
    ("NO_NEWLINE.md", b"x", "collides"),
])
def test_import_refuses(env, name, data, message):
    r, m, v = env
    export(r, m, v)
    (m / name).write_bytes(data)
    if message is None:  # ignored by .gitignore: never travels back
        assert import_changes(r, m, v)["branch"] is None
        return
    with pytest.raises(Stop, match=message) as stop:
        import_changes(r, m, v)
    assert "acme" not in str(stop.value).lower()
    assert "lychyna" not in sh(r, "git", "branch", "-a").stdout


def test_import_refuses_symlinks_and_ignores_mirror_git_config(env, tmp_path):
    r, m, v = env
    export(r, m, v)
    marker = tmp_path / "pwned"
    sh(m, "git", "config", "core.fsmonitor", f"touch {marker};")
    import_changes(r, m, v)
    assert not marker.exists()
    (m / "link.txt").symlink_to(r / ".env")
    with pytest.raises(Stop, match="plain file"):
        import_changes(r, m, v)


def test_accept_unblocks_a_false_alarm(env):
    r, m, v = env
    export(r, m, v)
    (m / "a.txt").write_text("norv")
    with pytest.raises(Stop):
        import_changes(r, m, v)
    assert import_changes(r, m, v, accept=["norv"])["branch"]


def test_second_cycle_keeps_the_map(env):
    r, m, v = env
    export(r, m, v)
    touched = {"tarno_vokel/norvi_client.py": b"class NorviClient:\n    norv = 1\n",
               "tarno_vokel/norvi_new.py": b"GUDEP = 'tarnoVokel'\n"}
    for path, data in touched.items():
        (m / path).write_bytes(data)
    with pytest.raises(Stop, match="damaged"):
        import_changes(r, m, v)
    sh(r, "git", "merge", "-q", import_changes(r, m, v, accept=["norv1"])["branch"])
    before, m2 = (v / "map.json").read_text(), m.with_name("mirror2")
    export(r, m2, v, replace=True)
    assert (v / "map.json").read_text() == before
    for path, data in touched.items():
        assert (m2 / path).read_bytes() == data
    (m2 / "more.py").write_text("import norvi_new\n")
    assert import_changes(r, m2, v)["changed"] == ["more.py"]


def test_decomposed_unicode_is_caught(env):
    r, m, v = env
    (v / "policy.toml").write_text('[[entity]]\nwords = ["київка"]\n')
    (r / "odd.txt").write_text(unicodedata.normalize("NFD", "Київка"))
    commit(r)
    with pytest.raises(Stop, match="odd.txt"):
        export(r, m, v)


def test_layout_and_reexport(env, capsys):
    r, m, v = env
    with pytest.raises(Stop, match="outside"):
        export(r, r / "mirror", v)
    args = ["--project", str(r), "--mirror", str(m), "--vault", str(v)]
    assert main(["export", *args]) == 0
    assert main(["export", *args]) == 1
    assert main(["verify", *args[2:]]) == 0
    assert main(["import", *args]) == 0
    first = (v / "map.json").read_text()
    export(r, m.with_name("mirror2"), v, replace=True)
    assert (v / "map.json").read_text() == first


def test_status_reports_the_active_export(env, capsys):
    r, m, v = env
    export(r, m, v)
    base = sh(r, "git", "rev-parse", "HEAD").stdout[:10]
    (r / "later.txt").write_text("later")
    commit(r)  # status describes the export, not the current HEAD
    before = {p.name: p.read_bytes() for p in v.iterdir()}
    assert main(["status", "--vault", str(v)]) == 0
    assert capsys.readouterr().out == f"base {base}: {len(FILES) - 2} exported, 2 not exported\n"
    assert {p.name: p.read_bytes() for p in v.iterdir()} == before


@pytest.mark.parametrize("policy", [POLICY, ""])
def test_status_before_the_first_export(tmp_path, capsys, policy):
    (tmp_path / "policy.toml").write_text(policy)
    assert main(["status", "--vault", str(tmp_path)]) == 0
    assert capsys.readouterr().out == "nothing exported yet\n"


def test_status_refuses_a_folder_that_is_not_a_vault(tmp_path, capsys):
    assert main(["status", "--vault", str(tmp_path)]) == 1
    assert "no policy" in capsys.readouterr().err


def test_listed_spelling_survives_two_cycles(env):
    r, m, v = env
    (r / "fmt.py").write_text("class ACmeFormat:\n    pass\n")
    commit(r)
    with pytest.raises(Stop, match="'acmeformat'"):
        export(r, m, v)
    (v / "policy.toml").write_text(POLICY.replace('words = ["acme"]', 'words = ["acme"]\nspellings = ["ACme"]'))
    export(r, m, v)
    assert (m / "fmt.py").read_text() == "class NOrviFormat:\n    pass\n"
    (m / "fmt.py").write_text("class NOrviFormat:\n    x = 1\n")
    sh(r, "git", "merge", "-q", import_changes(r, m, v)["branch"])
    assert (r / "fmt.py").read_text() == "class ACmeFormat:\n    x = 1\n"


def test_export_warns_when_a_name_is_replaced_inside_a_foreign_address(env, capsys):
    from lychyna.cli import main
    r, m, v = env
    (r / "layers.js").write_text("const a = 'https://services.mapsrv.com/x1/rest/services/Roads/Acme/0';\n"
                                 "const own = 'https://acme-maps.io/Acme/api';\n"
                                 "const dev = 'http://localhost:8080/acme';\n"
                                 "const other = 'https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js';\n")
    commit(r)
    assert main(["export", "--project", str(r), "--mirror", str(m), "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert "'Acme' is replaced inside addresses of services.mapsrv.com in 1 file (layers.js)" in out
    assert "acme-maps.io" not in out and "localhost" not in out and "jsdelivr" not in out


def test_a_hidden_name_in_the_other_alphabet_is_a_leak(env):
    from lychyna.scan import skeletons
    for latin, cyrillic in (("sadyby", "садиби"), ("shevchenko", "Шевченко"), ("mariia", "Марія"), ("acme", "акме")):
        assert skeletons(latin) & skeletons(cyrillic), latin
    assert not skeletons("river") & skeletons("рівень")
    r, m, v = env
    (r / "offer.md").write_text("Сервіс «Акме» надає послуги.\nАкме, акмеподібний, АКМЕ.\n")
    commit(r)
    with pytest.raises(Stop) as stop:
        export(r, m, v)
    text = "\n".join(stop.value.problems)
    assert "'акме' (reads as a hidden name in another alphabet): 3 hits in 1 file" in text and "акмеподібний" not in text
    (r / "offer.md").write_text("разом з акмеом та Акмеами, але не акмеподібний\n")
    commit(r)
    with pytest.raises(Stop) as stop:
        export(r, m, v)
    text = "\n".join(stop.value.problems)
    assert "'акмеом'" in text and "'акмеами'" in text and "акмеподібний" not in text
    (r / "offer.md").write_text("plain\n")
    (r / "акме-notes.md").write_text("see \\u0430\\u043a\\u043c\\u0435 and %D0%B0%D0%BA%D0%BC%D0%B5\n")
    commit(r)
    with pytest.raises(Stop) as stop:
        export(r, m, v)
    text = "\n".join(stop.value.problems)
    assert "path" in text and "percent-encoded" in text and "\\u-escaped" in text
    (r / "акме-notes.md").unlink()
    (r / "offer.md").write_text("Сервіс «Акме» надає послуги.\nАкме, акмеподібний, АКМЕ.\n")
    commit(r)
    (v / "policy.toml").write_text((v / "policy.toml").read_text().replace('allow = [', 'allow = ["акме", '))
    export(r, m, v)
    (m / "notes.md").write_text("про Акме\n")
    commit(m)
    verify(m, v)                                  # allowed here; without the entry verify would stop too
    (v / "policy.toml").write_text((v / "policy.toml").read_text().replace('"акме", ', ''))
    with pytest.raises(Stop, match="reads as a hidden name in another alphabet"):
        verify(m, v)


def test_export_warns_when_a_hidden_name_is_also_an_ordinary_word(env, capsys):
    from lychyna.cli import main
    r, m, v = env
    (r / "help.md").write_text("Ask the acme next door, the acme upstairs, or any acme you know.\nAcme is the app.\n")
    commit(r)
    assert main(["export", "--project", str(r), "--mirror", str(m), "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert "'acme' stands in lower case inside sentences 3 times in 1 file (e.g. help.md)" in out
    assert "'arc' stands in lower" not in out and "'blueriver' stands in lower" not in out


def test_capital_mode_hides_the_name_and_leaves_the_ordinary_word(env):
    r, m, v = env
    text = ("Застосунок «Садиби» для будинку. У застосунку Садиби є каса; САДИБИ.\n"
            "Ваші садиби бачать оголошення, а садиби по стояку ні. Садибів багато.\n"
            "Садиби по горизонталі: квартири зі спільною стіною. Садиби стояка.\n")
    (r / "about.md").write_text(text)
    commit(r)
    policy = (v / "policy.toml").read_text()
    (v / "policy.toml").write_text(policy + '[[entity]]\nwords = ["садиби"]\nmode = "capital"\n')
    report = export(r, m, v)
    shown = (m / "about.md").read_text()
    assert "«Садиби»" not in shown and "застосунку Садиби" not in shown and "САДИБИ" not in shown
    # At the start of a sentence it may be the word: left, and said.
    assert "Садиби по горизонталі: квартири" in shown and ". Садиби стояка." in shown
    assert report["capital_starts"] == {"садиби": (2, ["about.md"])}
    assert "Ваші садиби бачать" in shown and "а садиби по стояку" in shown and "Садибів багато" in shown
    verify(m, v)
    # The agent writes the name in its stand-in and the word as a word: both come back right.
    stand_in = shown.split("«")[1].split("»")[0]
    (m / "about.md").write_text(shown + f"Новий розділ про {stand_in}: садиби можуть голосувати.\n")
    commit(m)
    sh(r, "git", "merge", "-q", import_changes(r, m, v)["branch"])
    assert (r / "about.md").read_text() == text + "Новий розділ про Садиби: садиби можуть голосувати.\n"
    # The real name written out in the mirror is still a leak, in capitals only.
    # In an identifier, a file name or a decoded view the word is the name in any letter case.
    for name, body in (("a.md", "const садиби_db = 1\n"), ("b.md", "open мої.садиби.json\n"), ("c.md", "МоїСадиби\n"),
                       ("d.md", "see «%D0%A1%D0%B0%D0%B4%D0%B8%D0%B1%D0%B8»\n"), ("садиби.md", "x\n"),
                       ("f.md", "mail user@садиби ok\n"), ("g.md", "x=садиби\n"), ("h.md", "//садиби/x\n"),
                       ("i.md", "see %D1%81%D0%B0%D0%B4%D0%B8%D0%B1%D0%B8 here\n"),
                       ("j.md", "see \\u0441\\u0430\\u0434\\u0438\\u0431\\u0438 here\n"),
                       ("e.md", "(Садиби) і <b>Садиби</b>\n")):
        (m / name).write_text(body)
        commit(m)
        with pytest.raises(Stop, match="'[^']*садиби"):
            verify(m, v)
        (m / name).unlink()
        commit(m)
    (m / "ok.md").write_text("Садиби по стояку. А ще садиби-музеї, садиби. (садиби) «садиби» <p>садиби</p>\n")
    commit(m)
    verify(m, v)
    (m / "leak.md").write_text("це Садиби\n")
    commit(m)
    with pytest.raises(Stop, match="'садиби'"):
        verify(m, v)
    (v / "policy.toml").write_text(policy + '[[entity]]\nwords = ["садиби", "плюс"]\nmode = "capital"\n')
    with pytest.raises(Stop, match="mode capital is for a name of one word"):
        export(r, m, v, replace=True)


def test_verify_refuses_a_link_to_a_folder(env, tmp_path):
    r, m, v = env
    export(r, m, v)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "note.txt").write_text("acme\n")
    (m / "linked").symlink_to(outside, target_is_directory=True)
    with pytest.raises(Stop, match="linked: not a plain directory"):
        verify(m, v)


@pytest.mark.parametrize("new", ["assets/logo.bin/readme.txt", "assets"])
def test_import_refuses_a_file_where_the_project_has_a_folder_and_the_reverse(env, new):
    r, m, v = env
    (r / "assets").mkdir()
    (r / "assets" / "logo.bin").write_bytes(b"\0\1\2")
    commit(r)
    export(r, m, v)
    assert not (m / "assets").exists()
    (m / new).parent.mkdir(parents=True, exist_ok=True)
    (m / new).write_text("hello\n")
    commit(m)
    with pytest.raises(Stop, match="a file and a folder of the project would share this name"):
        import_changes(r, m, v)
    assert "import" not in sh(r, "git", "branch", "--list", "*import*").stdout


def test_a_megabyte_of_base64_on_one_line_or_wrapped_is_read_in_one_pass():
    import time
    from lychyna.scan import decoded_views
    line = "QUJD" * 300_000
    for text in (line, "\n".join(line[i:i + 64] for i in range(0, len(line), 64)), (line[:63] + "\n") * 20_000):
        started = time.monotonic()
        assert any(kind == "base64" for kind, _ in decoded_views(text))
        assert time.monotonic() - started < 20


def wrapped(data, width=44):
    text = base64.b64encode(data).decode()
    return [text[i:i + width] for i in range(0, len(text), width)]


SECRET_BLOCK = b"\x30\x82" + b"k" * 28 + b" acme corp" + b"\x01" * 20


@pytest.mark.parametrize("lines", [
    # A block that begins after an assignment and ends before a quote.
    ['cert = "' + wrapped(SECRET_BLOCK)[0], *wrapped(SECRET_BLOCK)[1:-1], wrapped(SECRET_BLOCK)[-1] + '"'],
    # A rule of dashes right above the block is base64 by its letters, and not part of it.
    ["# " + "-" * 77, *wrapped(SECRET_BLOCK + b"\x01" * 40)],
    ["-" * 60, *wrapped(SECRET_BLOCK + b"\x01" * 40)],
    # Foreign lines of any length above the block, and two rules of dashes.
    ["x" * 41, "label", *wrapped(SECRET_BLOCK + b"\x01" * 40)],
    ["# " + "y" * 43, *wrapped(SECRET_BLOCK + b"\x01" * 40)],
    ["-" * 60, "-" * 60, *wrapped(SECRET_BLOCK + b"\x01" * 40)],
    # The last line is two characters and padding.
    wrapped(b"\x30\x82" + b"\x01" * 28 + b"acme"),
    # Two padded blocks one after the other: the first must not shift the second.
    [*wrapped(b"\x30\x82" + b"q" * 41), *wrapped(SECRET_BLOCK)],
])
def test_a_name_across_a_line_break_of_wrapped_base64_is_found(env, lines):
    r, m, v = env
    assert wrapped(b"\x30\x82" + b"q" * 41)[-1].endswith("=") and not any("acme" in line for line in lines)
    (r / "odd.txt").write_text("\n".join(lines) + "\n")
    commit(r)
    with pytest.raises(Stop, match="odd.txt"):
        export(r, m, v)


def test_a_short_name_in_binary_data_is_found_in_every_file_not_only_the_first(env):
    r, m, v = env
    (r / "a_first.txt").write_text(base64.b64encode(b"just some harmless text here").decode() + "\n")
    (r / "z_last.txt").write_text(base64.b64encode(b"\x30\x82\xff\x0c\x04acme\x0b").decode() + "\n")
    commit(r)
    with pytest.raises(Stop, match="z_last.txt"):
        export(r, m, v)
