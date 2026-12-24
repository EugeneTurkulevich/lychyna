import json

import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.workflow import export, import_changes, verify
from test_workflow import commit, env, sh  # noqa: F401  (fixture)

REAL = "blue_river/acme_client.py"
STUB = '''class AcmeClient:
    URL = 'https://acmebilling.test'

    def total(self, items):
        raise NotImplementedError("not exported")


class ArcIndex:
    def search(self, archive, q):
        raise NotImplementedError("not exported")
'''


def with_stub(v, text=STUB, path=REAL):
    (v / "policy.toml").write_text((v / "policy.toml").read_text() + f'\n[[stub]]\npath = "{path}"\n')
    if text is not None:
        (v / "stubs" / path).parent.mkdir(parents=True, exist_ok=True)
        (v / "stubs" / path).write_text(text)


def test_the_mirror_gets_the_masked_stand_in_and_the_logic_stays_home(env, capsys):
    r, m, v = env
    with_stub(v)
    assert main(["export", "--project", str(r), "--mirror", str(m), "--vault", str(v)]) == 0
    assert f"stub instead of the file: {REAL} (keeps 5 of its 7 distinct lines)" in capsys.readouterr().out
    mirrored = (m / "tarno_vokel/norvi_client.py").read_text()
    assert "sum(items)" not in mirrored and "q in a" not in mirrored
    assert "class NorviClient:" in mirrored and "class GudepIndex:" in mirrored and "acme" not in mirrored.lower()
    assert json.loads((v / "manifest.json").read_text())["files"]["tarno_vokel/norvi_client.py"]["stub"] is True
    verify(m, v)


def test_other_changes_import_and_the_real_file_is_untouched(env):
    r, m, v = env
    with_stub(v)
    export(r, m, v)
    (m / "tarno_vokel/extra.py").write_text("from tarno_vokel.norvi_client import NorviClient\n")
    result = import_changes(r, m, v)
    assert result["changed"] == ["blue_river/extra.py"] and result["deleted"] == []
    sh(r, "git", "merge", "-q", result["branch"])
    assert "return sum(items)" in (r / REAL).read_text()
    assert (r / "blue_river/extra.py").read_text() == "from blue_river.acme_client import AcmeClient\n"
    export(r, m.with_name("mirror2"), v, replace=True)          # the next cycle hides it again
    assert "sum(items)" not in (m.with_name("mirror2") / "tarno_vokel/norvi_client.py").read_text()


@pytest.mark.parametrize("damage", ["edit", "delete", "mode"])
def test_a_stub_is_read_only_and_deleting_it_deletes_nothing(env, damage):
    r, m, v = env
    with_stub(v)
    export(r, m, v)
    target = m / "tarno_vokel/norvi_client.py"
    if damage == "edit":
        target.write_text(target.read_text().replace("raise NotImplementedError", "return 0  #"))
    elif damage == "delete":
        target.unlink()
    else:
        target.chmod(0o755)
    with pytest.raises(Stop, match="tarno_vokel/norvi_client.py: stands in for logic that was not exported") as stop:
        import_changes(r, m, v)
    assert "acme" not in str(stop.value).lower()                 # mirror names: the message may reach the agent
    assert not sh(r, "git", "branch", "--list", "lychyna/*").stdout.strip()


def test_a_stub_that_matches_no_file_stops_export(env):
    r, m, v = env
    with_stub(v, path="blue_river/acme_cilent.py")                # a typo would export the real file
    with pytest.raises(Stop, match="not a file of this commit"):
        export(r, m, v)
    assert not m.exists()


@pytest.mark.parametrize("policy, text, message", [
    (f'[[stub]]\npath = "{REAL}"\n', None, "needs its stand-in"),
    ('[[stub]]\npath = "../outside.py"\n', None, "relative to the project"),
    ('[[stub]]\npath = "deploy.pem"\n', "x\n", "both withheld and a stub"),
    (f'[[stub]]\npath = "{REAL}"\nbody = "x"\n', None, "needs path"),
    (f'[[stub]]\npath = "{REAL}"\nwith = "tests/*"\n', None, "a list of file patterns"),
])
def test_a_wrong_stub_entry_is_refused(env, policy, text, message):
    r, m, v = env
    (v / "policy.toml").write_text((v / "policy.toml").read_text() + "\n" + policy)
    if text is not None:
        (v / "stubs").mkdir()
        (v / "stubs/deploy.pem").write_text(text)
    with pytest.raises(Stop, match=message):
        export(r, m, v)


def test_a_stand_in_that_hides_nothing_stops_export(env):
    r, m, v = env
    with_stub(v, (r / REAL).read_text() + "# reviewed\n")
    with pytest.raises(Stop, match="keeps every line of the file"):
        export(r, m, v)


def test_the_stand_in_is_checked_like_any_exported_text(env):
    r, m, v = env
    with_stub(v, STUB + 'PASSWORD = "hunter2hunter2"\n')
    with pytest.raises(Stop, match=r"possible secret .*acme_client.py"):
        export(r, m, v)
    assert not m.exists()


def test_a_file_that_changed_under_an_old_stub_is_reported_until_the_stub_is_touched(env, capsys):
    r, m, v = env
    with_stub(v)
    assert export(r, m, v)["stale_stubs"] == []
    (r / REAL).write_text((r / REAL).read_text() + "\n\nclass AcmeRefund:\n    def refund(self, order):\n        return order * 2\n")
    commit(r)
    assert export(r, m.with_name("m2"), v, replace=True)["stale_stubs"] == [REAL]
    assert main(["export", "--project", str(r), "--mirror", str(m.with_name("m3")), "--vault", str(v), "--replace"]) == 0
    assert f"warning: {REAL} has changed since its stub was written" in capsys.readouterr().out   # repeats
    (v / "stubs" / REAL).write_text(STUB + "\n\nclass AcmeRefund:\n    def refund(self, order):\n        raise NotImplementedError\n")
    assert export(r, m.with_name("m4"), v, replace=True)["stale_stubs"] == []
    assert export(r, m.with_name("m5"), v, replace=True)["stale_stubs"] == []
    stored = (v / "stubs.json").read_text()
    assert "sum(items)" not in stored and "refund" not in stored      # hashes only


def test_export_warns_about_files_that_mention_the_stubbed_module(env, capsys):
    r, m, v = env
    with_stub(v)
    result = export(r, m, v)
    assert result["stub_mentions"] == {REAL: ["tests/test_blue_river.py"]}
    assert main(["export", "--project", str(r), "--mirror", str(m.with_name("m2")), "--vault", str(v), "--replace"]) == 0
    out = capsys.readouterr().out
    assert f"warning: 1 exported files mention the stubbed {REAL}: tests/test_blue_river.py" in out


def test_a_with_pattern_that_matches_no_file_stops_export(env):
    r, m, v = env
    (v / "policy.toml").write_text((v / "policy.toml").read_text()
                                   + f'\n[[stub]]\npath = "{REAL}"\nwith = ["tests/test_blue_*.py", "test/blue_*.py"]\n')
    (v / "stubs" / REAL).parent.mkdir(parents=True)
    (v / "stubs" / REAL).write_text(STUB)
    with pytest.raises(Stop, match=r"lists 'test/blue_\*.py' under with, but no file of this commit matches"):
        export(r, m, v)
    assert not m.exists()


def test_files_listed_with_a_stub_stay_home_too(env):
    r, m, v = env
    (v / "policy.toml").write_text((v / "policy.toml").read_text()
                                   + f'\n[[stub]]\npath = "{REAL}"\nwith = ["tests/test_blue_*.py"]\n')
    (v / "stubs" / REAL).parent.mkdir(parents=True)
    (v / "stubs" / REAL).write_text(STUB)
    result = export(r, m, v)
    assert result["withheld"]["tests/test_blue_river.py"] == f"withheld with the stub of {REAL}"
    assert result["stub_mentions"] == {}
    assert not (m / "tests/test_tarno_vokel.py").exists() and (m / "tests/__init__.py").exists()
    verify(m, v)
    # The agent cannot overwrite what stayed home, and its own new test is imported as usual.
    (m / "tests/test_tarno_vokel.py").write_text("x = 1\n")
    with pytest.raises(Stop, match="would overwrite a file that was not exported"):
        import_changes(r, m, v)
    (m / "tests/test_tarno_vokel.py").unlink()
    (m / "tests/test_extra.py").write_text("y = 2\n")
    assert import_changes(r, m, v)["changed"] == ["tests/test_extra.py"]


def test_mentions_says_where_a_stubbed_module_is_named_and_what_is_taken(env, capsys):
    r, m, v = env
    (r / "tests").mkdir(exist_ok=True)
    (r / "tests/test_client.py").write_text("from blue_river.acme_client import AcmeClient, ArcIndex as Index\n\n"
                                           "def test_total():\n    assert AcmeClient().total([1, 2]) == 3\n"
                                           "    assert Index().search('a', 'b') and AcmeClient.URL\n")
    (r / "web.js").write_text("import { total } from './blue_river/acme_client.js';\nconsole.log(1);\n")
    (r / "notes.txt").write_text("the client is fine\n")
    (r / "tests/test_web.js").write_text("import { run } from '../web.js';\nrun();\n")
    # The module's own test, importing over several lines; and a module of the same name elsewhere.
    (r / "tests/acme_client.test.ts").write_text("import {\n  total,\n  search,\n} from '../blue_river/acme_client';\n"
                                                 "import * as all from '../blue_river/acme_client';\n"
                                                 "total(1); search(2); all.total(3);\n")
    (r / "other").mkdir()
    (r / "other/use.ts").write_text("import { thing } from './acme_client';\nimport x from '@/lib/acme_client';\n")
    commit(r)
    with_stub(v)
    before = sorted(p.name for p in v.iterdir())
    assert main(["mentions", "--project", str(r), "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert f"{REAL}: named in " in out
    assert "  tests/test_client.py: line 1; takes AcmeClient, Index and uses them 5 times" in out
    assert "  web.js: line 1; takes total and uses them 1 time" in out
    assert out.index("tests/test_client.py") < out.index("web.js") and "notes.txt" not in out
    assert "  through web.js: tests/test_web.js" in out
    assert "  its own test: tests/acme_client.test.ts: lines 4, 5; takes search, total, all.* and uses them 5 times" in out
    assert out.index("its own test") < out.index("tests/test_client.py") and "other/use.ts" not in out
    assert "list such files under `with`" in out and sorted(p.name for p in v.iterdir()) == before


def test_mentions_follows_the_address_a_stubbed_page_is_mounted_at(env, capsys):
    from lychyna.workflow import stub_mentions
    r, _, v = env
    (r / "app.tsx").write_text("import { total } from './blue_river/acme_client';\n"
                               "const a = <Route path=\"reports/basis\" element={total} />;\n"
                               "const b = <Route path=\"reports/other\" element={other} />;\n"
                               "check(total, 'blue_river/legacy.py');\n")
    (r / "menu.tsx").write_text("<Link to=\"/reports/basis\">open</Link>\n<Link to=\"/reports/basis/more\">x</Link>\n"
                                "<Link to=\"/reports/other\">y</Link>\n")
    (r / "notes.txt").write_text("see reports/basis.\nand old-reports/basis\nand blue_river/legacy.py\n")
    commit(r)
    with_stub(v)
    addresses = stub_mentions(r, v)[REAL][2]
    # The route of another page, a longer route, a longer word and a file of the project are not this address.
    assert addresses == [("reports/basis", [("menu.tsx", [1]), ("notes.txt", [1])])]
    assert main(["mentions", "--project", str(r), "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert "reached by its address 'reports/basis' in 2 more files: menu.tsx line 1; notes.txt line 1" in out
