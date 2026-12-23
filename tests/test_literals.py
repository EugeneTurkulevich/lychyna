import json
import re

import pytest

from lychyna.codebook import Codebook, Entity, Literal, Stop, assign_literals, same_shape
from lychyna.workflow import Vault, export, import_changes, verify
from test_vault_encryption import key  # noqa: F401  (fixture)
from test_workflow import POLICY, commit, env, sh  # noqa: F401  (fixture)

LITERALS = """
[[literal]]
text = "41.20637"
[[literal]]
text = "7q2zk"
[[literal]]
text = "12-B"
[[literal]]
text = "depot12b"
inside = true
"""
SITE = ("export const depot12b = { lat: 41.20637, id: 'acme-7q2zk', label: 'Dock 12-B' };\n"
        "export const depot12bPlan = buildDepot12b(112-B, 141.206370, x7q2zk);\n")


def test_stand_in_keeps_the_shape():
    for text in ("41.20637", "7q2zk", "12-B", "+380501112233", "9А", "Depot12b"):
        for _ in range(20):
            got = same_shape(text)
            assert len(got) == len(text)
            assert all(a.isdigit() == b.isdigit() and a.isupper() == b.isupper()
                       and a.isalpha() == b.isalpha() for a, b in zip(text, got))
            assert not got[0] == "0"


def test_whole_token_and_inside_matching_round_trip():
    book = Codebook([], [Literal("12-B", False, "47-K"), Literal("depot12b", True, "hinge83w"),
                         Literal("41.20637", False, "63.91502")])
    text = "dock 12-B, 112-B, 12-Bx; depot12bPlan; 41.20637 but 141.20637 and 41.206370"
    masked = book.mask(text)
    assert masked == "dock 47-K, 112-B, 12-Bx; hinge83wPlan; 63.91502 but 141.20637 and 41.206370"
    assert book.unmask(masked) == text
    # A stand-in inside something longer is not a stand-in: it is left alone on the way back.
    assert book.unmask("147-K 47-Kx 47-K") == "147-K 47-Kx 12-B"


@pytest.mark.parametrize("literals, corpus, message", [
    ([Literal("12-B", False, "47-K")], "see 47-K here", "occurs in the original"),
    ([Literal("12-B", False, "47-K"), Literal("x47-Ky", True)], "", "overlaps"),
    ([Literal("12-B"), Literal("12-B")], "", "listed twice"),
    ([Literal("7")], "", "2\\+ characters"),
    ([Literal("--")], "", "letter or a digit"),
])
def test_unsafe_literals_are_refused(literals, corpus, message):
    with pytest.raises(Stop, match=message):
        assign_literals(literals, corpus, [])


def test_no_stand_in_when_every_string_of_the_shape_is_taken():
    corpus = " ".join(f"{a}{b}" for a in "123456789" for b in "0123456789")
    with pytest.raises(Stop, match="withhold the files"):
        assign_literals([Literal("42")], corpus, [])
    # Inside a longer string the same characters do not count for a whole-token literal.
    assert assign_literals([Literal("42")], corpus.replace(" ", "x"), [])[0].pseudo != "42"
    with pytest.raises(Stop, match="withhold the files"):
        assign_literals([Literal("42", True)], corpus.replace(" ", "x"), [])
    fresh = assign_literals([Literal("41.20637"), Literal("7q2zk")], "41.20637 7q2zk", ["acme", "norvi"])
    assert all(lit.pseudo and lit.pseudo != lit.text for lit in fresh)


def test_literals_are_hidden_in_the_mirror_and_come_back(env):
    r, m, v = env
    (r / "site.ts").write_text(SITE)
    commit(r)
    # The leak check is wider than the mask: tokens that merely contain a hidden value must
    # be allowed by a person, and another letter case is another literal to list.
    (v / "policy.toml").write_text(POLICY + LITERALS)
    with pytest.raises(Stop, match="'depot12b' in 'buildDepot12b'") as stop:
        export(r, m, v)
    assert "'41.20637' in '141.206370'" in str(stop.value) and "'7q2zk' in 'x7q2zk'" in str(stop.value)
    (v / "policy.toml").write_text(
        POLICY.replace('"archive"]', '"archive", "141.206370", "x7q2zk"]') + LITERALS
        + '[[literal]]\ntext = "Depot12b"\ninside = true\n')
    export(r, m, v)
    verify(m, v)
    rows = {row["text"]: row["pseudo"] for row in json.loads((v / "map.json").read_text())
            if row.get("kind") == "literal"}
    assert set(rows) == {"41.20637", "7q2zk", "12-B", "depot12b", "Depot12b"}
    mirror = (m / "site.ts").read_text()
    for real in ("41.20637,", "norvi-7q2zk", "Dock 12-B", "depot12b ", "depot12bPlan"):
        assert real not in mirror
    # Longer tokens that merely contain a whole-token literal are not touched.
    assert "112-B" in mirror and "141.206370" in mirror and "x7q2zk" in mirror
    assert "buildDepot12b" not in mirror
    assert import_changes(r, m, v)["branch"] is None

    (m / "site.ts").write_text(mirror + f"export const again = '{rows['7q2zk']}';\n")
    with pytest.raises(Stop, match="stands for a hidden value") as stop:
        import_changes(r, m, v)
    assert "7q2zk" not in str(stop.value)  # the report may reach the agent
    branch = import_changes(r, m, v, accept=[rows["7q2zk"]])["branch"]
    sh(r, "git", "merge", "-q", branch)
    assert (r / "site.ts").read_text() == SITE + "export const again = '7q2zk';\n"

    before, m2 = (v / "map.json").read_text(), m.with_name("mirror2")
    export(r, m2, v, replace=True)
    assert (v / "map.json").read_text() == before


def test_verify_finds_a_literal_the_agent_wrote_back(env):
    r, m, v = env
    (v / "policy.toml").write_text(POLICY + LITERALS)
    export(r, m, v)
    (m / "note.txt").write_text("the depot is at 41.20637\n")
    with pytest.raises(Stop, match=re.escape("hidden value '41.20637'")):
        verify(m, v)
    (m / "note.txt").write_text("id 7q2zk\n")
    with pytest.raises(Stop, match="mask back"):
        import_changes(r, m, v)


def test_a_map_written_before_literals_still_loads(env, key):
    r, m, v = env
    export(r, m, v, key=key)
    vault = Vault(v, key=key)
    old = [{k: val for k, val in row.items() if k != "kind"} for row in json.loads(vault.read("map.json"))]
    vault.write("map.json", json.dumps(old))
    assert Vault(v, key=key).codebook().mask("acme") == "norvi"
    (v / "policy.toml").write_text(POLICY + LITERALS)
    export(r, m.with_name("mirror2"), v, replace=True, key=key)
    book = Vault(v, key=key).codebook()
    assert book.mask("acme") == "norvi" and len(book.literals) == 4


def test_a_policy_with_literals_only_is_enough(env):
    r, m, v = env
    (r / "site.ts").write_text("const id = '7q2zk';\n")
    commit(r)
    (v / "policy.toml").write_text('[[literal]]\ntext = "7q2zk"\n')
    export(r, m, v)
    assert "7q2zk" not in (m / "site.ts").read_text()
    (v / "policy.toml").write_text('[[literal]]\ntext = "7q2zk"\ncolour = "red"\n')
    with pytest.raises(Stop, match="a literal needs text"):
        Vault(v)


def test_identifiers_report_what_the_rules_leave_visible(env, capsys):
    from lychyna.cli import main
    from lychyna.workflow import visible_identifiers
    r, m, v = env
    (r / "site.ts").write_text(SITE + "const p = '+380 50 111 22 33'; const mail = 'o.h@firm.ua';\n"
                               "const ok = 'a@example.com'; const pi = 3.14159; const ip = '10.20.30.40';\n"
                               "const local = '127.0.0.1'; const pid = 'acme-7q2zk9'; const v = 0.12345;\n"
                               "const trick = 'boss@example.com.firm.ua';\n")
    commit(r)
    before = sorted(p.name for p in v.iterdir())
    lines = "\n".join(visible_identifiers(r, v)[0])
    for expected in ("coordinate?) '41.20637'", "phone number '+380 50 111 22 33'", "e-mail 'o.h@firm.ua'",
                     "IP address in a private range '10.20.30.40'", "coordinate?) '3.14159'"):
        assert expected in lines
    assert "'a@example.com'" not in lines and "'127.0.0.1'" not in lines and "0.12345" not in lines
    assert "e-mail 'boss@example.com.firm.ua'" in lines  # only a whole reserved domain is exempt
    assert "site.ts: line 1" in lines
    (v / "policy.toml").write_text(POLICY + LITERALS + '[[literal]]\ntext = "o.h@firm.ua"\n')
    lines = "\n".join(visible_identifiers(r, v)[0])
    assert "'41.20637'" not in lines and "o.h@firm.ua" not in lines and "10.20.30.40" in lines
    (r / "hex.ts").write_text("const HEX = /^[0-9a-f]{12-B}$/;\n")
    commit(r)
    places = visible_identifiers(r, v)[1]
    assert "literal '12-B' will be replaced: 2 hits in 2 files: hex.ts: line 1; site.ts: line 1" in places
    assert sorted(p.name for p in v.iterdir()) == before and not m.exists()
    assert main(["identifiers", "--project", str(r), "--vault", str(v)]) == 0
    assert "a report only" in capsys.readouterr().out


@pytest.mark.parametrize("text, shown", [
    ("41%2E20637", "percent-encoded"), ("\\u0034\\u0031.20637", "u-escaped"), ("４１.２０６３７", "unicode-normalised"),
    ("12%2DB", "percent-encoded"),                       # a short literal, in a view that is not noisy
    ("id 7Q2ZK", "'7q2zk' in '7Q2ZK'"), ("a7q2zk9", "'7q2zk' in 'a7q2zk9'"),   # other case, inside a token
    ("DEPOT12B_PLAN", "'depot12b' in 'DEPOT12B'"),
])
def test_verify_is_wider_than_the_mask_for_literals(env, text, shown):
    r, m, v = env
    (v / "policy.toml").write_text(POLICY + LITERALS)
    export(r, m, v)
    (m / "note.txt").write_text(text + "\n")
    with pytest.raises(Stop, match="hidden value") as stop:
        verify(m, v)
    assert shown in str(stop.value)


def test_a_chance_token_can_be_allowed_and_short_literals_stay_exact(env):
    r, m, v = env
    (v / "policy.toml").write_text(POLICY.replace('allow = ["search", "archive"]',
                                                  'allow = ["search", "archive", "a7q2zk9"]') + LITERALS)
    export(r, m, v)
    (m / "note.txt").write_text("hash a7q2zk9; 112-B and 12-b are not the dock\n")
    verify(m, v)


def test_partly_hidden_identifiers_are_still_reported(env):
    from lychyna.workflow import visible_identifiers
    r, m, v = env
    (r / "site.ts").write_text("const owner = 'o.petrenko@acme.ua'; const pid = 'acme-7c2f1';\n")
    commit(r)
    lines = "\n".join(visible_identifiers(r, v)[0])
    assert "e-mail 'o.petrenko@acme.ua' (partly hidden)" in lines
    assert "cloud project id 'acme-7c2f1' (partly hidden)" in lines
    (v / "policy.toml").write_text(POLICY + '[[literal]]\ntext = "o.petrenko"\n[[literal]]\ntext = "7c2f1"\n')
    assert "petrenko" not in "\n".join(visible_identifiers(r, v)[0])


def test_allow_never_excuses_the_hidden_value_itself(env):
    r, m, v = env
    (v / "policy.toml").write_text(POLICY.replace('"archive"]', '"archive", "7q2zk", "depot12b", "x7q2zk"]')
                                   + LITERALS)
    export(r, m, v)
    for text in ("id 7q2zk", "depot12bPlan"):
        (m / "note.txt").write_text(text + "\n")
        with pytest.raises(Stop, match="hidden value"):
            verify(m, v)
    (m / "note.txt").write_text("hash x7q2zk\n")  # a longer token, allowed by a person
    verify(m, v)


def test_short_surviving_parts_count_as_partly_hidden(env):
    from lychyna.workflow import visible_identifiers
    r, m, v = env
    (r / "site.ts").write_text("const owner = 'ab@acme.ua'; const phone = '+380 50 111 22 33';\n")
    commit(r)
    (v / "policy.toml").write_text(POLICY + '[[literal]]\ntext = "111"\n')
    lines = "\n".join(visible_identifiers(r, v)[0])
    assert "e-mail 'ab@acme.ua' (partly hidden)" in lines
    assert "phone number '+380 50 111 22 33' (partly hidden)" in lines


def test_a_new_stand_in_keeps_no_whole_part_of_the_value():
    import re

    from lychyna.codebook import Literal, assign_literals
    for _ in range(300):
        made = assign_literals([Literal("41.20637", False, ""), Literal("12-B", False, "")], "", [])
        for lit in made:
            assert not set(re.findall(r"[^\W_]{2,}", lit.text)) & set(re.findall(r"[^\W_]{2,}", lit.pseudo))


def test_identifiers_report_private_dependencies_and_addresses(env):
    from lychyna.workflow import visible_identifiers
    r, m, v = env
    (r / "package.json").write_text('{"version": "1.2.3.4", "dependencies": {"@firm-ua/core": "^1.0.0", "@types/node": "20",\n'
                                    ' "left": "git+ssh://git@git.firm.ua/team/left.git#v2", "right": "github:firm-ua/right",\n'
                                    ' "lodash": "4.17.21"}}\n')
    (r / ".npmrc").write_text("registry=https://registry.npmjs.org/\n@firm-ua:registry=https://npm.firm.ua/\n")
    (r / "requirements.txt").write_text("--extra-index-url https://pypi.firm.ua/simple\nrequests>=2\n")
    (r / "deploy.sh").write_text("ssh ops@db01.prod.internal  # 203.0.113.77, 300.1.2.3, fd12:3456:789a::1\n"
                                 "curl -A 'Chrome/120.0.6099.71 CriOS/130.0.0.0' http://10.0.0.5/\n"
                                 "allow admin/198.51.100.7; silver = '198.51.100.8'; edge 198.51.100.9; build:\\n 198.51.100.10 version 10.9.8.7\\n"
                                 "server build 198.51.100.11; ver=198.51.100.12; http://edge/198.51.100.13 gecko/198.51.100.14\\n"
                                 "u = 'https://vault.corp/x'; h = \"ci.build.lan\"; if (o.plan.local) entry.internal = 1\n")
    commit(r)
    lines = "\n".join(visible_identifiers(r, v)[0])
    for expected in ("package scope '@firm-ua'", "dependency from a repository 'git+ssh://git@git.firm.ua/team/left.git'",
                     "dependency from a repository 'github:firm-ua/right'", "package registry 'https://npm.firm.ua/'",
                     "package registry 'https://pypi.firm.ua/simple'", "internal host name 'db01.prod.internal'", "internal host name 'vault.corp'", "internal host name 'ci.build.lan'",
                     "IP address '203.0.113.77'", "IP address '198.51.100.7'", "IP address '198.51.100.8'", "IP address '198.51.100.9'", "IP address '198.51.100.10'", "'198.51.100.11'", "'198.51.100.12'", "'198.51.100.13'", "'198.51.100.14'",
                     "IP address in a private range '10.9.8.7'", "IPv6 address 'fd12:3456:789a::1'",
                     "IP address in a private range '10.0.0.5'"):
        assert expected in lines, expected
    for absent in ("@types", "registry.npmjs.org", "1.2.3.4", "300.1.2", "120.0.6099.71", "4.17.21", "130.0.0.0", "plan.local", "entry.internal"):
        assert absent not in lines, absent


def test_fields_lists_values_of_json_keys_as_literals(env, capsys):
    from lychyna.cli import main
    r, m, v = env
    (r / "trip.json").write_text(json.dumps({"points": [{"label": "Dolyna", "n": {"label": "Dolyna", "city": "Stryi"}},
                                                        {"label": "x", "city": "Верхня Рожанка", "label2": "no"}]},
                                            ensure_ascii=False))
    (r / "notes.md").write_text('{"label": "Markdown"}\n')
    (r / "esc.json").write_text('{"label": "Caf\\u00e9 \\"Lviv\\""}\n')
    commit(r)
    (v / "policy.toml").write_text(POLICY + '[[literal]]\ntext = "Stryi"\n')
    before = sorted(p.name for p in v.iterdir())
    assert main(["fields", "--project", str(r), "--vault", str(v), "--keys", "label", "--keys", "city"]) == 0
    out = capsys.readouterr().out
    assert out.startswith('[[literal]]\ntext = "Dolyna"    # 2\n\n[[literal]]\ntext = "Верхня Рожанка"    # 1\n')
    assert "Stryi" not in out and "Markdown" not in out and '"no"' not in out
    assert "# 2 values under label, city" in out and "# 2 values cannot be literals" in out and "Lviv" not in out
    assert sorted(p.name for p in v.iterdir()) == before


def test_a_hidden_value_spelled_with_json_escapes_is_a_leak():
    from lychyna.scan import leaks
    book = Codebook([], [Literal('say "7q2zk"', False, 'put "4m8xw"'), Literal("id😀7q", True, "ab😀9x")])
    found = "\n".join(leaks(book, {"a.json": '{"t": "say \\"7q2zk\\"", "u": "id\\ud83d\\ude007q"}'}, []))
    assert "json-unescaped" in found and "say" in found and "id😀7q" in found
