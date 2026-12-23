import pytest

from lychyna.codebook import Codebook, Entity, Stop
from lychyna.workflow import export, import_changes
from test_workflow import commit, env, sh  # noqa: F401  (fixture)

BOOK = Codebook([Entity(("fieldfare",), "name", ("totugikon",)), Entity(("gturbo",), "name", ("safivo",)),
                 Entity(("sadyby",), "name", ("norvak",)), Entity(("blue", "river"), "name", ("tarno", "vokel"))])


@pytest.mark.parametrize("text, word", [
    ("**Commit scope tag:** `TVT`", "TVT"),          # norvak
    ("| ANE Totugikon | `ATG` |", "ATG"),             # one letter of the visible part, then t..g
    ("| `.safivo` | `SFV` |", "SFV"),
    ("fix(tvt): typo", "tvt"),                         # lower case, no vowels
    ("const TV_PREFIX = 1", "TV"),                     # initials of tarno vokel
    ("export const TGK = 1", "TGK"),
])
def test_made_up_abbreviations_are_noticed(text, word):
    assert word in [w for w, _ in BOOK.abbreviations(text)]


@pytest.mark.parametrize("text", [
    "the Totugikon server and norvak.web.app",         # the pseudonyms themselves are restored
    "HTTP API uses JSON, see RFC and the README",      # do not follow any pseudonym from its first letter
    "to save this, the store returns a list",          # ordinary lower-case words have vowels
    "TURB stands for the visible half of the name",    # made from a word that is not a pseudonym
    "const veryLongIdentifierName = TOTUGIKON_LIMIT",
])
def test_ordinary_text_is_left_alone(text):
    assert not list(BOOK.abbreviations(text))


def test_import_stops_on_a_new_abbreviation_and_accept_lets_it_through(env):
    r, m, v = env
    (r / "notes.md").write_text("NV is our night-vision module.\n")   # the project already says NV
    commit(r)
    export(r, m, v)
    (m / "README.md").write_text("# Norvi\n\nCommit scope tag: `NRV`. See NV and the HTTP API.\n")
    with pytest.raises(Stop, match="'NRV' looks like an abbreviation of 'norvi'") as stop:
        import_changes(r, m, v)
    assert "acme" not in str(stop.value).lower() and "'NV'" not in str(stop.value)
    assert "lychyna" not in sh(r, "git", "branch", "-a").stdout
    branch = import_changes(r, m, v, accept=["NRV"])["branch"]
    sh(r, "git", "merge", "-q", branch)
    assert "# Acme\n\nCommit scope tag: `NRV`." in (r / "README.md").read_text()


def test_unchanged_lines_and_path_words_are_judged_too(env):
    r, m, v = env
    export(r, m, v)
    (m / "tarno_vokel/legacy.py").write_text("OLD = 'TARNOVOKEL'\n# keep\n")   # an old line plus a harmless one
    assert import_changes(r, m, v)["changed"] == ["blue_river/legacy.py"]
    (m / "NRV.md").write_text("notes\n")
    with pytest.raises(Stop, match="NRV.md:path: 'NRV'"):
        import_changes(r, m, v)


def test_letters_inside_a_literal_stand_in_are_not_an_abbreviation():
    from lychyna.codebook import Literal
    book = Codebook([Entity(("blue", "river"), "name", ("tarno", "vokel"))],
                    [Literal("7q2zk", False, "4x9tn"), Literal("depot", True, "tnvkl")])
    assert not list(book.abbreviations("export const again = '4x9tn'; const plan = tnvklPlan;"))
    # A real made-up tag beside a stand-in is still noticed, and so is `tn` on its own.
    assert [w for w, _ in book.abbreviations("scope `TVK` for 4x9tn")] == ["TVK"]
    assert [w for w, _ in book.abbreviations("tn = 1")] == ["tn"]
