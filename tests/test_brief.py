import json

import pytest

from lychyna.brief import flatten, ground, hidden_by, parse, reading_id, requirement_id, requirements
from lychyna.cli import brief_report, main
from lychyna.codebook import Stop
from lychyna.workflow import brief, export, list_requirements
from test_workflow import POLICY, commit, env  # noqa: F401  (fixture)

DOCUMENT = """# Rules

1. The customer, Zorian Bank, and the project name
   Blue River are never mentioned.
2. Names of the customer's employees stay inside.
3. How the credit score is computed is a trade secret.
4. Passwords and keys are given to nobody.
5. Data of real customers never leaves the bank.

Everything else may be shown to contractors.
Questions: Olena Havrylenko.
"""
ANSWER = """name | The customer, Zorian Bank, and the project name Blue River are never mentioned. | Zorian Bank; Blue River; Acme Corp
kind | "Names of the customer's employees stay inside."
- logic | How the credit score is computed is a trade secret. | credit score
secret | Passwords and keys are given to nobody.
whole | Data of real customers never leaves the bank.
whole | Source code must be destroyed after use.
advice | Everything else may be shown to contractors.
Here are the requirements.
"""


def fake(answer):
    sent = []

    def call(path, body=None):
        if body is None:
            return {"data": [{"id": "fake-model"}]}
        sent.append(body)
        return {"choices": [{"message": {"content": answer}}]}

    call.sent = sent
    return call


def test_flatten_keeps_the_line_of_every_character():
    flat, lines = flatten("a  b\n\n  cd\te\n")
    assert flat == "a b cd e" and lines == [1, 1, 1, 3, 3, 3, 3, 3] and len(flat) == len(lines)


def test_only_known_kinds_with_a_quote_from_the_document_survive():
    found, unused = parse(ANSWER, flatten(DOCUMENT)[0])
    assert [(kind, names) for kind, _, names, _ in found] == [
        ("name", ["Zorian Bank", "Blue River"]),  # Acme Corp is not in the document
        ("kind", []), ("logic", []), ("secret", []), ("whole", [])]
    # An invented requirement, an unknown kind and a line of chatter.
    assert len(unused) == 4 and "written: Acme (in:" in unused[0] and unused[-1] == "Here are the requirements."
    # A quote in quotation marks is still found; names are taken for the kind `name` only.
    assert found[1][1] == "Names of the customer's employees stay inside."


def test_requirements_carry_their_line_and_the_rest_of_the_document_is_shown():
    call = fake(ANSWER)
    found, uncovered, unused = requirements(DOCUMENT, call)
    assert [(row["kind"], row["line"]) for row in found] == [
        ("name", 3), ("kind", 5), ("logic", 6), ("secret", 7), ("whole", 8)]
    # The quote of the first requirement runs over two lines: both are covered.
    assert uncovered == [(1, "# Rules"), (10, "Everything else may be shown to contractors."),
                         (11, "Questions: Olena Havrylenko.")]
    assert len(unused) == 4 and len(call.sent) == 1
    assert set(call.sent[0]) == {"model", "temperature", "seed", "max_completion_tokens", "messages"}
    assert call.sent[0]["messages"][1]["content"] == DOCUMENT


def test_a_requirement_the_model_repeats_is_kept_once():
    found, _, _ = requirements("Hide Zorian Bank.\n", fake("name | Hide Zorian Bank. | Zorian Bank\n" * 2))
    assert len(found) == 1


def test_a_name_is_looked_up_as_widely_as_a_leak():
    files = {"a.py": "ZORIAN_BANK = 1  # zorian-bank, Zorianbank\n", "zorian/bank.py": "x = 1\n", "b.py": "bank\n"}
    assert ground("Zorian Bank", files, []) == {"words": ["zorian", "bank"], "hits": 4, "files": 2, "hidden": None}
    assert ground("Blue River", files, [(("blue", "river"), "name")])["hidden"] == "all"
    assert ground("zorian.internal", files, [])["words"] == ["zorian", "internal"]


def test_a_name_the_policy_only_touches_is_not_called_hidden():
    known = [(("zorian",), "name"), (("arc",), "word")]
    assert ground("Zorian Bank", {}, known)["hidden"] == "partly"
    assert ground("Zorian", {}, known)["hidden"] == "all"
    assert ground("Zorian-2", {}, known)["hidden"] == "all"  # one character tells nothing
    assert ground("Monarch Pay", {}, known)["hidden"] is None  # `arc` is a word entity: not inside Monarch
    report = "\n".join(brief_report({
        "requirements": [{"kind": "name", "quote": "Zorian Bank", "names": ["Zorian Bank"], "line": 1}],
        "names": {"Zorian Bank": ground("Zorian Bank", {}, known)}, "uncovered": [], "unused": [], "lines": 1,
        "exported": None, "stale": [], "reading": "0", "confirmed": False,
        "state": {requirement_id("name", "Zorian Bank"): ("open", "Zorian Bank")}}))
    assert "the policy hides only a part of it" in report and 'words = ["zorian", "bank"]' in report
    assert "already hidden" not in report


def test_a_literal_is_counted_as_it_would_be_replaced():
    # An address or a number is not made of words: it can only be a literal, and a literal
    # replaces one spelling as a whole token.
    files = {"a.txt": "at depot-12b, DEPOT-12B and depot-12bPlan\n"}
    g = ground("depot-12b", files, [])
    assert g == {"words": None, "hits": 3, "files": 1, "hidden": None, "exact": 1, "other": ["DEPOT-12B"]}
    report = "\n".join(brief_report({
        "requirements": [{"kind": "name", "quote": "depot-12b", "names": ["depot-12b", "K-7"], "line": 1}],
        "names": {"depot-12b": g, "K-7": ground("K-7", files, [])}, "uncovered": [], "unused": [], "lines": 1,
        "exported": None, "stale": [], "reading": "0", "confirmed": False,
        "state": {requirement_id("name", "depot-12b"): ("open", "depot-12b, K-7")}}))
    assert "would replace 1 of the 3" in report and "('DEPOT-12B')" in report
    assert report.count("a literal this short") == 1  # K-7, not depot-12b


def test_brief_writes_requirements_and_leaves_the_policy_alone(env, tmp_path):
    r, m, v = env
    (r / "notes.md").write_text("client: Zorian Bank (zorian_bank)\n")
    commit(r)
    doc = tmp_path / "rules.md"
    doc.write_text(DOCUMENT)
    before = sorted(p.name for p in v.iterdir())
    result = brief(r, v, doc, None, fake(ANSWER))
    assert result["names"] == {
        "Zorian Bank": {"words": ["zorian", "bank"], "hits": 2, "files": 1, "hidden": None},
        "Blue River": {"words": ["blue", "river"], "hits": 11, "files": 7, "hidden": "all"}}
    assert result["exported"] is None and len(result["unused"]) == 4
    assert (v / "policy.toml").read_text() == POLICY and not m.exists()
    assert sorted(p.name for p in v.iterdir()) == sorted([*before, "brief.json", "audit.jsonl"])
    saved = json.loads((v / "brief.json").read_text())
    assert [row["kind"] for row in saved["requirements"]] == ["name", "kind", "logic", "secret", "whole"]
    report = "\n".join(brief_report(result))
    assert "5 requirements in 12 lines" in report
    assert 'words = ["zorian", "bank"]    # Zorian Bank: 2 hits in 1 file' in report
    assert "'Blue River': already hidden by the policy" in report
    assert "line 11: Questions: Olena Havrylenko." in report
    assert "lines of the model's answer that were thrown away (4)" in report
    assert "  whole | Source code must be destroyed after use." in report
    # What a mirror cannot do comes first: it decides whether to export at all.
    assert report.index("beyond what a masked copy can do") < report.index("names the document gives")


def test_a_document_inside_the_project_is_named_as_a_leak(env):
    r, _, v = env
    (r / "docs").mkdir()
    (r / "docs/rules.md").write_text(DOCUMENT)
    commit(r)
    result = brief(r, v, r / "docs/rules.md", None, fake(ANSWER))
    assert result["exported"] == "docs/rules.md"
    assert "add it to withhold" in "\n".join(brief_report(result))
    (v / "policy.toml").write_text(POLICY.replace('allow = ["search", "archive"]',
                                                  'allow = ["search", "archive"]\nwithhold = ["docs/rules.md"]'))
    assert brief(r, v, r / "docs/rules.md", None, fake(ANSWER))["exported"] is None


def test_brief_refuses_what_it_cannot_read_and_any_model_elsewhere(env, tmp_path):
    r, _, v = env
    (tmp_path / "rules.docx").write_bytes(b"PK\x03\x04\x00\x00")
    with pytest.raises(Stop, match="plain text"):
        brief(r, v, tmp_path / "rules.docx", None, fake(ANSWER))
    with pytest.raises(Stop, match="plain text"):
        brief(r, v, tmp_path / "missing.md", None, fake(ANSWER))
    (tmp_path / "rules.md").write_text(DOCUMENT)
    assert main(["brief", "--project", str(r), "--vault", str(v), "--document", str(tmp_path / "rules.md"),
                 "--model-url", "http://example.com"]) == 1
    assert not (v / "brief.json").exists()


def test_a_name_given_with_its_other_spelling_and_legal_form_is_split():
    flat = flatten("Замовник — ТОВ «Зоряний Банк» (Zorian Bank), проєкт «Лелека» (Leleka).")[0]
    found, _ = parse("name | ТОВ «Зоряний Банк» (Zorian Bank) | ТОВ «Зоряний Банк» (Zorian Bank); «Лелека» (Leleka)",
                     flat)
    assert found[0][2] == ["Зоряний Банк", "Zorian Bank", "Лелека", "Leleka"]


def test_the_rest_of_a_quoted_sentence_is_covered_and_the_next_sentence_is_not():
    text = "- How the score is computed is a\n  trade secret. Not even in part.\n- Keys stay home.\n"
    _, uncovered, _ = requirements(text, fake("logic | How the score is computed\nsecret | Keys stay home."))
    assert uncovered == [(2, "Not even in part.")]


def test_a_requirement_keeps_the_sentence_its_quote_stands_in():
    text = "1. This covers names of laws and\n   links to the sites where these acts are published. Hide them.\n"
    found, _, _ = requirements(text, fake("kind | links to the sites where these acts are published"))
    assert found[0]["sentence"] == "This covers names of laws and links to the sites where these acts are published."


def test_names_listed_where_the_quote_belongs_become_requirements_of_their_own():
    flat = flatten("The customer, Zorian Bank, and the project Heron must not appear.")[0]
    found, unused = parse("name | Zorian Bank; Heron | Zorian Bank; Heron\nname | Acme; Initech | Acme; Initech", flat)
    assert [(q, names, at) for _, q, names, at in found] == [("Zorian Bank", ["Zorian Bank"], 14),
                                                             ("Heron", ["Heron"], 43)]
    assert unused == ["name | Acme; Initech | Acme; Initech"]  # the second line names nothing that the document holds


def settle(v, *quotes, extra=""):
    """A policy that answers the requirements with these (kind, quote) by a person's word."""
    rows = "".join(f'[[settled]]\nid = "{requirement_id(kind, quote)}"\nhow = "done by hand"\n'
                   for kind, quote in quotes)
    saved = json.loads((v / "brief.json").read_text())
    read = f'document_read = "{reading_id(saved["document"], saved["requirements"])}"\n'
    (v / "policy.toml").write_text(read + POLICY + extra + rows)


REST = [("kind", "Names of the customer's employees stay inside."),
        ("logic", "How the credit score is computed is a trade secret."),
        ("secret", "Passwords and keys are given to nobody."),
        ("whole", "Data of real customers never leaves the bank.")]
ZORIAN = '[[entity]]\nwords = ["zorian", "bank"]\npseudo = ["meldo", "sukir"]\n'


def test_export_refuses_until_every_requirement_is_answered(env, tmp_path):
    r, m, v = env
    doc = tmp_path / "rules.md"
    doc.write_text(DOCUMENT)
    export(r, m, v)  # no document was read: nothing to answer
    brief(r, v, doc, None, fake(ANSWER))
    with pytest.raises(Stop) as stop:
        export(r, tmp_path / "m2", v, replace=True)
    lines = stop.value.problems
    assert len(lines) == 7 and "nobody has confirmed the reading" in lines[0] and "document_read = " in lines[0]
    assert "no rule hides Zorian Bank" in lines[1] and "(whole, line 8): no answer" in lines[5]
    assert "[[settled]]" in lines[-1] and not (tmp_path / "m2").exists()
    # A person's word closes what no program can check; the name still needs its rule.
    settle(v, *REST)
    with pytest.raises(Stop) as stop:
        export(r, tmp_path / "m2", v, replace=True)
    assert len(stop.value.problems) == 2 and "Zorian Bank" in stop.value.problems[0]
    # Blue River was hidden from the start; the rule for the other name answers the requirement.
    settle(v, *REST, extra=ZORIAN)
    assert export(r, tmp_path / "m2", v, replace=True)["exported"]
    listed = list_requirements(v)
    assert [state for _, _, state, _ in listed["rows"]] == ["rules", "settled", "settled", "settled", "settled"]
    assert not listed["stale"] and listed["confirmed"]
    # Every requirement answered is not enough: another reading of the document is not the one confirmed.
    saved = json.loads((v / "brief.json").read_text())
    saved["requirements"].pop()
    (v / "brief.json").write_text(json.dumps(saved))
    with pytest.raises(Stop, match="nobody has confirmed the reading"):
        export(r, tmp_path / "m3", v, replace=True)


def test_a_literal_answers_a_name_and_a_stale_answer_is_named(env, tmp_path, capsys):
    r, _, v = env
    doc = tmp_path / "rules.md"
    doc.write_text("Hide the depot code K-77 and the host zorian.internal.\n")
    answer = "name | Hide the depot code K-77 and the host zorian.internal. | K-77; zorian.internal"
    brief(r, v, doc, None, fake(answer))
    assert list_requirements(v)["rows"][0][2:] == ("open", "K-77, zorian.internal")
    (v / "policy.toml").write_text(POLICY + '[[literal]]\ntext = "K-77"\n[[literal]]\ntext = "zorian.internal"\n'
                                   '[[settled]]\nid = "000000"\nhow = "an answer to a requirement that is gone"\n')
    listed = list_requirements(v)
    assert listed["rows"][0][2] == "rules" and listed["stale"] == ["000000"] and not listed["confirmed"]
    assert main(["requirements", "--vault", str(v)]) == 1  # answered, but the reading is not confirmed
    (v / "policy.toml").write_text(f'document_read = "{listed["reading"]}"\n' + (v / "policy.toml").read_text())
    capsys.readouterr()
    assert main(["requirements", "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert "this reading of the document is confirmed" in out
    assert "answered by rules" in out and "[[settled]] 000000 fits no requirement" in out
    assert "0 of 1 requirements wait" in out


def test_requirements_command_and_the_shape_of_settled(env, tmp_path, capsys):
    r, _, v = env
    assert main(["requirements", "--vault", str(v)]) == 1 and "run brief" in capsys.readouterr().err
    doc = tmp_path / "rules.md"
    doc.write_text(DOCUMENT)
    result = brief(r, v, doc, None, fake(ANSWER))
    report = "\n".join(brief_report(result))
    rid = requirement_id(*REST[3])
    assert f"  {rid} line 8: Data of real customers" in report and "5 of them wait for an answer" in report
    assert main(["requirements", "--vault", str(v)]) == 1
    out = capsys.readouterr().out
    assert f"OPEN {rid} whole, line 8" in out and "5 of 5 requirements wait" in out
    settle(v, REST[3])
    assert "settled: done by hand" in "\n".join(brief_report(brief(r, v, doc, None, fake(ANSWER))))
    for bad in ('[[settled]]\nid = "abc"\n', '[[settled]]\nid = "abc"\nhow = " "\n',
                '[[settled]]\nid = "abc"\nhow = "x"\nwhy = "y"\n'):
        (v / "policy.toml").write_text(POLICY + bad)
        with pytest.raises(Stop, match="settled needs id"):
            list_requirements(v)


def test_a_name_is_hidden_as_the_mask_would_hide_it():
    known = [(("zorian",), "name"), (("arc",), "word")]
    # Glued to the name before it, the word entity is not replaced: nothing makes it a word.
    assert hidden_by("zorianarc", known) == "partly"
    assert hidden_by("Zorian Arc", known) == "all"
    assert hidden_by("K-77", [], [("K-77", False)]) == "all" and hidden_by("K-777", [], [("K-77", False)]) is None


def test_a_literal_already_in_the_policy_still_tells_what_it_leaves():
    files = {"a.txt": "at depot-12b, DEPOT-12B and depot-12bPlan\n"}
    g = ground("depot-12b", files, [], [("depot-12b", False)])
    assert g["hidden"] == "all" and g["exact"] == 1
    report = "\n".join(brief_report({
        "requirements": [{"kind": "name", "quote": "depot-12b", "names": ["depot-12b"], "line": 1}],
        "names": {"depot-12b": g}, "uncovered": [], "unused": [], "lines": 1, "exported": None, "stale": [],
        "reading": "0", "confirmed": False, "state": {requirement_id("name", "depot-12b"): ("rules", "")}}))
    assert "already hidden by the policy" in report and "would replace 1 of the 3" in report
    assert "[[literal]]\n" not in report


def test_an_answer_cut_off_by_the_limit_is_not_a_reading(env, tmp_path):
    r, _, v = env
    (tmp_path / "rules.md").write_text(DOCUMENT)

    def call(path, body=None):
        if body is None:
            return {"data": [{"id": "fake-model"}]}
        return {"choices": [{"finish_reason": "length", "message": {"content": ANSWER[:200]}}]}

    with pytest.raises(Stop, match="cut off"):
        brief(r, v, tmp_path / "rules.md", None, call)
    assert not (v / "brief.json").exists()


def test_a_quote_in_another_word_form_is_tied_to_the_words_of_the_document():
    from lychyna.brief import anchor, same_word
    flat = flatten("Це стосується назв законів, кодексів і постанов,\n їхніх номерів і дат.")[0]
    found, unused = parse("KIND | QUOTE | NAMES\nkind | назви законів, кодексів і постанов | \n"
                          "kind | назви таємних угод і постанов |", flat)
    # The header the model echoed is not a line of the answer; the document's own words are kept.
    assert [(q, at) for _, q, _, at in found] == [("назв законів, кодексів і постанов,", flat.index("назв"))]
    assert unused == ["kind | назви таємних угод і постанов |"]
    assert same_word("Rules", "rule,") and same_word("і", "і") and not same_word("і", "й")
    assert not same_word("закон", "законодавство") and not same_word("дат", "дані")
    assert anchor("кодексів", flat) is None  # one word in another form may be any word


def test_a_capital_entity_hides_a_name_only_where_the_mask_replaces_it():
    known = [(("sadyba",), "capital")]
    assert hidden_by("Sadyba", known) == "all" and hidden_by("SADYBA", known) == "all"
    assert hidden_by("sadyba", known) is None


def test_names_of_a_repeated_requirement_are_merged_and_a_rejected_name_is_said():
    flat = flatten("The customer, Zorian Bank, and the project Heron must not appear.")[0]
    quote = "The customer, Zorian Bank, and the project Heron must not appear."
    found, unused = parse(f"name | {quote} | Zorian Bank; Kestrel Pay\nname | {quote} | Heron; Zorian Bank", flat)
    assert [(q, names) for _, q, names, _ in found] == [(quote, ["Zorian Bank", "Heron"])]
    assert len(unused) == 1 and "not in the document as written: Kestrel Pay" in unused[0]
