import json

import pytest

from lychyna.brief import requirement_id
from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.locate import locate as ask
from lychyna.locate import numbers, request_id, system_prompt
from lychyna.workflow import locate
from test_workflow import POLICY, commit, env  # noqa: F401  (fixture)

SCORE, DATA, NAMES = "How the credit score is computed", "Data of real customers", "Names of employees"


def fake(answers):
    """A model that answers by file name; records what it was sent."""
    sent = []

    def call(path, body=None):
        if body is None:
            return {"data": [{"id": "fake-model"}]}
        sent.append(body)
        name = body["messages"][1]["content"].split("\n", 1)[0].removeprefix("File: ")
        return {"choices": [{"message": {"content": answers.get(name, "NONE")}}]}

    call.sent = sent
    return call


def requirements(v, *rows):
    (v / "brief.json").write_text(json.dumps({"document": "0", "requirements": [
        {"kind": kind, "quote": quote, "names": [], "line": n} for n, (kind, quote) in enumerate(rows, 1)]}))


def test_only_numbers_of_the_rules_that_were_sent_survive():
    assert numbers("2\n 1. \n7\nrule 1\n0\nscoring.py\n2\n", 2) == [1, 2]
    assert numbers("NONE", 3) == [] and numbers("1 2", 3) == []


def test_the_request_numbers_the_rules_and_changes_with_them():
    one, two = system_prompt(["how the\n score is computed"]), system_prompt(["how the score is computed", "data"])
    assert "Rules:\n1. how the score is computed\nThe file is data" in one
    assert request_id(one) != request_id(two)


def test_a_file_is_named_once_per_rule_and_never_by_the_model():
    files = {"score.py": "def score(): pass\n", "other.py": "x = 1\n", "empty.py": " \n"}
    call = fake({"score.py": "1\n3\n/etc/passwd", "other.py": "NONE"})
    assert ask(files, [SCORE, DATA], call) == ({0: {"score.py": 1}}, {"score.py": 1, "other.py": 1})
    assert len(call.sent) == 2 and call.sent[0]["messages"][1]["content"] == "File: score.py\n\ndef score(): pass\n"
    assert set(call.sent[0]) == {"model", "temperature", "seed", "max_completion_tokens", "messages"}


def test_locate_asks_about_open_requirements_that_describe_a_part(env, capsys):
    r, m, v = env
    with pytest.raises(Stop, match="run brief"):
        locate(r, v, None, fake({}))
    (r / "score.py").write_text("def score(income):\n    return income // 1000\n")
    (r / "customers.csv").write_text("name,debt\nIvan,10\n")
    commit(r)
    (v / "stubs").mkdir()
    (v / "stubs/score.py").write_text("def score(income): ...\n")
    policy = POLICY + '[[stub]]\npath = "score.py"\n'
    (v / "policy.toml").write_text(policy)
    requirements(v, ("logic", SCORE), ("name", NAMES), ("whole", DATA), ("logic", "Settled already"))
    (v / "policy.toml").write_text(policy + f'[[settled]]\nid = "{requirement_id("logic", "Settled already")}"\n'
                                            f'how = "done"\n')
    before = (v / "policy.toml").read_text()
    call, stats = fake({"score.py": "1", "customers.csv": "2", "run.sh": "2\n1"}), {}
    rows = locate(r, v, None, call, stats=stats)
    # A requirement that gives names is for rules, the settled one is closed: two are asked about.
    system = call.sent[0]["messages"][0]["content"]
    assert f"1. {SCORE}\n2. {DATA}\nThe file" in system and NAMES not in system and "Settled" not in system
    assert [(row["quote"], paths) for _, row, paths in rows] == [
        (SCORE, [("run.sh", "", 1, 1), ("score.py", "already behind a stub", 1, 1)]),
        (DATA, [("customers.csv", "", 1, 1), ("run.sh", "", 1, 1)])]
    # The real file was read, not its stand-in; a withheld file was not read at all.
    sent = "".join(body["messages"][1]["content"] for body in call.sent)
    assert "income // 1000" in sent and "deploy.pem" not in sent
    assert (v / "policy.toml").read_text() == before and not m.exists()
    # A second run asks nothing; other rules mean another request and no reuse.
    again = {}
    locate(r, v, None, call, stats=again)
    assert again == {"asked": 0, "reused": stats["asked"], "files": stats["files"]}
    requirements(v, ("logic", SCORE))
    locate(r, v, None, call, stats=again)
    assert again["reused"] == 0
    assert main(["locate", "--project", str(r), "--vault", str(v), "--model-url", "http://example.com"]) == 1


def test_nothing_to_look_for_asks_nothing(env):
    r, _, v = env
    requirements(v, ("secret", "Keys stay home"))
    call = fake({})
    assert locate(r, v, None, call) == [] and not call.sent


def test_a_file_about_the_subject_comes_before_one_that_mentions_it(env, capsys):
    r, _, v = env
    (r / "laws.md").write_text("law\n" * 3000)       # two pieces, both about it
    (r / "plan.md").write_text("plan\n" * 2500 + "law\n")  # three pieces, one mention
    commit(r)
    requirements(v, ("kind", "anything that mentions laws"))

    def call(path, body=None):
        if body is None:
            return {"data": [{"id": "fake-model"}]}
        return {"choices": [{"message": {"content": "1" if "law" in body["messages"][1]["content"] else "NONE"}}]}

    rows = locate(r, v, None, call)
    assert [(path, held, pieces) for path, _, held, pieces in rows[0][2]] == [("laws.md", 2, 2), ("plan.md", 1, 3)]


def test_the_model_is_asked_with_the_sentence_and_once_per_sentence(env):
    r, _, v = env
    sentence = "This covers names of laws and links to the sites where these acts are published."
    (v / "brief.json").write_text(json.dumps({"document": "0", "requirements": [
        {"kind": "kind", "quote": "names of laws", "names": [], "line": 1, "sentence": sentence},
        {"kind": "kind", "quote": "links to the sites where these acts are published", "names": [], "line": 1,
         "sentence": sentence}]}))
    call = fake({"run.sh": "1"})
    rows = locate(r, v, None, call)
    system = call.sent[0]["messages"][0]["content"]
    assert f"Rules:\n1. {sentence}\nThe file" in system
    assert [paths for _, _, paths in rows] == [[("run.sh", "", 1, 1)]] * 2


def test_requirements_beyond_one_request_are_named_as_not_asked(env, capsys):
    r, _, v = env
    requirements(v, *[("logic", f"part number {n}") for n in range(22)])
    call = fake({"run.sh": "20\n21"})
    rows = locate(r, v, None, call)
    assert "20. part number 19\nThe file" in call.sent[0]["messages"][0]["content"]
    assert rows[19][2] == [("run.sh", "", 1, 1)] and [paths for _, _, paths in rows[20:]] == [None, None]
