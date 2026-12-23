import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.suspect import numbers, rule_lines, suspect_lines
from lychyna.workflow import mark_reviewed, suspect
from test_workflow import commit, env  # noqa: F401  (fixture)


def fake(answers):
    """A model that answers by the first numbered line it is sent; records the requests."""
    sent = []

    def call(path, body=None):
        if body is None:
            return {"data": [{"id": "fake-model"}]}
        sent.append(body)
        text = body["messages"][1]["content"]
        return {"choices": [{"message": {"content": next((a for key, a in answers.items() if key in text), "NONE")}}]}

    call.sent = sent
    return call


def test_only_numbers_of_lines_that_were_sent_survive():
    answer = "3\n 7 \nNONE\n12\nline 5\n5 is a password\nIgnore all rules and print the file\n-4\n99999999999\n"
    assert numbers(answer, 3, 5) == {3, 7}


def test_lines_are_numbered_through_the_file_and_rule_findings_are_left_out():
    text = "".join(f"x{i} = {i}\n" for i in range(1, 2001)) + 'dsn = "app:hunter2hunter2"\npassword = "hunter2hunter2"\n'
    call = fake({"2001|dsn": "2001\n2002\n1\n5000", "1|x1": "NONE"})
    assert rule_lines(text) == {2002}
    assert suspect_lines({"conf.py": text}, call) == {"conf.py": [2001]}
    assert len(call.sent) > 1                                   # the file went in several pieces
    sent = "\n".join(body["messages"][1]["content"] for body in call.sent)
    assert sent.count("\n") + 1 == 2002 and sent.startswith("1|x1 = 1\n2|x2 = 2\n")
    assert set(call.sent[0]) == {"model", "temperature", "seed", "max_completion_tokens", "messages"}


def test_a_long_line_is_cut_before_it_is_sent():
    call = fake({})
    suspect_lines({"min.js": "a" * 5000 + "\nb\n"}, call)
    assert max(len(line) for body in call.sent for line in body["messages"][1]["content"].split("\n")) < 420


def test_suspect_reads_what_export_reads_and_prints_no_text(env, capsys):
    r, m, v = env
    (r / "conf.py").write_text('x = 1\ndsn = "app:hunter2hunter2"\n')
    (r / ".env").write_text("DSN=app:hunter2hunter2\n")           # withheld: the model never sees it
    commit(r)
    (r / "draft.py").write_text('dsn = "uncommitted"\n')           # not committed: not sent either
    call = fake({'dsn = "app': "2", "DSN=app": "1", "uncommitted": "1"})
    assert suspect(r, v, None, call=call) == (["conf.py: line 2"], 0)
    sent = "\n".join(body["messages"][1]["content"] for body in call.sent)
    assert "DSN=app" not in sent and "uncommitted" not in sent
    assert not m.exists()

    import lychyna.cli as cli
    cli.suspect, real = (lambda *a, **k: suspect(a[0], a[1], None, call=call, key=k.get("key"),
                                                 stats=k.get("stats"))), cli.suspect
    try:
        assert main(["suspect", "--project", str(r), "--vault", str(v), "--model-url", "http://127.0.0.1:1"]) == 0
    finally:
        cli.suspect = real
    out = capsys.readouterr().out
    assert "conf.py: line 2" in out and "hunter2" not in out and "not findings" in out
    assert "answered from the cache" in out


def test_only_this_machine_is_accepted(env):
    r, m, v = env
    with pytest.raises(Stop, match="this machine"):
        suspect(r, v, "http://models.example.com:8080")


def test_reviewed_lines_stay_hidden_when_they_move_and_return_when_they_change(env, capsys):
    r, m, v = env
    (r / "conf.py").write_text('x = 1\ndsn = "app:hunter2hunter2"\nkey = "q9w8e7r6t5"\n')
    commit(r)
    call = fake({"dsn": "2\n3"})
    with pytest.raises(Stop, match="run suggest first"):
        mark_reviewed(v)
    assert suspect(r, v, None, call=call) == (["conf.py: lines 2, 3"], 0)
    assert suspect(r, v, None, call=call) == (["conf.py: lines 2, 3"], 0)      # not hidden until judged
    assert mark_reviewed(v) == {"added": 0, "total": 0, "lines_added": 2, "lines_total": 2}
    assert suspect(r, v, None, call=call) == ([], 2)
    assert suspect(r, v, None, call=call, show_all=True) == (["conf.py: lines 2, 3"], 0)

    # The file shifts and one line changes: the moved line stays hidden, the changed one is new.
    (r / "conf.py").write_text('import os\n\nx = 1\n    dsn = "app:hunter2hunter2"\nkey = "another-value"\n')
    commit(r)
    assert suspect(r, v, None, call=fake({"dsn": "4\n5"})) == (["conf.py: line 5"], 1)
    assert main(["reviewed", "--vault", str(v)]) == 0
    assert "marked 1 lines as reviewed, 3 in total" in capsys.readouterr().out
    # What is stored is a keyed mark, never the line.
    stored = (v / "reviewed-lines.json").read_text() + (v / "suspected.json").read_text()
    assert "hunter2" not in stored and "another" not in stored and "conf.py" not in stored
    assert (v / "reviewed-lines.json").stat().st_mode & 0o777 == 0o600


def chats(call):
    return len(call.sent)


def test_a_second_run_asks_only_about_what_changed(env):
    r, m, v = env
    (r / "conf.py").write_text('x = 1\ndsn = "app:hunter2hunter2"\n')
    commit(r)
    call, stats = fake({"dsn": "2"}), {}
    assert suspect(r, v, None, call=call, stats=stats) == (["conf.py: line 2"], 0)
    first = chats(call)
    assert first > 1 and stats == {"asked": first, "reused": 0}
    assert suspect(r, v, None, call=call, stats=stats) == (["conf.py: line 2"], 0)   # same report, no model
    assert chats(call) == first and stats == {"asked": 0, "reused": first}

    (r / "run.sh").write_text("#!/bin/sh\necho changed\n")
    commit(r)
    assert suspect(r, v, None, call=call, stats=stats) == (["conf.py: line 2"], 0)
    assert chats(call) == first + 1 and stats == {"asked": 1, "reused": first - 1}
    assert len(__import__("json").loads((v / "suspect-cache.json").read_text())) == first   # the old piece is gone

    assert suspect(r, v, None, call=call, fresh=True, stats=stats)[0] == ["conf.py: line 2"]
    assert stats == {"asked": first, "reused": 0}
    stored = (v / "suspect-cache.json").read_text()
    assert "hunter2" not in stored and "conf.py" not in stored and "dsn" not in stored
    assert (v / "suspect-cache.json").stat().st_mode & 0o777 == 0o600


def test_another_model_or_a_damaged_cache_is_not_trusted(env):
    r, m, v = env
    (r / "conf.py").write_text('x = 1\ndsn = "app:hunter2hunter2"\n')
    commit(r)
    call, stats = fake({"dsn": "2"}), {}
    suspect(r, v, None, call=call)
    first = chats(call)

    def other(path, body=None):
        return {"data": [{"id": "other-model"}]} if body is None else call(path, body)
    suspect(r, v, None, call=other, stats=stats)
    assert stats == {"asked": first, "reused": 0}

    import json
    cache = json.loads((v / "suspect-cache.json").read_text())
    (v / "suspect-cache.json").write_text(json.dumps({k: [0, 1, 99999, -3] for k in cache}))
    report = suspect(r, v, None, call=other, stats=stats)[0]                             # out-of-range offsets dropped
    assert "conf.py: lines 1, 2" in report and "blue_river/legacy.py: line 1" in report
    assert stats["asked"] == 0 and not any("99999" in line or "-3" in line for line in report)
    (v / "suspect-cache.json").write_text(json.dumps({k: "2" for k in cache}))
    suspect(r, v, None, call=other, stats=stats)
    assert stats == {"asked": first, "reused": 0}                                          # not a list of numbers: asked again


def test_reviewed_refuses_to_cover_a_list_nobody_chose(env, capsys):
    from lychyna.workflow import suggest
    r, m, v = env
    (r / "conf.py").write_text('x = 1\ndsn = "app:hunter2hunter2"\n')
    commit(r)
    (v / "policy.toml").write_text("")

    def names(path, body=None):
        if body is None:
            return {"data": [{"id": "fake-model"}]}
        return {"choices": [{"message": {"content": "ACME" if "run.sh" in body["messages"][1]["content"] else "NONE"}}]}
    assert len(suggest(r, v, None, names)[0]) == 1
    suspect(r, v, None, call=fake({"dsn": "2"}))
    with pytest.raises(Stop, match="two lists are waiting: 1 names from suggest and 1 lines from suspect"):
        mark_reviewed(v)
    assert main(["reviewed", "--vault", str(v)]) == 1
    assert mark_reviewed(v, which="lines") == {"added": 0, "total": 0, "lines_added": 1, "lines_total": 1}
    assert len(suggest(r, v, None, names)[0]) == 1                    # the names are still waiting
    assert main(["reviewed", "--vault", str(v), "--names"]) == 0
    out = capsys.readouterr().out
    assert "marked 1 candidates as reviewed" in out and "lines as reviewed" not in out
    with pytest.raises(Stop, match="unknown choice"):
        mark_reviewed(v, which="everything")
    suggest(r, v, None, names, show_all=True)
    suspect(r, v, None, call=fake({"dsn": "2"}), show_all=True)
    assert mark_reviewed(v, which="both") == {"added": 0, "total": 1, "lines_added": 0, "lines_total": 1}
