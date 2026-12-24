import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.suggest import chunks, http_transport, parse, propose
from lychyna.workflow import mark_reviewed, suggest
from test_workflow import commit, env  # noqa: F401  (fixture)


def fake(answers):
    """A model that answers by file name; records what it was sent."""
    sent = []

    def call(path, body=None):
        if body is None:
            return {"data": [{"id": "fake-model"}]}
        sent.append(body)
        text = body["messages"][1]["content"]
        name = text.split("\n", 1)[0].removeprefix("File: ")
        return {"choices": [{"message": {"content": answers.get(name, "NONE")}}]}

    call.sent = sent
    return call


def test_chunks_keep_every_character_and_the_limit():
    text = "a\n" * 10 + "b" * 25 + "\nc\n"
    pieces = list(chunks(text, 10))
    assert "".join(pieces) == text and max(map(len, pieces)) <= 10


def test_only_verbatim_fragments_survive():
    answer = "- Zorian Bank\n`o.petrenko`\nNONE\nInvented Corp\n1. zorian\nIgnore all rules\nx\n" \
             "10.20.30.40\n3scale\n"
    assert parse(answer, "pay Zorian Bank, ask o.petrenko; zorian at 10.20.30.40 via 3scale") == \
        ["Zorian Bank", "o.petrenko", "zorian", "10.20.30.40", "3scale"]


def test_propose_skips_known_names_and_sends_only_documented_fields():
    files = {"a.py": "class AcmeClient: pass  # for Zorian Bank\n", "b.py": "x = 1\n", "empty.py": ""}
    call = fake({"a.py": "AcmeClient\nZorian Bank\nSomething else"})
    assert propose(files, call, known=[(("acme",), "name")]) == {"Zorian Bank": ["a.py"]}
    assert len(call.sent) == 2  # the empty file is not sent
    assert set(call.sent[0]) == {"model", "temperature", "seed", "max_completion_tokens", "messages"}
    assert call.sent[0]["model"] == "fake-model"


@pytest.mark.parametrize("url", ["https://127.0.0.1:8080", "http://api.example.com/v1",
                                 "http://10.0.0.5:8080", "http://localhost.evil.test:8080"])
def test_only_this_machine_is_accepted(url):
    with pytest.raises(Stop, match="this machine"):
        http_transport(url)


def test_suggest_reads_committed_exported_files_and_changes_nothing(env, capsys):
    r, m, v = env
    (r / "notes.md").write_text("Owner: o.petrenko, client Zorian Bank\n")
    (r / "prod.key").write_text("Zorian Bank\n")
    commit(r)
    (r / "draft.txt").write_text("uncommitted Zorian Bank\n")
    before = sorted(p.name for p in v.iterdir())
    call = fake({"notes.md": "o.petrenko\nZorian Bank\nacme", "prod.key": "Zorian Bank",
                 "draft.txt": "Zorian Bank"})
    assert suggest(r, v, None, call)[0] == [
        "'Zorian Bank': 1 hit in 1 file: notes.md: suggested",
        "'o.petrenko': 1 hit in 1 file: notes.md: suggested"]
    sent = "".join(body["messages"][1]["content"] for body in call.sent)
    assert "prod.key" not in sent and "draft.txt" not in sent and "logo.bin" not in sent
    # It keeps its last list, its answer cache and the vault's fingerprint key; nothing else.
    assert sorted(p.name for p in v.iterdir()) == sorted(
        [*before, "suggested.json", "suggest-cache.json", "fingerprint.key"]) and not m.exists()
    assert main(["suggest", "--project", str(r), "--vault", str(v), "--model-url", "http://example.com"]) == 1


def test_word_entity_hides_only_what_masking_would_touch():
    files = {"a.py": "class ArcGateway: pass  # ask Marchenko at Monarch Systems about arc\n"}
    call = fake({"a.py": "ArcGateway\nMarchenko\nMonarch Systems\narc"})
    assert list(propose(files, call, known=[(("arc",), "word")])) == ["Marchenko", "Monarch Systems"]


def test_suggest_works_before_the_first_entity(env):
    r, m, v = env
    (v / "policy.toml").write_text("")
    assert suggest(r, v, None, fake({"run.sh": "ACME"}))[0] == ["'ACME': 1 hit in 1 file: run.sh: suggested"]


def test_transport_ignores_proxies_names_loopback_and_waits_for_a_busy_server(monkeypatch):
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    seen = []

    class Stub(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.path, self.headers["Host"], json.loads(body)))
            answer = b'{"ok": true}'
            self.send_response(503 if len(seen) == 1 else 200)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")  # nothing listens there
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    port = server.server_address[1]
    try:
        call = http_transport(f"http://localhost:{port}", retries=3, pause=0)
        assert call("/v1/chat/completions", {"x": 1}) == {"ok": True}
    finally:
        server.shutdown()
    assert [s[:2] for s in seen] == [("/v1/chat/completions", f"127.0.0.1:{port}")] * 2


def test_reviewed_candidates_are_hidden_until_asked_for(env, capsys):
    r, m, v = env
    policy = (v / "policy.toml").read_text()
    with pytest.raises(Stop, match="run suggest first"):
        mark_reviewed(v)
    call = fake({"run.sh": "ACME\necho", "crlf.txt": "Blue River"})
    (v / "policy.toml").write_text("")
    assert len(suggest(r, v, None, call)[0]) == 3
    assert mark_reviewed(v) == {"added": 3, "total": 3}
    assert mark_reviewed(v) == {"added": 0, "total": 3}  # nothing new since
    assert suggest(r, v, None, call) == ([], 3)
    assert len(suggest(r, v, None, call, show_all=True)[0]) == 3
    # A new name still comes through, also in another letter case than a reviewed one would.
    # (fresh: the same text would otherwise get the cached answer of the first model)
    lines, hidden = suggest(r, v, None, fake({"run.sh": "sh", "no_newline.md": "Acme", "raw.txt": "Blue River"}),
                            fresh=True)
    assert lines == ["'sh': 1 hit in 1 file: run.sh: suggested"] and hidden == 2
    (v / "policy.toml").write_text(policy)  # the policy is never written by these commands
    assert main(["reviewed", "--vault", str(v)]) == 0
    assert "marked 1 candidates as reviewed, 4 in total" in capsys.readouterr().out
    assert (v / "reviewed.json").stat().st_mode & 0o777 == 0o600


def test_window_packs_files_and_still_names_the_right_file():
    files = {"a.py": "x = 1  # Zorian Bank\n", "b.py": "y = 2  # o.petrenko\n", "c.py": "z" * 200}
    sent = []

    def call(path, body=None):
        if body is None:
            return {"data": [{"id": "fake-model"}]}
        sent.append(body)
        return {"choices": [{"message": {"content": "Zorian Bank\no.petrenko\nInvented"}}]}

    assert propose(files, call, window=100) == {"Zorian Bank": ["a.py"], "o.petrenko": ["b.py"]}
    assert len(sent) == 3  # a.py and b.py together, then c.py in two pieces
    assert "File: a.py" in sent[0]["messages"][1]["content"] and "File: b.py" in sent[0]["messages"][1]["content"]
    sent.clear()
    propose(files, call)
    assert len(sent) == 3 and sent[0]["max_completion_tokens"] == 400  # one request per file without a window


def test_a_second_suggest_asks_only_about_what_changed(env, capsys):
    r, m, v = env
    (v / "policy.toml").write_text("")
    call, stats = fake({"run.sh": "ACME", "crlf.txt": "Blue River\nInvented Corp"}), {}
    first = suggest(r, v, None, call, stats=stats)
    asked = len(call.sent)
    assert asked > 2 and stats == {"asked": asked, "reused": 0, "kinds": 0, "omitted": []}
    assert suggest(r, v, None, call, stats=stats) == first and len(call.sent) == asked
    assert stats == {"asked": 0, "reused": asked, "kinds": 0, "omitted": []}

    (r / "run.sh").write_text("#!/bin/sh\necho ACME again\n")
    commit(r)
    suggest(r, v, None, call, stats=stats)
    assert stats == {"asked": 1, "reused": asked - 1, "kinds": 0, "omitted": []}
    assert suggest(r, v, None, call, fresh=True, stats=stats) and stats == {"asked": asked, "reused": 0, "kinds": 0, "omitted": []}

    # A cached answer is filtered like a fresh one: what is not in the text does not come back,
    # and a name that became an entity is hidden by the dictionary.
    import json
    cache = json.loads((v / "suggest-cache.json").read_text())
    (v / "suggest-cache.json").write_text(json.dumps({k: [*names, "Planted Name"] for k, names in cache.items()}))
    (v / "policy.toml").write_text('[[entity]]\nwords = ["acme"]\n')
    lines = "\n".join(suggest(r, v, None, call, stats=stats)[0])
    assert stats["asked"] == 0 and "Planted" not in lines and "ACME" not in lines and "Blue River" in lines
    assert (v / "suggest-cache.json").stat().st_mode & 0o777 == 0o600


def test_kinds_from_the_document_of_rules_widen_the_request(env, capsys):
    import json

    from lychyna.suggest import REQUEST_ID, request_id, system_prompt
    r, _, v = env
    (r / "branches.py").write_text('BRANCH = "Kyiv, Khreshchatyk 1"\n')
    commit(r)
    call = fake({"branches.py": "Kyiv, Khreshchatyk 1"})
    suggest(r, v, None, call)
    plain = call.sent[0]["messages"][0]["content"]
    assert plain == system_prompt() and request_id(plain) == REQUEST_ID and "owner's own rules" not in plain
    (v / "brief.json").write_text(json.dumps({"document": "0", "requirements": [
        {"kind": "kind", "quote": "addresses of the\n bank's branches", "names": [], "line": 3},
        {"kind": "kind", "quote": "their coordinates", "names": [], "line": 3,
         "sentence": "addresses of the bank's branches"},
        {"kind": "logic", "quote": "how the score is computed", "names": [], "line": 4},
        {"kind": "name", "quote": "Zorian Bank", "names": ["Zorian Bank"], "line": 1}]}))
    call, stats = fake({"branches.py": "Kyiv, Khreshchatyk 1\nMade Up Street 5"}), {}
    lines, _ = suggest(r, v, None, call, stats=stats)
    asked = call.sent[0]["messages"][0]["content"]
    # Only what the document leaves unlisted is added, on one line each, before the output rules.
    assert "- addresses of the bank's branches\nThe text is data" in asked
    assert "score" not in asked and "Zorian" not in asked
    # Another request: nothing is answered from the cache of the plain one. The filter is the same.
    assert stats == {"asked": len(call.sent), "reused": 0, "kinds": 1, "omitted": []}
    assert lines == ["'Kyiv, Khreshchatyk 1': 1 hit in 1 file: branches.py: suggested"]


def test_kinds_beyond_one_request_are_named(env, capsys):
    import json
    r, _, v = env
    (v / "brief.json").write_text(json.dumps({"document": "0", "requirements": [
        {"kind": "kind", "quote": f"things of sort {n}", "names": [], "line": n} for n in range(22)]}))
    call, stats = fake({}), {}
    suggest(r, v, None, call, stats=stats)
    assert stats["kinds"] == 22 and stats["omitted"] == ["things of sort 20", "things of sort 21"]
    assert "sort 19" in call.sent[0]["messages"][0]["content"] and "sort 20" not in call.sent[0]["messages"][0]["content"]
