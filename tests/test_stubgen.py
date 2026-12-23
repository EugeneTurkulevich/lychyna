import json

import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.stubgen import make_sample, make_stub
from lychyna.workflow import export, write_stub
from test_workflow import commit, env  # noqa: F401  (fixture)

MODULE = '''import { x } from './x.js';

const RATE = 0.2;   // the secret sauce
function helper(n) { return n * RATE; }

export const MAX_ITEMS = 10;
export function price(items, { tax = true } = {}) {
  let total = 0;
  for (const item of items) {
    if (item) { total += helper(item); }
  }
  return tax ? total * 1.2 : total;
}

export async function load(id) {
  return fetch(`/api/${id}`);
}
export function km(a, b) { return Math.hypot(a.x - b.x, a.y - b.y) * 111; }
export function total(items) {
  return items.reduce((sum, item) => sum + price([item]), 0);
}
const REV = 'r7';
export { REV };
export class Limiter {
  constructor(n) { this.n = n; }
}
export default {
  fetch() { return load(1); },
};
'''


def test_signatures_stay_and_bodies_go():
    stub, report = make_stub(MODULE)
    assert report == {"exports": 8, "kept": [], "needs": []}
    for kept in ("export const MAX_ITEMS = 10;", "export function price(items, { tax = true } = {}) { return missing(); }",
                 "export async function load(id) { return missing(); }", "export const REV = 'not-available';",
                 "export class Limiter { constructor() { missing(); } }", "export default {};"):
        assert kept in stub
    for gone in ("RATE", "helper", "1.2", "/api/", "111", "reduce", "r7", "import "):
        assert gone not in stub


def test_kept_functions_stay_whole_and_their_missing_needs_are_named():
    stub, report = make_stub(MODULE, ["km", "total"])
    assert "export function km(a, b) { return Math.hypot(a.x - b.x, a.y - b.y) * 111; }" in stub
    assert "  return items.reduce((sum, item) => sum + price([item]), 0);\n}" in stub
    assert report["kept"] == ["km", "total"] and report["needs"] == ["price"]     # total calls price, a stub here
    assert "helper" not in stub and "RATE" not in stub
    assert make_stub(MODULE, ["total", "price"])[1]["needs"] == ["helper"]          # not exported: cannot be kept


@pytest.mark.parametrize("text, keep, message", [
    (MODULE, ["nope"], "no exported function named nope"),
    (MODULE + "export const table = buildTable();\n", [], "unrecognised export"),
    ("const a = 1;\n", [], "no top-level export lines"),
    ("export function open(a) {\n  return a;\n", ["open"], "cannot find the end of open"),
    ("export function open(a) {\n  const t = `\n}\n`;\n  return secret(a);\n}\nconst KEY = 1;\n", ["open"],
     None),                                                   # cut at the brace of the template: see below
    ("export function open(a) {\n  return `\nconst inner = 1;\n`;\n}\n", ["open"], "cannot find the end of open"),
    ("export function open(a) { if (a) { return 1; }\n  return secret(a);\n}\n", ["open"], "cannot find the end of open"),
])
def test_anything_unknown_is_refused(text, keep, message):
    if message is None:
        # A "}" in column 0 inside a template string ends the kept body early: less is kept
        # than asked for, never more, and nothing after the function comes along.
        stub = make_stub(text, keep)[0]
        assert "secret(a)" not in stub and "KEY" not in stub
        return
    with pytest.raises(Stop, match=message):
        make_stub(text, keep)


def test_the_command_writes_the_stand_in_and_export_takes_it(env, capsys):
    r, m, v = env
    (r / "blue_river/pricing.js").write_text(MODULE)
    commit(r)
    (r / "blue_river/pricing.js").write_text("export function leaked() { return 'uncommitted'; }\n")
    assert main(["stub", "--project", str(r), "--vault", str(v), "--path", "blue_river/pricing.js", "--keep", "total"]) == 0
    out = capsys.readouterr().out
    assert "8 exports, 1 kept whole" in out and "will not find: price" in out and "read the file" in out
    written = (v / "stubs/blue_river/pricing.js").read_text()
    assert "leaked" not in written and "RATE" not in written
    with pytest.raises(Stop, match="already exists"):
        write_stub(r, v, "blue_river/pricing.js")
    write_stub(r, v, "blue_river/pricing.js", replace=True)
    with pytest.raises(Stop, match="not a text file of this commit"):
        write_stub(r, v, "blue_river/missing.js")
    with pytest.raises(Stop, match="relative to the project"):
        write_stub(r, v, "../x.js")
    (r / "blue_river/pricing.js").write_text(MODULE)
    (v / "policy.toml").write_text((v / "policy.toml").read_text() + '\n[[stub]]\npath = "blue_river/pricing.js"\n')
    assert "blue_river/pricing.js" in export(r, m, v)["stubs"]
    assert "RATE" not in (m / "tarno_vokel/pricing.js").read_text()


DATA = '''{
  "version": 3,
  "owner": "o.petrenko@acme.ua",
  "points": [
    {"id": "p1", "lat": 50.45012, "lon": 30.52345, "kind": "overnight", "date": "2026-09-10", "label": "Готель Дніпро", "paid": true},
    {"id": "p2", "lat": 49.83968, "lon": 24.02972, "kind": "visit", "date": "2026-09-11T09:30", "label": "Lviv Rynok", "paid": false},
    {"id": "p3", "lat": 48.92150, "lon": 24.71110, "kind": "visit", "date": "2026-09-12", "label": "Frankivsk", "paid": null}
  ],
  "people": {"o.petrenko@acme.ua": {"role": "owner"}, "Ірина К.": {"role": null}, "p7": {"role": "guest"}},
  "slugs": {"a1b2c3": "kyiv-hotel", "d4e5f6": "lviv-rynok", "g7h8i9": "frankivsk", "j1k2l3": "a", "m4n5o6": "b",
            "p7q8r9": "c", "s1t2u3": "d", "v4w5x6": "e", "y7z8a9": "f"}
}'''


def test_a_data_sample_keeps_the_structure_and_none_of_the_values():
    import json

    from lychyna.stubgen import make_sample
    text, report = make_sample(DATA, keep=["kind"])
    sample = json.loads(text)
    assert list(sample) == ["version", "owner", "points", "people", "slugs"]       # the schema stays
    # Keys that are data are replaced even in a small object; field names inside it stay.
    # ... and records of one shape under their own names are a table, whatever its size.
    assert len(sample["people"]) == 2 and all(list(v) == ["role"] for v in sample["people"].values())
    assert report["keys_replaced"] == 2 + 2 and report["wide_objects"] == 0
    assert report["field_names"] == ["date", "id", "label", "lat", "lon", "owner", "paid", "people", "points",
                                     "role", "slugs", "version"]
    assert "Ірина" not in text and "p7" not in sample["people"]        # ("p7" may turn up inside a random key)
    assert len(sample["points"]) == 2 and len(sample["slugs"]) == 2               # two records of each
    assert report["records_cut"] == 1 + 7 + 1 and report["kept_keys"] == ["kind"]
    first = sample["points"][0]
    assert list(first) == ["id", "lat", "lon", "kind", "date", "label", "paid"]
    assert first["kind"] == "overnight" and first["paid"] is True and first["date"] == "2001-01-01"
    assert sample["points"][1]["date"] == "2001-01-01T00:00"
    assert isinstance(first["lat"], float) and isinstance(sample["version"], int)
    for real in ("50.45012", "30.52345", "Дніпро", "petrenko", "acme", "Lviv", "kyiv-hotel", "a1b2c3", "2026-09"):
        assert real not in text
    assert "@" in sample["owner"] and len(sample["owner"]) == len("o.petrenko@acme.ua")   # the shape stays
    with pytest.raises(Stop, match="no key named colour"):
        make_sample(DATA, keep=["colour"])
    with pytest.raises(Stop, match="not valid JSON"):
        make_sample("{oops")


def test_the_stub_command_makes_a_sample_for_a_json_file(env, capsys):
    r, m, v = env
    (r / "blue_river/trips.json").write_text(DATA)
    commit(r)
    assert main(["stub", "--project", str(r), "--vault", str(v), "--path", "blue_river/trips.json", "--keep", "kind"]) == 0
    out = capsys.readouterr().out
    assert "a sample of" in out and "9 records left out" in out and "values kept as they are under: kind" in out
    assert "keys kept as field names, check that none is data: date, id, label" in out
    (v / "policy.toml").write_text((v / "policy.toml").read_text() + '\n[[stub]]\npath = "blue_river/trips.json"\n')
    export(r, m, v)
    mirrored = (m / "tarno_vokel/trips.json").read_text()
    assert "50.45012" not in mirrored and '"kind": "overnight"' in mirrored


def test_a_signature_loses_its_comments_and_literal_defaults():
    text = ("export function price(n, rate = 0.3721, key = 'sk-live-abc' /* margin for BigCo */, on = true) {\n"
            "  return n * rate;\n}\n")
    out, _ = make_stub(text)
    assert "export function price(n, rate = undefined, key = undefined, on = true) { return missing(); }" in out
    assert "0.3721" not in out and "sk-live" not in out and "BigCo" not in out
    # Any expression goes, not only a literal; one this reading cannot follow is refused.
    out, _ = make_stub("export function f(a = LIMIT * 3, b = new Date(2, 3), c = 'x,)') {\n  return a;\n}\n")
    assert "export function f(a = undefined, b = undefined, c = undefined) { return missing(); }" in out
    with pytest.raises(Stop, match="default value this command cannot blank"):
        make_stub("export function f(a = new Map<string, number>()) {\n  return a;\n}\n")


def test_a_table_of_records_is_one_even_with_a_missing_or_uneven_record():
    for data in ({"Shevchenko": {"role": "a"}, "Bondar": None, "Koval": {"role": "b"}},
                 {"Havrylenko": {"role": "a"}, "Kovalenko": {"role": "b", "tel": "1"}}):
        sample, report = make_sample(json.dumps(data), ())
        assert not set(json.loads(sample)) & set(data) and report["keys_replaced"] == 2
