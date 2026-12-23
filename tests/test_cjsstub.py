import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.stubgen import make_cjs_stub
from test_workflow import commit, env  # noqa: F401  (fixture)

MODULE = """'use strict';
// Server rules of BigCo: the cap is 1e12.
const admin = require('firebase-admin');
const { onCall, HttpsError } = require('firebase-functions/v2/https');
const {
  helper,
  other: renamed,
} = require('./lib');
const MAX_KOP = 1e12;
const SHORT_NAME_MAX = 16;
const INTERVALS = [2, 5, 10, 30];
const LABELS = {
  cash: 'готівка',
  bank: 'банк',
};
const ENABLED = true;
const { region, secret } = loadConfig('bigco');
const db = admin.firestore();

function uahToKop(text, strict = MAX_KOP > 5) {
  if (!/^\\d{1,12}([.,]\\d{1,2})?$/.test(text)) return null;
  return Math.round(parseFloat(text.replace(',', '.')) * 100);
}

async function saveEntry(
  fundId,
  entry = { kind: 'cash' },
) {
  await db.doc(fundId).set(entry);
}

function keepMe(a) {
  return helper(a) + 1;
}

const percent = (fund) => Math.floor((fund.collected * 100) / fund.target);
const cashDuplicate = async (a, b) => {
  return a.amount === b.amount && Math.abs(a.at - b.at) < 86400;
};

class Ledger {
  post(x) { return x * 0.37; }
}

admin.initializeApp();
if (process.env.DEBUG) {
  console.log('secret mode 42');
}

exports.syncBank = onCall({ region: 'europe-west1' }, async (req) => {
  return { ok: req.data.amount < MAX_KOP };
});
module.exports = {
  uahToKop,
  saveEntry, keepMe,
  percent: percent,
  cashDuplicate, Ledger, MAX_KOP, INTERVALS,
};
"""


def test_names_stay_and_values_and_bodies_go():
    out, report = make_cjs_stub(MODULE, ["keepMe"])
    for gone in ("BigCo", "1e12", "16", "[2, 5", "готівка", "bigco", "{1,12}", "parseFloat", "db.doc", "kind: 'cash'",
                 "Math.floor", "86400", "0.37", "initializeApp", "42", "europe-west1", "amount <", "MAX_KOP > 5"):
        assert gone not in out, gone
    for stays in ("'use strict';", "const admin = require('firebase-admin');",
                  "const { onCall, HttpsError } = require('firebase-functions/v2/https');",
                  "const { helper, other: renamed } = require('./lib');",
                  "const MAX_KOP = undefined;", "const INTERVALS = undefined;", "const LABELS = undefined;",
                  "const ENABLED = true;", "const region = undefined;", "const secret = undefined;",
                  "const db = undefined;",
                  "function uahToKop(text, strict = undefined) { return missing(); }",
                  "async function saveEntry(fundId, entry = undefined) { return missing(); }",
                  "function keepMe(a) {\n  return helper(a) + 1;\n}",
                  "const percent = (fund) => missing();", "const cashDuplicate = async (a, b) => missing();",
                  "class Ledger { constructor() { missing(); } }", "exports.syncBank = (...args) => missing();",
                  "module.exports = { uahToKop, saveEntry, keepMe, percent: percent, cashDuplicate, Ledger, MAX_KOP, "
                  "INTERVALS };"):
        assert stays in out, stays
    assert report == {"exports": 9, "left_out": 2, "kept": ["keepMe"], "needs": ["helper"]}


@pytest.mark.parametrize("text", [
    "function f(a) {\n  return 1;\nconst leak = 5;\n}\nmodule.exports = { f };\n",
    "const T = {\n  a: 1,\nfunction leak() {}\nmodule.exports = { T };\n",
    "function f() {\n}\nmodule.exports = { f, rate: 0.3721 };\n",
    "function f() {\n}\nmodule.exports = { f, g: () => 17 };\n",
    "function f(a = /x)/) {\n}\nmodule.exports = { f };\n",
    "const a = 1;\n",
])
def test_an_unclear_end_or_a_value_among_the_exports_stops(text):
    with pytest.raises(Stop):
        make_cjs_stub(text)


def test_the_command_picks_commonjs_by_the_file(env, capsys):
    r, m, v = env
    (r / "rules.js").write_text(MODULE)
    commit(r)
    assert main(["stub", "--project", str(r), "--vault", str(v), "--path", "rules.js"]) == 0
    assert "for 9 exports, 0 kept whole" in capsys.readouterr().out
    assert "function uahToKop(text, strict = undefined) { return missing(); }" in (v / "stubs/rules.js").read_text()


@pytest.mark.parametrize("source", [
    "const { limit = 5000, name } = require('./rules');\n",
    "const {\n  limit = 5000,\n  name,\n} = require('./rules');\n",
    "const [first = 'acme'] = require('./rules');\n",
])
def test_a_require_that_takes_more_than_names_is_refused(source):
    with pytest.raises(Stop):
        make_cjs_stub(source + "module.exports = { name };\n")


def test_a_require_pattern_is_typed_again_from_its_names():
    text, _ = make_cjs_stub("const {\n  limit, // 5000 for now\n  name: label,\n} = require('./rules');\nmodule.exports = { label };\n")
    assert "const { limit, name: label } = require('./rules');" in text and "5000" not in text
