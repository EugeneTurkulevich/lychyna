import ast

import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.stubgen import make_py_stub
from lychyna.workflow import export
from test_workflow import commit, env  # noqa: F401  (fixture)

MODULE = '''"""Pricing rules of BigCo. Margin is 37 percent."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from decimal import Decimal

try:
    import ujson as json
except ImportError:
    json = None

RATE = 0.3721          # the secret margin
MAX_ITEMS = 40
API_KEY = "sk-live-abc"
_cache = {}
__all__ = ["price", "Cart"]

logging_setup = print("boot")


def price(n: int, rate: float = 0.3721, *, key: str = "sk-live-abc", strict: bool = True) -> "Decimal":
    """Applies the BigCo margin."""
    # threshold found by experiment
    if n > 17:
        return n * rate * 1.25
    return n * rate


def distance_km(a, b):
    """Haversine."""
    return 6371 * math.hypot(a - b, _scale(a))


def _scale(x):
    return x * 0.5


@dataclass
class Cart:
    """Holds items; discount after 3."""
    owner: str
    limit: int = 3
    TAX = 0.2
    label = "gold"

    @property
    def total(self) -> float:
        return sum(self.items) * 0.93

    async def checkout(self, retries=5):
        for _ in range(retries):
            pass

    class Meta:
        ordering = ["-id"]


for i in range(3):
    print(i)

if __name__ == "__main__":
    print(price(3))
'''


def test_names_and_signatures_stay_and_everything_else_goes():
    out, report = make_py_stub(MODULE)
    ast.parse(out)
    for gone in ("0.3721", "sk-live", "BigCo", "37 percent", "threshold", "1.25", "17", "Haversine", "6371",
                 "0.93", "0.5", "gold", "= 40", "0.2", "discount", "-id", "boot", "range(3)", "__main__", "= 5", "limit: int = 3"):
        assert gone not in out, gone
    for stays in ("from __future__ import annotations", "if TYPE_CHECKING:\n    from decimal import Decimal",
                  "try:\n    import ujson as json\nexcept ImportError:\n    json = None",
                  "MAX_ITEMS = ...", "RATE = ...", "API_KEY = ...", "_cache = ...", "__all__ = ['price', 'Cart']",
                  "def price(n: int, rate: float=..., *, key: str=..., strict: bool=True) -> 'Decimal':",
                  "    raise NotImplementedError('not available in this checkout')",
                  "@dataclass\nclass Cart:", "    owner: str", "    limit: int = ...", "    TAX = ...",
                  "    @property\n    def total(self) -> float:", "    async def checkout(self, retries=...):",
                  "    class Meta:\n        ordering = ..."):
        assert stays in out, stays
    assert report["exports"] == 3 and report["kept"] == [] and report["left_out"] == 4   # two docstrings, the loop, the main block


def test_kept_functions_stay_whole_and_say_what_they_need():
    out, report = make_py_stub(MODULE, keep=["distance_km", "Cart.total"])
    ast.parse(out)
    assert "return 6371 * math.hypot(a - b, _scale(a))" in out and '"""Haversine."""' in out
    assert "    @property\n    def total(self) -> float:\n        return sum(self.items) * 0.93" in out
    assert "n * rate * 1.25" not in out and "x * 0.5" not in out
    assert report["kept"] == ["Cart.total", "distance_km"] and report["needs"] == ["_scale"]
    with pytest.raises(Stop, match="no function named total; a method is Class.method"):
        make_py_stub(MODULE, keep=["total"])
    with pytest.raises(Stop, match="not Python this command can read"):
        make_py_stub("def broken(:\n")
    with pytest.raises(Stop, match="no functions, classes or names"):
        make_py_stub("print(1)\n")


def test_the_command_writes_a_python_stand_in_that_export_accepts(env, capsys):
    r, m, v = env
    (r / "pricing.py").write_text(MODULE)
    commit(r)
    assert main(["stub", "--project", str(r), "--vault", str(v), "--path", "pricing.py", "--keep", "distance_km"]) == 0
    out = capsys.readouterr().out
    assert "for 3 exports, 1 kept whole" in out and "statements that are not a name" in out
    assert "the kept functions use, and will not find: _scale" in out
    (v / "policy.toml").write_text((v / "policy.toml").read_text() + '\n[[stub]]\npath = "pricing.py"\n')
    export(r, m, v)
    shown = (m / "pricing.py").read_text()
    assert "0.3721" not in shown and "def price(" in shown and "6371" in shown


def test_literals_in_decorators_bases_and_annotations_go_too():
    text = ('import sys\nfrom typing import Annotated\n'
            'if sys.version_info >= (3, 11) and RATE == 0.3721:\n    import tomllib\n\n'
            '@app.route("/internal/margin-37", limit=0.3721, check=lambda x: x > 17)\n'
            'def view(n: Annotated[int, "margin 37 percent", 0.3721], who: "Cart | None" = None) -> "list[Cart]":\n'
            '    return n\n\n'
            '@register(f"bigco-{RATE}")\n'
            'class Plan(Base, metaclass=Meta, tier="gold", weight=3):\n'
            '    rate: Annotated[float, "secret 0.3721"] = 0.3721\n')
    out, report = make_py_stub(text)
    ast.parse(out)
    for gone in ("0.3721", "margin", "17", "bigco", "gold", "weight=3", "version_info", "tomllib", "lambda"):
        assert gone not in out, gone
    assert "@app.route(..., limit=..., check=...)" in out and "@register(...)" in out
    assert "def view(n: Annotated[int, ..., ...], who: 'Cart | None'=None) -> 'list[Cart]':" in out
    assert "class Plan(Base, metaclass=Meta, tier=..., weight=...):" in out and "rate: Annotated[float, ...] = ..." in out
    assert report["literals_taken"] == 9 and report["left_out"] == 1


def test_values_inside_type_forms_and_odd_blocks_go():
    text = ('from typing import Annotated, Literal\nimport typing as t\n'
            'try:\n    import fast\nexcept ImportError:\n    fast = None\n'
            'try:\n    import other\nexcept errors[RATE > 0.3721]:\n    other = None\n'
            'try:\n    import third\nexcept ImportError:\n    cfg["margin"] = None\n'
            'def tier(kind: Literal["gold", "bigco"], n: t.Annotated[int, "gold"], m: Annotated["Cart", "silver"]'
            ') -> "Cart":\n    return kind\n'
            'class Box[T: (int, Literal["hidden"])](Base):\n    pass\n')
    out, report = make_py_stub(text)
    ast.parse(out)
    for gone in ("gold", "bigco", "silver", "hidden", "0.3721", "margin", "other", "third"):
        assert gone not in out, gone
    assert "try:\n    import fast\nexcept ImportError:\n    fast = None" in out
    assert "def tier(kind: Literal[..., ...], n: t.Annotated[int, ...], m: Annotated['Cart', ...]) -> 'Cart':" in out
    assert "class Box(Base):" in out and report["left_out"] == 3   # two try blocks and the class's pass


def test_a_kept_function_is_cut_by_the_parsers_line_count():
    text = "x = 'a\\rb'\rdef keep_me():\r    return 1\rdef other():\r    return 0.3721\r"
    out, report = make_py_stub(text, keep=["keep_me"])
    assert "return 1" in out and "0.3721" not in out and report["kept"] == ["keep_me"]


def test_renamed_type_forms_and_quoted_annotations_lose_their_values():
    text = ('from typing import Annotated as A, Literal as L\nimport typing as t\n'
            'def f(a: L["gold"], b: A[int, "margin"], c: "L[\'silver\']", d: "A[int, \'bigco\', 0.3721]",\n'
            '      e: "list[Cart] | None", g: Optional["Cart"], h: "0.5", i: "not a type !", j: t.Any = None'
            ') -> "dict[str, \'Cart\']":\n    return a\n')
    out, report = make_py_stub(text)
    ast.parse(out)
    for gone in ("gold", "margin", "silver", "bigco", "0.3721", "0.5", "not a type"):
        assert gone not in out, gone
    assert "a: L[...], b: A[int, ...], c: 'L[...]', d: 'A[int, ..., ...]'" in out
    assert "e: 'list[Cart] | None', g: Optional['Cart'], h: ..., i: ..., j: t.Any=None) -> \"dict[str, 'Cart']\":" in out


def test_a_quoted_annotation_that_is_not_a_type_goes():
    text = ('def f(a: "margin(rate) * 2", b: "x > 17", c: "[gold, silver]", d: "check(\'bigco\')", e: "a.b.C",\n'
            '      g: validate("secret-rule", list["Cart"]) = None, h: "Callable[[int], Cart] | None" = None):\n'
            '    return a\n')
    out, _ = make_py_stub(text)
    ast.parse(out)
    for gone in ("margin", "17", "gold", "bigco", "secret-rule"):
        assert gone not in out, gone
    assert "a: ..., b: ..., c: ..., d: ..., e: 'a.b.C', g: validate(..., list[...])=None" in out
    assert "h: 'Callable[[int], Cart] | None'=None" in out
