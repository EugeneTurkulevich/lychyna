import pytest

from lychyna.codebook import Stop
from lychyna.stubgen import make_stub

MODULE = """import { Timestamp } from 'firebase/firestore';
import type {
  Person,
  Flat,
} from './types'; // people of BigCo
import './side-effect';

/** Roles; treasurer may approve up to 5000. */
export type FundRole = 'admin' | 'treasurer';
export type Shape =
  // the secret order
  | { kind: 'a'; n: number }
  | { kind: 'b' };
export type Row = {
  id: string; // internal id
  url: 'http://x.test'; // keep the slashes
};
export type Queue = {
  id: string;

  // the hidden order of states
  state: 'new' | 'done';
};
export interface Fund {
  /** limit is 5000 */
  id: string;
  roles: FundRole[]; // who
}
export enum Level { Low, High }
export enum Mode {
  Fast = 'fast',
}
export const LIMIT = 5000; // secret threshold
export const ENABLED = true;
export const NAME = 'BigCo fund';
export const RATES: Record<string, number> = {
  gold: 0.3721,
  silver: 0.25,
};
export const ORDER = ['gold', 'silver'] as const;
export const TABLE = [
  [1, 2],
  [3, 4],
];
export const share = (n: number, rate = 0.3721): number => n * rate;
export const total = async (items: Row[]): Promise<number> => {
  return items.length * 17;
};
export const carried = (e: Pick<Row, 'id'>): boolean =>
  e.id.length > 17 &&
  e.id !== 'secret';
export const odd = makeThing({ secret: 42 });
export const handler = wrap((req) => {
  return req.body.margin * 3;
});
export function fee(n: number, opts: { vip?: boolean } = {}): { ok: boolean; fee: number } {
  return { ok: true, fee: n * 0.03 };
}
export function longOne<T extends Row>(
  first: T,
  second: number = 12,
): Promise<T[]> {
  return Promise.resolve([first]);
}
export async function keepMe(a: number): Promise<number> {
  return a + 1;
}
export class Ledger extends Base implements Fund {
  private margin = 0.3721;
  post() { return this.margin; }
}
export { helper, type Hidden as Shown };
export * from './other';
export type { Person } from './types';
export default {
  name: 'bigco',
};
"""


def test_types_stay_and_values_and_bodies_go():
    out, report = make_stub(MODULE, ["keepMe"], typescript=True)
    for gone in ("5000", "BigCo", "0.3721", "0.25", "secret", "17", "margin", "0.03", "= 12", "42", "bigco",
                 "[1, 2]", "internal id", "// who", "Base", "post()", "'gold'"):
        assert gone not in out, gone
    for stays in ("import { Timestamp } from 'firebase/firestore';", "import type {\n  Person,\n  Flat,\n} from './types';",
                  "import './side-effect';", "export type FundRole = 'admin' | 'treasurer';",
                  "export type Shape =\n  | { kind: 'a'; n: number }\n  | { kind: 'b' };",
                  "export type Row = {\n  id: string;\n  url: 'http://x.test';\n};",
                  "export interface Fund {\n  id: string;\n  roles: FundRole[];\n}",
                  "export type Queue = {\n  id: string;\n  state: 'new' | 'done';\n};",
                  "export enum Level { Low, High }", "export enum Mode {\n  Fast = 'fast',\n}",
                  "export const LIMIT: any = undefined as any;", "export const ENABLED = true;",
                  "export const NAME: any = undefined as any;",
                  "export const RATES: Record<string, number> = undefined as any;",
                  "export const ORDER: any = undefined as any;", "export const TABLE: any = undefined as any;",
                  "export const share = (n: number, rate = undefined as any): number => missing();",
                  "export const total = async (items: Row[]): Promise<number> => missing();",
                  "export const carried = (e: Pick<Row, 'id'>): boolean => missing();",
                  "export const odd: any = undefined as any;",
                  "export const handler: any = (...args: any[]) => missing();",
                  "export function fee(n: number, opts: { vip?: boolean } = {}): { ok: boolean; fee: number } "
                  "{ return missing(); }",
                  "export function longOne<T extends Row>(first: T, second: number = undefined as any): Promise<T[]> "
                  "{ return missing(); }",
                  "export async function keepMe(a: number): Promise<number> {\n  return a + 1;\n}",
                  "export class Ledger { constructor(...args: any[]) { missing(); } }",
                  "export const helper: any = undefined as any;", "export type Shown = any;",
                  "export * from './other';", "export type { Person } from './types';",
                  "export default {} as any;"):
        assert stays in out, stays
    assert report["kept"] == ["keepMe"] and report["exports"] == 26


@pytest.mark.parametrize("text", [
    "export const T = {\n  a: 1,\nconst leak = 5;\n};\n",                    # column 0 before the end
    "export interface A {\n  a: 1;\nfunction leak() {}\n",
    "export type A =\n  | 'a'\nconst leak = 5;\n",
    "export function f(\n  a: number,\nconst leak = 5;\n) {\n}\n",
    "export const f = (a = LIMIT * 3) => {\n  return a;\n",                     # no closing line at all
    "export namespace N {\n  export const a = 1;\n}\n",                        # a shape it does not know
])
def test_an_unclear_end_or_an_unknown_shape_stops(text):
    with pytest.raises(Stop):
        make_stub(text, typescript=True)


def test_javascript_rules_are_as_they_were():
    with pytest.raises(Stop, match="unrecognised export"):
        make_stub("export type A = 'a';\n")


def test_block_comments_without_stars_leave_type_declarations():
    text = ("export interface Fund {\n  id: string; /* limit is 5000\n"
            "     and the margin is 37 percent\n  */ name: string;\n}\n"
            "export type Row = {\n  /*\n  the hidden rule: after 17\n  */\n  id: string;\n};\n"
            "export enum Mode {\n  /* secret\n order */ Fast = 'fast',\n}\n"
            "export type One = 'a'; /* trailing\n note */\n")
    out, _ = make_stub(text, typescript=True)
    for gone in ("5000", "37 percent", "hidden rule", "17", "secret", "order", "trailing", "note"):
        assert gone not in out, gone
    assert "export interface Fund {\n  id: string;\n name: string;\n}" in out
    assert "export type Row = {\n  id: string;\n};" in out and "export type One = 'a';" in out
    assert "export enum Mode {\n Fast = 'fast',\n}" in out
    with pytest.raises(Stop, match="a comment does not end"):
        make_stub("export interface A {\n  a: 1; /* never closed\n}\n", typescript=True)
    with pytest.raises(Stop, match="comment from a string"):
        make_stub("export interface A {\n  a: 'x /* y';\n  b: 2;\n}\n", typescript=True)


def test_a_signature_is_read_by_its_brackets_not_by_a_pattern():
    text = ("export function pick<T extends (a: number) => string>(n: number, rate = 0.3721): T {\n  return n;\n}\n"
            "export function typed(a: number): { ok: boolean } {\n  return { ok: true };\n}\n"
            "export function short(a = 5) { return a * 17; }\n"
            "export const url = 'http://x.test';// the secret host\n"
            "export type Tag = 'a//b';// hidden note\n")
    out, _ = make_stub(text, typescript=True)
    for gone in ("0.3721", "17", "secret host", "hidden note", "= 5"):
        assert gone not in out, gone
    assert "export function pick<T extends (a: number) => string>(n: number, rate = undefined as any): T " \
           "{ return missing(); }" in out
    assert "export function typed(a: number): { ok: boolean } { return missing(); }" in out
    assert "export function short(a = undefined as any) { return missing(); }" in out
    assert "export type Tag = 'a//b';" in out
    for body_on_the_first_line in ("export function f(a: number) { if (a > 17) {\n    return 0.3721;\n  }\n}\n",
                                   "export function g(a: number): number { return [1, 2].map((x) => {\n  return x;\n"
                                   "  })[0];\n}\n"):
        with pytest.raises(Stop, match="unrecognised function"):
            make_stub(body_on_the_first_line, typescript=True)


def test_defaults_after_a_type_and_text_after_the_parameters():
    out, _ = make_stub("export function f(x: Array<number>= [0.3721], y: Map<string, number> =new Map()): void {\n"
                       "}\n", typescript=True)
    assert "0.3721" not in out and "new Map" not in out
    assert "export function f(x: Array<number>= undefined as any, y: Map<string, number> = undefined as any): void" in out
    with pytest.raises(Stop):
        make_stub("export function g(re = /[)\\]]0.3721/) {\n}\n", typescript=True)
    from lychyna.stubgen import signature
    with pytest.raises(Stop, match="what follows the parameters"):
        signature("export function h(a: number) && secret(17)", "h", True)


def test_a_default_with_a_slash_outside_a_string_is_refused():
    for text in ("export function g(a = 1, re = x || /[)]0.3721/) {\n}\n",      # refused one way or another
                 "export function g(a = 1, re = x || /0.3721/) {\n}\n"):
        with pytest.raises(Stop):
            make_stub(text, typescript=True)
    out, _ = make_stub("export function h(p = '/api/v1', q = 2) {\n}\n", typescript=True)
    assert "export function h(p = undefined as any, q = undefined as any) { return missing(); }" in out


def test_escapes_in_a_default_do_not_hide_what_follows():
    for text in ("export function g(a = '\\'', re = /0.3721'/) {\n}\n", "export function g(a = '\\n', re = x / 0.3721) {\n}\n"):
        with pytest.raises(Stop):
            make_stub(text, typescript=True)
    out, _ = make_stub("export function h(a = 'it\\'s, (x', b = 0.3721) {\n}\n", typescript=True)
    assert "export function h(a = undefined as any, b = undefined as any) { return missing(); }" in out
