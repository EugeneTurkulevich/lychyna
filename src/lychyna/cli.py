import argparse
import json
import os
import sys

from . import __version__
from .codebook import Stop
from .vaultcrypt import new_key_file
from .workflow import (encrypt_vault, export, import_changes, mark_reviewed, status, suggest, suspect, verify,
                       field_values, preflight, scan_secrets, stub_mentions, visible_identifiers, write_stub)


def export_report(r, encrypted):
    """What a finished export tells the person, line by line."""
    out = []
    out.append(f"exported {r['exported']} files from {r['base'][:10]}")
    for path, why in r["withheld"].items():
        out.append(f"  not exported: {path} ({why})")
    for path, (kept, total) in r["stubs"].items():
        out.append(f"  stub instead of the file: {path} (keeps {kept} of its {total} distinct lines)")
    if r["shifted"]:
        out.append(f"  coordinates shifted in {r['shifted']} files")
    if r["shift_short"]:
        worst = sorted(r["shift_short"].items(), key=lambda item: -item[1])[:5]
        out.append(f"  warning: {sum(r['shift_short'].values())} distinct numbers with fewer than four decimal "
              f"places in {len(r['shift_short'])} shifted files are not shifted and are exported as they are; "
              f"if any is a coordinate, write it with four places. Most: "
              + ", ".join(f"{path} ({n})" for path, n in worst))
    if r["shift_unmoved"]:
        worst = sorted(r["shift_unmoved"].items(), key=lambda item: -len(item[1]))[:5]
        out.append(f"  warning: in {len(r['shift_unmoved'])} shifted files some numbers of a coordinate's shape "
              f"are not moved (a whole number, one with a leading zero, or one glued to letters): "
              + "; ".join(f"{path} lines {', '.join(map(str, lines[:5]))}{' ...' if len(lines) > 5 else ''}"
                          for path, lines in worst))
    if r["shift_guessable"]:
        out.append(f"  warning: {sum(r['shift_guessable'].values())} moved numbers in "
              f"{len(r['shift_guessable'])} files are easy to guess (next to zero, 0.5000, 0.2500, or up to 1 under a key): "
              f"whoever guesses one learns the offset, and with it every coordinate. Files: "
              + ", ".join(sorted(r["shift_guessable"])[:5]))
    if r["shift_whole_keyed"]:
        out.append(f"  warning: {sum(r['shift_whole_keyed'].values())} coordinates under shifted keys in "
              f"{len(r['shift_whole_keyed'])} files are whole numbers: they move by the whole part of the "
              f"offset, and the same whole number elsewhere in the mirror is not looked for. Files: "
              + ", ".join(sorted(r["shift_whole_keyed"])[:5]))
    for name, (count, paths) in r["capital_starts"].items():
        out.append(f"  warning: {name.capitalize()!r} begins a sentence or a line {count} times in {len(paths)} "
              f"file{'s' * (len(paths) != 1)} ({', '.join(paths[:5])}{' ...' if len(paths) > 5 else ''}) "
              f"and is left as it is: there the name cannot be told from the ordinary word; read those places")
    for name, (count, paths) in r["common_words"].items():
        out.append(f"  warning: {name!r} stands in lower case inside sentences {count} times in "
              f"{len(paths)} file{'s' * (len(paths) != 1)} (e.g. {', '.join(paths[:3])}): if it is an "
              f"ordinary word there and not the name, its stand-in shows which word was replaced, "
              f"and with it the name")
    for host, words in r["foreign_urls"].items():
        for word, paths in words.items():
            out.append(f"  warning: {word!r} is replaced inside addresses of {host} in {len(paths)} "
                  f"file{'s' * (len(paths) != 1)} ({', '.join(paths[:3])}{' ...' if len(paths) > 3 else ''}): "
                  f"if it is that service's own term there, the stand-in breaks the address and "
                  f"shows which word it stands for; narrow the entity or withhold the file")
    for path, users in r["stub_mentions"].items():
        shown = ", ".join(users[:5]) + (f" and {len(users) - 5} more" if len(users) > 5 else "")
        out.append(f"  warning: {len(users)} exported files mention the stubbed {path}: {shown}")
        out.append("    tests and callers describe what a module does; list those that reveal its logic "
              "under `with` in its [[stub]] rule")
    for path in r["stale_stubs"]:
        out.append(f"  warning: {path} has changed since its stub was written; check that the stub "
              f"still shows the same interface, then save the stub again")
    if r["uncommitted"]:
        out.append("  warning: uncommitted changes in the project were not exported")
    out.append("  warning: the secret scanner knows common formats only; review the mirror")
    if not encrypted:
        out.append("  warning: this vault is not encrypted; see `keygen` and `encrypt`")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lychyna")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="create a key file for an encrypted vault")
    keygen.add_argument("--key", required=True)
    stub = commands.add_parser("stub", help="type the stand-in of a JS/TS or Python module, or a JSON sample, for a [[stub]] rule")
    stub.add_argument("--project", required=True)
    stub.add_argument("--vault", required=True)
    stub.add_argument("--path", required=True, help="the module, relative to the project")
    stub.add_argument("--keep", action="append", default=[],
                      help="function to keep whole (a Python method as Class.method); for a .json file, a key "
                           "whose values stay; repeatable")
    stub.add_argument("--replace", action="store_true", help="overwrite an existing stand-in")
    fields = commands.add_parser("fields", help="list values of JSON keys as [[literal]] rules to paste")
    fields.add_argument("--project", required=True)
    fields.add_argument("--vault", required=True)
    fields.add_argument("--keys", required=True, action="append", help="a JSON key such as label; repeatable")
    fields.add_argument("--key", default=os.environ.get("LYCHYNA_KEY_FILE"))
    for name in ("export", "verify", "import", "suggest", "suspect", "reviewed", "status", "encrypt", "identifiers", "scan",
                 "mentions", "preflight"):
        cmd = commands.add_parser(name)
        if name not in ("verify", "status", "reviewed", "encrypt"):
            cmd.add_argument("--project", required=True)
        if name not in ("suggest", "suspect", "status", "reviewed", "encrypt", "identifiers", "scan", "mentions", "preflight"):
            cmd.add_argument("--mirror", required=True)
        cmd.add_argument("--vault", required=True)
        cmd.add_argument("--key", default=os.environ.get("LYCHYNA_KEY_FILE"), required=name == "encrypt",
                         help="key file of an encrypted vault (or LYCHYNA_KEY_FILE); keep it outside the vault")
        if name == "export":
            cmd.add_argument("--replace", action="store_true", help="abandon the previous export")
        if name in ("suggest", "suspect"):
            cmd.add_argument("--model-url", required=True,
                             help="local OpenAI-compatible server; other hosts are refused")
        if name in ("suggest", "suspect"):
            cmd.add_argument("--all", action="store_true", help="also show what was marked as reviewed")
            cmd.add_argument("--fresh", action="store_true", help="ask the model again, ignoring cached answers")
        if name == "reviewed":
            which = cmd.add_mutually_exclusive_group()
            which.add_argument("--names", action="store_const", const="names", dest="which",
                               help="mark only the last suggest list")
            which.add_argument("--lines", action="store_const", const="lines", dest="which",
                               help="mark only the last suspect list")
            which.add_argument("--both", action="store_const", const="both", dest="which",
                               help="mark both lists")
        if name == "import":
            cmd.add_argument("--accept", action="append", default=[],
                             help="fragment that only looks like a damaged pseudonym")
    a = parser.parse_args(argv)
    try:
        if a.command == "export":
            r = export(a.project, a.mirror, a.vault, a.replace, key=a.key)
            print("\n".join(export_report(r, bool(a.key))))
        elif a.command == "suggest":
            stats = {}
            lines, hidden = suggest(a.project, a.vault, a.model_url, show_all=a.all, key=a.key,
                                    fresh=a.fresh, stats=stats,
                                    progress=lambda n, total, path: print(f"[{n}/{total}] {path}", file=sys.stderr))
            print("\n".join(lines) if lines else "no new candidates")
            if hidden:
                print(f"{hidden} candidates already reviewed are hidden; --all shows them")
            print(f"the model was asked about {stats['asked']} pieces; {stats['reused']} unchanged ones "
                  f"were answered from the cache (--fresh asks again)")
            print("candidates only: add real names to [[entity]] yourself; the model misses names too")
            print("when you have judged this list, run `reviewed` to hide it next time")
        elif a.command == "suspect":
            stats = {}
            lines, hidden = suspect(a.project, a.vault, a.model_url, show_all=a.all, key=a.key,
                                    fresh=a.fresh, stats=stats,
                                    progress=lambda n, total, path: print(f"[{n}/{total}] {path}", file=sys.stderr))
            print("\n".join(lines) if lines else "the model points at no new line beyond the rule scanner's findings")
            if hidden:
                print(f"{hidden} lines already reviewed are hidden; --all shows them")
            print(f"the model was asked about {stats['asked']} pieces; {stats['reused']} unchanged ones "
                  f"were answered from the cache (--fresh asks again)")
            print("when you have looked at these lines, run `reviewed` to hide them next time")
            print("lines to look at, not findings: the model misses secrets and flags harmless lines too")
            print("a real secret does not belong in code: move it out of the repository and replace (rotate) it")
        elif a.command == "reviewed":
            r = mark_reviewed(a.vault, key=a.key, which=a.which)
            if a.which != "lines":
                print(f"marked {r['added']} candidates as reviewed, {r['total']} in total")
            if "lines_added" in r:
                print(f"marked {r['lines_added']} lines as reviewed, {r['lines_total']} in total")
        elif a.command == "identifiers":
            lines, places = visible_identifiers(a.project, a.vault, key=a.key)
            print("\n".join(lines) if lines else "nothing of these shapes stays visible")
            print("a report only: hide a value with [[literal]], withhold its file, or let it go")
            if places:
                print("\n".join(places))
                print("check the places of short literals: a chance match inside code breaks the mirror")
        elif a.command == "mentions":
            found = stub_mentions(a.project, a.vault, key=a.key)
            if not found:
                print("the policy has no [[stub]] rule")
            for stub, (rows, rings) in found.items():
                print(f"{stub}: named in {len(rows)} exported file{'s' * (len(rows) != 1)}")
                for path, lines, names, uses, own in rows:
                    took = f"; takes {', '.join(names[:8])}{' ...' if len(names) > 8 else ''} and uses them " \
                           f"{uses} time{'s' * (uses != 1)}" if names else ""
                    print(f"  {'its own test: ' if own else ''}{path}: line{'s' * (len(lines) != 1)} "
                          f"{', '.join(str(n) for n, _ in lines[:6])}"
                          f"{' ...' if len(lines) > 6 else ''}{took}")
                for caller, others in rings:
                    print(f"  through {caller}: {', '.join(others[:5])}"
                          f"{f' and {len(others) - 5} more' if len(others) > 5 else ''}")
                if rows:
                    print("  a file that feeds the module values and checks the answers tells its logic: "
                          "list such files under `with` in its [[stub]] rule; a test of a module that calls it "
                          "(the lines that start with `through`) can do the same")
        elif a.command == "preflight":
            r = preflight(a.project, a.vault, key=a.key)
            n = 0

            def section(title, lines, more=None, limit=12):
                nonlocal n
                n += 1
                print(f"{n}. {title}")
                for line in lines[:limit]:
                    print(f"   {line}")
                if len(lines) > limit:
                    print(f"   ... and {len(lines) - limit} more" + (f": `{more}` prints all" if more else ""))

            if r["stops"]:
                section("export would refuse; each line needs a rule, an allow entry or a fix in the project",
                        r["stops"], limit=20)
            if r["secrets"]:
                section("the secret scanner reports; a real secret leaves the repository and is replaced, "
                        "a false alarm goes to allow_secret", r["secrets"], "scan")
            if r["identifiers"]:
                section("values that identify and that the rules leave visible; hide each with [[literal]], "
                        "withhold its file, or let it go", r["identifiers"], "identifiers")
            if r["places"]:
                section("places where short literals will be replaced; a chance match inside code breaks the mirror",
                        r["places"], "identifiers")
            for stub, lines in r["mentions"].items():
                section(f"exported files that name the stubbed {stub}; those that feed it values and check "
                        f"the answers go under `with`", lines, "mentions")
            if r["export"]:
                lines = [line.strip() for line in export_report(r["export"], bool(a.key))]
                notes = [line.removeprefix("warning: ") for line in lines if line.startswith("warning: ")]
                if notes:
                    section("warnings the export will print", notes, limit=30)
                print(f"export would pass: {r['export']['exported']} files, "
                      f"{len(r['export']['withheld'])} not exported, {len(r['export']['stubs'])} behind a stub")
            print(f"{n} point{'s' * (n != 1)} to decide" if n else "nothing to decide")
            print("nothing was exported and the vault was not written to; what no check finds is a fact "
                  "about a hidden name told in words: read the mirror once before it leaves")
            return 1 if r["stops"] or r["secrets"] else 0
        elif a.command == "scan":
            found = scan_secrets(a.project, a.vault, key=a.key)
            print("\n".join(found) if found else "no secrets found")
            return 1 if found else 0
        elif a.command == "fields":
            fit, unfit = field_values(a.project, a.vault, a.keys, key=a.key)
            for value, n in fit:
                print(f"[[literal]]\ntext = {json.dumps(value, ensure_ascii=False)}    # {n}\n")
            print(f"# {len(fit)} values under {', '.join(a.keys)}; paste the ones that identify into policy.toml")
            print("# a literal hides this exact spelling as a whole word: other forms of the name "
                  "(inflected, translated, in a file name) stay visible")
            if unfit:
                print(f"# {len(unfit)} values cannot be literals: one character, several lines, or written "
                      f"in the file with escapes (\\\" or \\u....), where a literal would match nothing; "
                      f"withhold those files or write the escaped spelling by hand")
        elif a.command == "stub":
            r = write_stub(a.project, a.vault, a.path, a.keep, a.replace)
            if "exports" not in r:
                print(f"wrote {r['file']}: a sample of {r['lines']} lines; {r['records_cut']} records left out, "
                      f"{r['values_replaced']} values replaced by invented ones of the same shape")
                if r["kept_keys"]:
                    print(f"  values kept as they are under: {', '.join(r['kept_keys'])}")
                print(f"  {r['keys_replaced']} keys that do not look like field names were replaced too")
                print(f"  keys kept as field names, check that none is data: {', '.join(r['field_names'])}")
                if r["wide_objects"]:
                    print(f"  {r['wide_objects']} objects with more than 8 keys kept their keys: "
                          f"check that those are field names and not data")
            else:
                print(f"wrote {r['file']}: {r['lines']} lines for {r['exports']} exports, "
                      f"{len(r['kept'])} kept whole")
            if r.get("left_out"):
                print(f"  {r['left_out']} statements that are not a name of the module or of a class were left out "
                      f"(docstrings, calls, loops)")
            if r.get("literals_taken"):
                print(f"  {r['literals_taken']} literals inside decorators, base classes and annotations became ...")
            if r.get("needs"):
                print(f"  the kept functions use, and will not find: {', '.join(r['needs'])}")
                print("  keep those too if they are exported, or the kept functions fail in the mirror")
            print("read the file before you use it, then add [[stub]] with this path to the policy")
        elif a.command == "keygen":
            new_key_file(a.key)
            print(f"key written to {a.key}; without it an encrypted vault cannot be opened, keep a copy")
        elif a.command == "encrypt":
            print(f"sealed: {', '.join(encrypt_vault(a.vault, a.key)['sealed']) or 'nothing yet'}")
        elif a.command == "verify":
            print(f"clean: {verify(a.mirror, a.vault, key=a.key)['checked']} files")
        elif a.command == "status":
            r = status(a.vault, key=a.key)
            if r:
                print(f"base {r['base'][:10]}: {r['exported']} exported, {r['withheld']} not exported")
            else:
                print("nothing exported yet")
        else:
            r = import_changes(a.project, a.mirror, a.vault, a.accept, key=a.key)
            if r["branch"]:
                print(f"branch {r['branch']}: {len(r['changed'])} changed, {len(r['deleted'])} deleted")
                print("review the diff, then merge it yourself")
            else:
                print("no changes")
    except Stop as e:
        print(f"STOP: {a.command} refused", file=sys.stderr)
        for p in e.problems:
            print(f"  {p}", file=sys.stderr)
        return 1
    return 0
