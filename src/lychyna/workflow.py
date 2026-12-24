"""export / verify / import over a real git project R, a mirror M and a vault."""
import base64
import fnmatch
import hashlib
import json
import hmac
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import tomllib
from decimal import Decimal
from pathlib import Path

from .brief import ground, hidden_by, reading_id, requirement_id, requirements
from .codebook import LETTER, SHORT, WORD, Codebook, Entity, Literal, Stop, assign, assign_literals, check_literal, norm
from . import locate as locating
from .scan import grouped, identifiers, leaks
from .secretscan import secret_problems, fingerprint
from .suggest import MAX_KINDS, http_transport, propose, request_id, system_prompt
from .shift import (DECIMAL, ambiguous, guessable, keyed_whole, lookalikes, moved_spans, moved_values, new_offset, numbers, shift_text,
                    short_numbers, stuck, twin_count, under_keys, unmoved, whole_numbers, whole_tokens)
from .stubgen import make_cjs_stub, make_py_stub, make_sample, make_stub
from .suspect import REQUEST_ID, suspect_lines
from .vaultcrypt import key_id, read_key, seal, unseal

# Files that are secrets as a whole; secretscan looks inside the exported ones.
DEFAULT_WITHHOLD = [".env", ".env.*", "*.pem", "*.key", "*.p12", "id_rsa*", "id_ed25519*"]
def identity(name):
    return {f"GIT_{role}_{field}": value for role in ("AUTHOR", "COMMITTER")
            for field, value in (("NAME", name), ("EMAIL", f"{name}@localhost"))}


IDENTITY = identity("lychyna")
# The mirror's history is read by the agent, and verify does not look inside .git:
# the tool's own name must not appear there, it may itself be a hidden name.
MIRROR_IDENTITY = identity("export")


def git(repo, *args, data=None, env=None):
    done = subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True,
                          env={**os.environ, **(env or {})})
    if done.returncode:
        raise Stop(f"git {args[0]}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def as_text(data):
    """UTF-8 text without newline translation, or None for anything else."""
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


# Everything the tool itself writes into the vault. policy.toml is written by a
# person, by hand, and stays readable.
STATE = ("map.json", "manifest.json", "audit.jsonl", "suggested.json", "reviewed.json",
         "suspected.json", "reviewed-lines.json", "suspect-cache.json", "suggest-cache.json", "stubs.json",
         "shift.json", "fingerprint.key", "brief.json", "locate-cache.json")
MARK = "vault.sealed"  # names the key an encrypted vault was sealed with


class Vault:
    def __init__(self, path, need_entities=True, key=None, read_only=False):
        self.path = Path(path).resolve()
        self.read_only = read_only  # opening the vault and asking for its fingerprint key leave no file behind
        policy = self.path / "policy.toml"
        if not policy.is_file():
            raise Stop(f"no policy: {policy}")
        self.key = self._unlock(key)
        raw = tomllib.loads(policy.read_text("utf-8"))
        unknown = set(raw) - {"entity", "literal", "allow", "allow_secret", "withhold", "stub", "shift", "settled", "document_read"}
        if unknown:
            raise Stop(f"policy: unknown keys {sorted(unknown)}")
        # A person's answer to a requirement of the document of rules that no rule can show
        # to be met: `how` says in words what was done about it. See open_requirements.
        # A person's word that the requirements `brief` printed were compared with the document.
        self.document_read = raw.get("document_read")
        if self.document_read is not None and not isinstance(self.document_read, str):
            raise Stop("policy: document_read is the id that brief prints, in quotation marks")
        self.settled = {}
        for row in raw.get("settled", []):
            if set(row) != {"id", "how"} or not all(isinstance(row[k], str) and row[k].strip() for k in row):
                raise Stop(f"policy: settled needs id, of a requirement, and how, what was done about it; got {row}")
            self.settled[row["id"]] = row["how"]
        self.allow = raw.get("allow", [])
        self.allow_secret = raw.get("allow_secret", [])
        self.withhold = DEFAULT_WITHHOLD + raw.get("withhold", [])
        # Data files whose coordinates move by the vault's secret offset.
        # `keys` names JSON keys whose numbers move whatever their precision ("lat": 50.45).
        self.shift_files, self.shift_rules = [], []
        for row in raw.get("shift", []):
            files, keys = row.get("files"), row.get("keys", [])
            if set(row) - {"files", "keys"} or not isinstance(files, list) or not files \
                    or not all(isinstance(g, str) and g for g in files):
                raise Stop(f"policy: a shift needs files, a list of file patterns; got {row}")
            if not isinstance(keys, list) or not all(isinstance(k, str) and re.fullmatch(r"[\w.-]+", k) for k in keys):
                raise Stop(f"policy: keys of a shift is a list of JSON key names; got {row}")
            self.shift_files += files
            self.shift_rules += [[g, keys] for g in files]
        # Class 3: the file's logic stays home, the mirror gets a stand-in a human wrote.
        # `with` names files that go with it and stay home too: its tests, copies of its logic.
        self.stubs, self.stub_with = {}, {}
        for row in raw.get("stub", []):
            path, related = row.get("path"), row.get("with", [])
            if set(row) - {"path", "with"} or not isinstance(path, str) or path.startswith("/") \
                    or ".." in path.split("/") or not isinstance(related, list) \
                    or not all(isinstance(g, str) and g for g in related):
                raise Stop(f"policy: a stub needs path, relative to the project, and may have with, "
                           f"a list of file patterns; got {row}")
            if self.is_withheld(path):
                raise Stop(f"policy: {path} is both withheld and a stub")
            self.stub_with[path] = related
            stand_in = self.path / "stubs" / path
            text = as_text(stand_in.read_bytes()) if stand_in.is_file() and not stand_in.is_symlink() else None
            if text is None:
                raise Stop(f"policy: stub {path} needs its stand-in as UTF-8 text in {stand_in}")
            self.stubs[path] = text
        rows = self._load("map.json")
        if rows is None and self.read("manifest.json") is not None:
            # Never read a lost map as "nothing exported": new pseudonyms would be
            # invented and the active mirror could not be imported.
            raise Stop("vault is incomplete: there is an export but no map")
        names = [r for r in rows or [] if r.get("kind", "name") == "name"]  # old maps have no kind
        known = {tuple(e["words"]): tuple(e["pseudo"]) for e in names}
        stand_ins = {r["text"]: r["pseudo"] for r in rows or [] if r.get("kind") == "literal"}
        self.literals = []
        for row in raw.get("literal", []):
            extra = set(row) - {"text", "inside", "pseudo"}
            if extra or not isinstance(row.get("text"), str):
                raise Stop(f"policy: a literal needs text, and may have inside and pseudo; got {sorted(row)}")
            self.literals.append(Literal(row["text"], bool(row.get("inside", False)),
                                         stand_ins.get(row["text"], row.get("pseudo", ""))))
        self.entities = []
        for e in raw.get("entity", []):
            words, mode = tuple(e["words"]), e.get("mode", "name")
            if mode not in ("name", "word", "capital"):
                raise Stop(f"policy: unknown mode {mode!r}")
            if mode == "capital" and (len(words) != 1 or e.get("spellings")):
                raise Stop(f"policy: mode capital is for a name of one word without spellings; got {list(words)}")
            self.entities.append(Entity(words, mode, known.get(words, tuple(e.get("pseudo", ()))),
                                        tuple(e.get("spellings", ()))))
        if not self.entities and not self.literals and need_entities:
            raise Stop("policy: no entities, nothing would be hidden")

    def _unlock(self, key_file):
        """The key if this vault is, or now becomes, encrypted; None for a plain one.

        Fail closed: a vault is either wholly plain or wholly sealed with one key.
        """
        mark = self.path / MARK
        plain = [n for n in STATE if (self.path / n).exists()]
        sealed = [n for n in STATE if (self.path / f"{n}.enc").exists()]
        if key_file is None:
            if mark.exists() or sealed:
                raise Stop("this vault is encrypted: pass --key")
            return None
        if Path(key_file).resolve().is_relative_to(self.path):
            raise Stop("the key file must be kept outside the vault")
        key = read_key(key_file)
        if mark.exists():
            if mark.read_text("ascii").strip() != key_id(key):
                raise Stop("wrong key for this vault")
            if plain:
                raise Stop(f"encrypted vault holds unencrypted files {plain}: refusing to guess which are right")
        elif plain:
            raise Stop("this vault is not encrypted yet: run `encrypt` first")
        elif sealed:
            raise Stop("vault has encrypted files but no key mark: refusing")
        elif not self.read_only:
            self._replace(MARK, key_id(key).encode())
        return key

    def _replace(self, filename, data):
        """Whole-file write through a temporary file: a torn map would strand the mirror."""
        temp = self.path / f".{filename}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(temp, self.path / filename)

    def read(self, name):
        """Text of a state file, or None if it does not exist."""
        file = self.path / (f"{name}.enc" if self.key else name)
        if not file.exists():
            return None
        data = file.read_bytes()
        return (unseal(self.key, name, data) if self.key else data).decode("utf-8")

    def write(self, name, text):
        data = text.encode("utf-8")
        if self.key:
            self._replace(f"{name}.enc", seal(self.key, name, data))
        else:
            self._replace(name, data)

    def _load(self, name, default=None):
        text = self.read(name)
        return default if text is None else json.loads(text)

    def secret_key(self):
        """Per-vault key for secret fingerprints; they mean nothing outside this vault.

        A read-only vault that has none yet gets a throwaway key: its fingerprints fit this run only.
        """
        text = self.read("fingerprint.key")
        if text is None:
            text = secrets.token_hex(32)
            if not self.read_only:
                self.write("fingerprint.key", text)
        return bytes.fromhex(text.strip())

    def secrets(self, files, shown=None):
        return secret_problems(files, self.secret_key(), self.allow_secret, shown)

    def manifest(self):
        return self._load("manifest.json")

    def save(self, entities, literals, manifest):
        rows = [{"words": e.words, "mode": e.mode, "pseudo": e.pseudo, "spellings": e.spellings}
                for e in entities]
        rows += [{"kind": "literal", "text": lit.text, "inside": lit.inside, "pseudo": lit.pseudo}
                 for lit in literals]
        for name, value in (("map.json", rows), ("manifest.json", manifest)):
            self.write(name, json.dumps(value, ensure_ascii=False, indent=1))

    def _append_audit(self, line):
        """One record per line; sealed line by line, so that appending never rewrites the log."""
        name = "audit.jsonl"
        if self.key:
            line = base64.b64encode(seal(self.key, name, line.encode("utf-8"))).decode("ascii")
        fd = os.open(self.path / (f"{name}.enc" if self.key else name),
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(line + "\n")

    def audit(self, event, **details):
        row = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **details}
        self._append_audit(json.dumps(row, ensure_ascii=False))

    def audit_rows(self):
        name = "audit.jsonl"
        file = self.path / (f"{name}.enc" if self.key else name)
        lines = file.read_text("utf-8").splitlines() if file.exists() else []
        if self.key:
            lines = [unseal(self.key, name, base64.b64decode(line)).decode("utf-8") for line in lines]
        return [json.loads(line) for line in lines]

    def codebook(self):
        """The codebook of the last export; policy entries added since are ignored."""
        rows = self._load("map.json")
        if not rows:
            raise Stop("nothing exported yet")
        return Codebook(
            [Entity(tuple(r["words"]), r["mode"], tuple(r["pseudo"]), tuple(r.get("spellings", ())))
             for r in rows if r.get("kind", "name") == "name"],
            [Literal(r["text"], r["inside"], r["pseudo"]) for r in rows if r.get("kind") == "literal"])

    def is_withheld(self, path):
        return any(fnmatch.fnmatch(part, g) for part in path.split("/") for g in self.withhold) \
            or any(fnmatch.fnmatch(path, g) for g in self.withhold) or self.withheld_with(path) is not None

    def shifted(self, path):
        return any(fnmatch.fnmatch(path, g) for g in self.shift_files)

    def shift_keys(self, path, rules=None):
        """JSON keys whose short numbers move in this file. `rules` are those of an export."""
        rules = self.shift_rules if rules is None else [r if isinstance(r, list) else [r, []] for r in rules]
        return sorted({k for g, keys in rules if fnmatch.fnmatch(path, g) for k in keys})

    def offset(self, create=False, fits=None):
        """The secret offset of this vault. It is made once: a new one would move every
        coordinate of an active mirror somewhere else. `fits(offset)` lets the first export
        pass over an offset that some number of the data cannot take and give back."""
        saved = self._load("shift.json")
        if saved is None:
            if not create:
                raise Stop("vault has no coordinate offset, yet a shifted file is being read back")
            saved = {"offset": new_offset()}
            for _ in range(200):
                if fits is None or fits(saved["offset"]):
                    break
                saved = {"offset": new_offset()}
            self.write("shift.json", json.dumps(saved))
        return saved["offset"]

    def withheld_with(self, path):
        """The stubbed file this one stays home with, or None. A stub is never its own companion."""
        if path in getattr(self, "stubs", {}):
            return None
        for owner, patterns in getattr(self, "stub_with", {}).items():
            if any(fnmatch.fnmatch(path, g) for g in patterns):
                return owner
        return None


def encrypt_vault(vault_path, key_file):
    """Seal an existing plain vault in place. Safe to run again after an interruption."""
    path = Path(vault_path).resolve()
    if not (path / "policy.toml").is_file():
        raise Stop(f"no policy: {path / 'policy.toml'}")
    if (path / MARK).exists():
        raise Stop("this vault is already encrypted")
    if Path(key_file).resolve().is_relative_to(path):
        raise Stop("the key file must be kept outside the vault")
    key, done = read_key(key_file), []
    vault = Vault.__new__(Vault)  # only the sealing helpers are needed, not the policy
    vault.path, vault.key = path, key
    for name in STATE:
        plain = path / name
        if not plain.exists():
            continue
        text = plain.read_text("utf-8")
        if name == "audit.jsonl":
            for line in text.splitlines():
                vault._append_audit(line)
        else:
            vault.write(name, text)
            if vault.read(name) != text:
                raise Stop(f"{name}: the sealed copy does not read back; nothing was removed")
        plain.unlink()
        done.append(name)
    vault._replace(MARK, key_id(key).encode())
    return {"sealed": done}


def check_layout(project, mirror, vault, key=None):
    places = {"project": Path(project).resolve(), "mirror": Path(mirror).resolve(),
              "vault": Path(vault).resolve()}
    for a, pa in places.items():
        for b, pb in places.items():
            if a != b and pa.is_relative_to(pb):
                raise Stop(f"{a} must be outside {b}")
    for name, place in places.items() if key else ():
        if Path(key).resolve().is_relative_to(place):
            raise Stop(f"the key file must be kept outside the {name}")


def read_blobs(repo, commit):
    """{path: (mode, bytes or None)} for every entry of the commit; None = not a plain file."""
    entries = []
    for row in git(repo, "ls-tree", "-r", "-z", commit).split(b"\0")[:-1]:
        meta, path = row.split(b"\t", 1)
        mode, _, oid = meta.decode().split()
        entries.append((path.decode("utf-8"), mode, oid))
    plain = [e for e in entries if e[1] in ("100644", "100755")]
    out = git(repo, "cat-file", "--batch", data="".join(f"{e[2]}\n" for e in plain).encode())
    result, pos = {path: (mode, None) for path, mode, _ in entries}, 0
    for path, mode, _ in plain:
        end = out.index(b"\n", pos)
        size = int(out[pos:end].split()[2])
        result[path] = (mode, out[end + 1:end + 1 + size])
        pos = end + 1 + size + 1
    return result


def export(project, mirror, vault_path, replace=False, key=None):
    check_layout(project, mirror, vault_path, key)
    vault, mirror = Vault(vault_path, key=key), Path(mirror)
    if mirror.exists() and any(mirror.iterdir()):
        raise Stop(f"mirror is not empty: {mirror}")
    if vault.manifest() and not replace:
        raise Stop("this vault already has an active export; pass --replace to abandon it")
    # The document of rules, once read, is a list of things to answer: like a leak, each
    # stays a refusal until a rule or a person's own word closes it.
    unanswered = open_requirements(vault)
    if unanswered:
        raise Stop(unanswered)

    base = git(project, "rev-parse", "HEAD").decode().strip()
    originals, withheld, hidden = {}, {}, {}
    blobs = read_blobs(project, base)
    missing = sorted(set(vault.stubs) - {p for p, (_, data) in blobs.items() if data is not None})
    if missing:
        # A stub that matches nothing is a typo, and a typo here exports the real file.
        raise Stop([f"{path}: policy has a stub for it, but it is not a file of this commit" for path in missing])
    idle = [f"{owner}: its stub rule lists {pattern!r} under with, but no file of this commit matches it"
            for owner, patterns in vault.stub_with.items() for pattern in patterns
            if not any(fnmatch.fnmatch(p, pattern) for p in blobs if p != owner)]
    idle += [f"shift rule {pattern!r} matches no file of this commit; the files it meant would be exported "
             f"with their real coordinates" for pattern in vault.shift_files
             if not any(fnmatch.fnmatch(p, pattern) for p in blobs)]
    if idle:
        # Like the stub path itself: a pattern that matches nothing leaves the file it meant in the mirror.
        raise Stop(idle)
    for path, (mode, data) in blobs.items():
        text = None if data is None else as_text(data)
        if vault.withheld_with(path):
            withheld[path] = f"withheld with the stub of {vault.withheld_with(path)}"
        elif vault.is_withheld(path):
            withheld[path] = "withheld by policy"
        elif path in vault.stubs:
            originals[path], hidden[path] = (mode, vault.stubs[path]), text or ""
        elif data is None:
            withheld[path] = "symlink or submodule"
        elif text is None:
            withheld[path] = "binary or not UTF-8"
        else:
            originals[path] = (mode, text)

    # What stays home is still text of the project: a pseudonym must be new to it as well.
    corpus = "\n".join([*originals, *withheld, *(t for _, t in originals.values()), *hidden.values()])
    entities = assign(vault.entities, corpus)
    keys = [key for e in entities for key in ("".join(e.words), "".join(e.pseudo))]
    literals = assign_literals(vault.literals, corpus, keys)
    book = Codebook(entities, literals)

    def moved(text, back=False, keys=()):
        """The shift, with hidden literals left in place: they get their stand-in from the
        codebook, which is stronger than an offset one known point gives away."""
        spans = [(start, start + len(lit)) for start, lit in book.literal_hits(text)]
        return shift_text(text, offset, back, spans, keys)

    files, manifest, seen, problems, kept = {}, {}, {}, [], {}
    # A hidden name that is also an ordinary word of the project's prose ("neighbours" in an app
    # called Neighbours): its stand-in then sits in plain sentences, where the reader sees what
    # word belongs there and reads the name back. Counted where the word stands in lower case
    # between other lower-case words.
    lower = "a-zа-яіїєґё"
    common = {}
    for entity in entities:
        name = "".join(entity.words)
        if len(name) < 4 or not name.isalpha() or entity.mode == "capital":
            continue                              # in capital mode the lower-case word is not replaced
        prose = re.compile(rf"(?<=[{lower}][ ,]){re.escape(name.lower())}(?=[ ,][{lower}])")
        places = [(path, len(prose.findall(text))) for path, (_, text) in originals.items()]
        places = [(path, n) for path, n in places if n]
        if sum(n for _, n in places) >= 3:
            common[name] = (sum(n for _, n in places), sorted(path for path, _ in places))
    # A capital-mode name that begins a sentence or a line is left as it is: there the name and
    # the ordinary word look the same. Each such place is for a person to read.
    starts = {}
    for entity in entities:
        if entity.mode == "capital":
            word = re.compile(rf"(?<!{LETTER}){re.escape(entity.words[0].capitalize())}(?!{LETTER})")
            taken = re.compile(Codebook._bounded(entity.words[0].capitalize(), "capital"))
            places = [(path, len(word.findall(text)) - len(taken.findall(text))) for path, (_, text) in originals.items()]
            places = [(path, n) for path, n in places if n > 0]
            if places:
                starts[entity.words[0]] = (sum(n for _, n in places), sorted(path for path, _ in places))
    # A name replaced inside the address of somebody else's service: the host is public and so
    # is the shape of its addresses, so whoever knows the service reads the real word back from
    # the place the stand-in takes (.../rest/services/X/Sovapi/0 can only be MapServer), and
    # the address no longer works. Only a person can tell a public term from the project's name.
    foreign = {}
    # Exported files that name a stubbed module: its tests and callers describe what it does,
    # often down to thresholds, so hiding the file alone hides the code but not the logic.
    mentions = {}
    for path in hidden:
        pattern = mention_pattern(path)
        found = sorted(p for p, (_, text) in originals.items() if p not in hidden and pattern.search(text))
        if found:
            mentions[path] = found
    for path, real in hidden.items():
        lines = {line.strip() for line in real.splitlines() if line.strip()}
        kept[path] = (len(lines & {line.strip() for line in vault.stubs[path].splitlines()}), len(lines))
        if lines and kept[path][0] == len(lines):
            problems.append(f"{path}: the stand-in keeps every line of the file, so it hides nothing")
    moving = {path for path in originals if path not in hidden and vault.shifted(path)}
    def spans(text):
        return [(start, start + len(lit)) for start, lit in book.literal_hits(text)]

    def survives(text, o, keys):
        """A new offset is passed over if a number it makes cannot come back: it is whole, has
        four digits, or spells a stand-in of the codebook, which would be read as a hidden value."""
        back = book.unmask(book.mask(shift_text(text, o, False, spans(text), keys)))
        return shift_text(back, o, True, spans(back), keys) == text

    offset = vault.offset(create=True, fits=lambda o: all(
        survives(originals[p][1], o, vault.shift_keys(p)) for p in moving)) if moving else None
    for p in sorted(moving):
        unclear = ambiguous(originals[p][1])
        if unclear:
            problems.append(f"{p}: on line{'s' * (len(unclear) > 1)} {', '.join(map(str, unclear[:5]))} a number "
                            f"follows a percent sign and three digits, which reads as a number or as an escape "
                            f"and a number; the shift cannot tell: withhold the file or leave it out of the rule")
        lines = stuck(originals[p][1], offset, spans(originals[p][1]), vault.shift_keys(p))
        if lines:
            problems.append(f"{p}: this vault's offset cannot move the number on line{'s' * (len(lines) > 1)} "
                            f"{', '.join(map(str, lines[:5]))} and bring it back (the moved value is whole or "
                            f"has four digits); withhold the file or leave it out of the shift rule")
    # The same coordinate in a file that is not shifted stays as it is, next to its moved twin.
    # A hidden literal is not moved, so it has no twin: its stand-in is the same in every file.
    real_numbers = set()
    for p in moving:
        text = originals[p][1]
        real_numbers |= moved_values(text, spans(text), vault.shift_keys(p))
    # Numbers with one to three places in a shifted file are exported as they are. Most are
    # ratings and distances, but a coordinate written that short (50.45) is among them, and
    # only a person can tell: a warning with a count, since refusing would stop on every 4.5.
    left_short = {path: len(short_numbers(originals[path][1], vault.shift_keys(path))) for path in sorted(moving)
                  if short_numbers(originals[path][1], vault.shift_keys(path))}
    # A coordinate that is shifted in one file and real in another gives the offset away, and
    # with it every other coordinate. A stand-in is exported text too, so it is compared as well.
    # So does a copy cut or rounded to three places, a copy in a file's name, and a copy the
    # shift does not take inside a shifted file itself (glued to letters in an id, say).
    twins, table = {}, lookalikes(real_numbers)
    for path, (_, text) in originals.items():
        if real_numbers:
            taken = moved_spans(text, spans(text), vault.shift_keys(path)) if path in moving else ()
            same = twin_count(text, table, taken) + twin_count(path, table)
            if same:
                twins[path] = same
    # Numbers the shift does not move, and moved ones whose real value is easy to guess.
    left_alone = {path: unmoved(originals[path][1]) for path in sorted(moving) if unmoved(originals[path][1])}
    round_ones = {path: len(guessable(originals[path][1], vault.shift_keys(path))) for path in sorted(moving)
                  if guessable(originals[path][1], vault.shift_keys(path))}
    # A whole number under a key moves by the whole part of the offset, and a copy of it
    # elsewhere is a bare 50 that no check can tell from a count: said, not searched for.
    whole_keyed = {path: len(keyed_whole(originals[path][1], spans(originals[path][1]), vault.shift_keys(path)))
                   for path in sorted(moving)}
    whole_keyed = {path: n for path, n in whole_keyed.items() if n}
    for path, same in twins.items():
        if path in moving:
            problems.append(f"{path}: holds {same} coordinates in a form the shift does not move (in its name, "
                            f"glued to letters, or cut to three places) beside their moved twins, which gives "
                            f"the offset away: write them as plain numbers with four places, or withhold the file")
        else:
            problems.append(f"{path}: holds {same} coordinates that are shifted in other files; beside their "
                            f"moved twins they give the offset away: shift this file too, or withhold it")
    for path, (mode, text) in originals.items():
        # Shift first, names after: a literal's stand-in is then never shifted. Shifted after
        # masking, the same stand-in would differ between a shifted and a plain file by exactly
        # the offset.
        keys = vault.shift_keys(path)
        mpath, masked = book.mask(path), book.mask(moved(text, keys=keys) if path in moving else text)
        back = book.unmask(masked)
        if path in moving:
            back = moved(back, back=True, keys=keys)
        if back != text or book.unmask(mpath) != path:
            problems.append(f"{path}: does not survive the round trip")
        if seen.setdefault(mpath.casefold(), path) != path:
            problems.append(f"{path}: masked path collides with {seen[mpath.casefold()]}")
        for m in URL.finditer(text):
            host, rest = m.group(1), m.group(2) or ""
            if LOCAL_HOST.fullmatch(host) or book.mask(host) != host:
                continue
            for hit in book._mask.finditer(rest):
                foreign.setdefault(host.lower(), {}).setdefault(hit.group(), set()).add(path)
        files[mpath] = masked
        manifest[mpath] = {"real": path, "mode": mode, "sha256": sha(masked.encode())}
        if path in hidden:
            manifest[mpath]["stub"] = True
        if path in moving:
            manifest[mpath]["shift"] = True
            if keys:
                manifest[mpath]["keys"] = keys
    # Export talks to the human, who knows the files by their real names.
    real = {mpath: entry["real"] for mpath, entry in manifest.items()}
    problems += leaks(book, files, vault.allow, real) + vault.secrets(files, real)
    if problems:
        raise Stop(problems)

    mirror.mkdir(parents=True, exist_ok=True)
    for mpath, masked in files.items():
        target = mirror / mpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(masked.encode())
        target.chmod(0o755 if manifest[mpath]["mode"] == "100755" else 0o644)
    env = {**MIRROR_IDENTITY, "GIT_CONFIG_GLOBAL": os.devnull}
    git(mirror, "init", "-q", "-b", "main", env=env)
    git(mirror, "add", "-A", "-f", env=env)
    git(mirror, "commit", "-q", "--allow-empty", "-m", "Initial state", env=env)
    vault.save(entities, literals, {"base": base, "files": manifest, "withheld": withheld,
                                    "shift_rules": vault.shift_rules})
    # The interface may have moved on since the stand-in was written. Nothing leaks by that,
    # but the agent would write against signatures that no longer exist, so it is a warning.
    seen_stubs, stale = vault._load("stubs.json", {}), []
    for path, real in hidden.items():
        now = {"stub": sha(vault.stubs[path].encode()), "file": sha(real.encode())}
        was = seen_stubs.get(path)
        if was and was["stub"] == now["stub"] and was["file"] != now["file"]:
            stale.append(path)        # keep the old pair: the warning repeats until the stand-in is touched
        else:
            seen_stubs[path] = now
    if hidden or seen_stubs:
        vault.write("stubs.json", json.dumps({p: v for p, v in seen_stubs.items() if p in hidden}))
    vault.audit("export", base=base, files={p: m["sha256"] for p, m in manifest.items()})
    return {"base": base, "exported": len(files), "withheld": withheld, "stubs": kept, "stale_stubs": stale, "stub_mentions": mentions,
            "shifted": len(moving), "shift_short": left_short, "shift_unmoved": left_alone,
            "shift_guessable": round_ones, "shift_whole_keyed": whole_keyed, "common_words": common, "capital_starts": starts,
            "foreign_urls": {host: {word: sorted(paths) for word, paths in sorted(words.items())}
                             for host, words in sorted(foreign.items())},
            "uncommitted": bool(git(project, "status", "--porcelain").strip())}


def field_values(project, vault_path, keys, key=None):
    """Values of the named JSON keys in the files that would be exported, as [[literal]] rules.

    For data whose names identify it (the label of every point of a route): a coordinate
    shift hides nothing while the name of the place stands beside it. Local and read-only;
    the list is for a person to read and paste into the policy.
    Returns (values that can be literals, most frequent first, with counts; values that cannot).
    """
    vault = Vault(vault_path, need_entities=False, key=key, read_only=True)
    have = {lit.text for lit in vault.literals}
    counts, unfit = {}, set()

    def walk(node, text):
        if isinstance(node, dict):
            for name, value in node.items():
                if name in keys and isinstance(value, str) and value.strip():
                    # A literal is searched for in the file as it is written. A value the file
                    # spells with escapes (\" or \u00e9) would get a rule that matches nothing.
                    if value in text:
                        counts[value] = counts.get(value, 0) + 1
                    else:
                        unfit.add(value)
                walk(value, text)
        elif isinstance(node, list):
            for value in node:
                walk(value, text)

    for path, (_, data) in read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip()).items():
        text = None if data is None or vault.is_withheld(path) or not path.endswith(".json") else as_text(data)
        if text is not None:
            try:
                walk(json.loads(text), text)
            except ValueError:
                continue
    fit = []
    for value, n in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        if value in have:
            continue
        try:
            check_literal(value)
            fit.append((value, n))
        except Stop:
            unfit.add(value)
    return fit, sorted(unfit)


# The address of a service: its host, and everything after it up to a space, quote or bracket.
URL = re.compile(r"""https?://(?:[^\s/@"'`<>]*@)?([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::\d+)?([/?#][^\s"'`<>)\]}]*)?""")
LOCAL_HOST = re.compile(r"localhost|[\d.]+|.*\.(?:local|localhost|internal|test|example|invalid)|example\.(?:com|org|net)", re.I)


def visible_identifiers(project, vault_path, key=None):
    """Coordinates, phones, e-mails, addresses and ids that the current rules would not hide.

    Local and read-only: nothing is saved, no model is asked, export is not affected.
    """
    vault = Vault(vault_path, need_entities=False, key=key, read_only=True)
    files = {}
    for path, (_, data) in read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip()).items():
        text = None if data is None or vault.is_withheld(path) else as_text(data)
        if text is not None:
            files[path] = text
    corpus = "\n".join([*files, *files.values()])
    entities = assign(vault.entities, corpus)
    keys = [k for e in entities for k in ("".join(e.words), "".join(e.pseudo))]
    book = Codebook(entities, assign_literals(vault.literals, corpus, keys))
    # Where each literal will be replaced. A short one also matches by chance inside code
    # (a digit and a letter inside a regex character class), and only a look at the places shows that.
    places = [(f"literal {text!r} will be replaced", path, f"line {body.count(chr(10), 0, offset) + 1}")
              for path, body in files.items() for offset, text in book.literal_hits(body)]
    def visible(value):
        """An e-mail whose domain is masked still names its owner: hidden means every part is gone."""
        masked = book.mask(value)
        if masked == value:
            return True
        # Fails towards reporting: any run of two or more letters or digits that survives
        # counts, except the top-level domain of an e-mail.
        runs = re.findall(r"[^\W_]{2,}", value)
        if "@" in value:
            runs = runs[:-1]
        left = set(re.findall(r"[^\W_]{2,}", masked))
        return "partly" if any(run in left for run in runs) else False

    return identifiers(files, visible), grouped(places)


def mention_pattern(path):
    """How another file names this module: its file name without the extension, as a word
    that ends an import path or stands alone."""
    name = path.rsplit("/", 1)[-1]
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return re.compile(rf"(?<![\w-]){re.escape(stem)}(?:\.\w+)?(?=['\"`\s)]|$)", re.M)


def names_this(stub, path, line):
    """False when the line names another module of the same name: a relative import that leads
    to a different folder, or a longer path whose folders are not this module's."""
    stem = stub.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    target = stub.rsplit(".", 1)[0].split("/")
    specs = re.findall(rf"""['"`]([^'"`\s]*?{re.escape(stem)})(?:\.\w+)?['"`]""", line)
    if not specs:
        return True                       # not a quoted path (a dotted import, prose): cannot tell
    for spec in specs:
        parts = spec.split("/")
        if parts[0] in (".", ".."):
            here = path.split("/")[:-1]
            for part in parts:
                if part == "..":
                    here = here[:-1]
                elif part != ".":
                    here.append(part)
            if here == target:
                return True
        else:
            tail = parts[1:] if parts[0].startswith(("@", "~")) or len(parts) > 1 and parts[0] == "src" else parts
            if not tail or target[-len(tail):] == tail:
                return True
    return False


def stub_mentions(project, vault_path, key=None):
    """For each stubbed module, the exported files that name it, and what they take from it.

    The export warning says which files; this says where, so that a person can decide in a
    minute which of them tell the module's logic and belong under `with`. A test that imports
    the module and feeds it values is the usual case. Local and read-only.
    Returns {stub path: (rows, rings, addresses)}: a row is (file, [(line number, line)], names
    taken from the module, how often they are used, whether the file is the module's own test by
    its name); a ring is (calling file, files that name that caller); an address is (string,
    [(file, [line numbers])]), see addresses_of.
    """
    vault = Vault(vault_path, need_entities=False, key=key, read_only=True)
    files = {}
    for path, (_, data) in read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip()).items():
        text = None if data is None or vault.is_withheld(path) or path in vault.stubs else as_text(data)
        if text is not None:
            files[path] = text
    found = {}
    for stub in sorted(vault.stubs):
        pattern, rows = mention_pattern(stub), []
        stem = stub.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        for path, text in sorted(files.items()):
            source = text.splitlines()
            lines = [(n, line.strip()) for n, line in enumerate(source, 1)
                     if pattern.search(line) and names_this(stub, path, line)]
            if not lines:
                continue
            taken, spaces = set(), set()
            for n, line in lines:
                if not re.search(r"\b(?:from|import|require)\b", line):
                    continue                  # the name in a string or in prose takes nothing
                # `import {` may stand lines above `} from './mod'`: the statement is read whole.
                start = n - 1
                while start > 0 and "import" not in source[start] and n - start < 60:
                    start -= 1
                whole = " ".join(source[start:n])
                for part in (re.findall(r"from\s+[\w.]+\s+import\s+\(?([\w, ]+)", whole)
                             + re.findall(r"import\s*(?:type\s*)?\{([^}]*)\}", whole)
                             + re.findall(r"import\s+([\w$]+)\s*(?:,|\s+from\b)", whole)):
                    taken |= {w.split(" as ")[-1].replace("type ", "").strip() for w in part.split(",") if w.strip()}
                spaces |= set(re.findall(r"import\s+\*\s+as\s+([\w$]+)", whole))
            names = sorted(n for n in taken if re.fullmatch(r"[A-Za-z_$][\w$]*", n))
            # How often those names are then used: a file that calls them on every line is a test of the module.
            uses = sum(len(re.findall(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", text)) for n in names) \
                + sum(len(re.findall(rf"(?<![\w$.]){re.escape(n)}\.", text)) for n in spaces)
            # A file named after the module (mod.test.ts, test_mod.py) is its own test whatever it imports.
            own = bool(re.fullmatch(rf"(?:test_)?{re.escape(stem)}(?:[._-](?:test|spec))?\.\w+(?:\.\w+)?",
                                    path.rsplit("/", 1)[-1])) and bool(re.search(r"test|spec", path))
            rows.append((path, lines, names + sorted(f"{n}.*" for n in spaces), uses, own))
        # The second ring: files that name a module which takes names from the stub. A test of
        # such a caller shows the stubbed module's behaviour without ever naming it.
        direct, rings = {row[0] for row in rows}, []
        for path, _, names, _, _ in rows:
            if names:
                through = mention_pattern(path)
                rings.append((path, sorted(p for p, text in files.items()
                                           if p not in direct and through.search(text))))
        found[stub] = (sorted(rows, key=lambda row: (not row[4], -row[3])), [ring for ring in rings if ring[1]],
                       addresses_of(rows, files))
    return found


def addresses_of(rows, files):
    """Where else a stubbed module is reached by an address and not by its name.

    A page is given a route where it is mounted (`<Route path="reports/basis" element={<Basis />}>`),
    and the buttons that open it name the route, not the module. So a string with a slash
    that stands on a line using a name taken from the module is taken for its address, and
    every other line of the exported files that holds it is listed.
    Returns [(address, [(file, [line numbers])])].
    """
    found = {}
    for path, _, names, _, _ in rows:
        used = [n for n in names if not n.endswith(".*")]
        if not used:
            continue
        uses = re.compile("|".join(rf"(?<![\w$.]){re.escape(n)}(?![\w$])" for n in used))
        for n, line in enumerate(files[path].split("\n"), 1):
            if not uses.search(line) or re.search(r"\b(?:from|import|require)\b", line):
                continue
            for address in re.findall(r"""["'`]/?([\w.:-]+(?:/[\w.:-]+)+)/?["'`]""", line):
                # The path of a file of the project is another module's name, not this one's address.
                if address not in files and address.lstrip("./") not in files:
                    found.setdefault(address, (path, n))
    result = []
    for address, origin in found.items():
        pattern = re.compile(rf"(?<![\w/.-])/?{re.escape(address)}(?![\w/-])")
        places = [(path, [n for n, line in enumerate(text.split("\n"), 1)
                          if pattern.search(line) and (path, n) != origin])
                  for path, text in sorted(files.items())]
        result.append((address, [(path, lines) for path, lines in places if lines]))
    return [row for row in result if row[1]]


def scan_secrets(project, vault_path, key=None):
    """What the rule scanner reports in the files `identifiers` reads, one line per finding.

    Local and read-only: nothing is exported, and the vault is not written to, not even the
    key mark or the fingerprint key that a new vault gets from other commands.
    """
    vault = Vault(vault_path, need_entities=False, key=key, read_only=True)
    files = {}
    for path, (_, data) in read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip()).items():
        text = None if data is None or vault.is_withheld(path) else as_text(data)
        if text is not None:
            files[path] = text
    found = vault.secrets(files)
    if found and vault.read("fingerprint.key") is None:
        # The fingerprints above were made with a key that is gone when this run ends.
        found.append("this vault has no fingerprint key yet, so these fingerprints will not match later: "
                     "take the ones `export` prints for allow_secret")
    return found


def preflight(project, vault_path, key=None):
    """Everything a person should read before the first export, gathered in one pass.

    The export itself is rehearsed on a copy of the vault and into a mirror that is thrown
    away with it, so it says what the real one would say and leaves nothing behind: the vault
    is not written to. Returns {"stops", "secrets", "identifiers", "places", "mentions",
    "export"}; "export" is None when the rehearsal was refused.
    """
    check_layout(project, Path(vault_path).parent / ".lychyna-preflight-mirror", vault_path, key)
    try:
        secrets_found = scan_secrets(project, vault_path, key=key)
        lines, places = visible_identifiers(project, vault_path, key=key)
        named = stub_mentions(project, vault_path, key=key)
    except Stop as e:
        # The policy itself cannot be read as it stands: that is the whole report.
        return {"stops": e.problems, "secrets": [], "identifiers": [], "places": [], "mentions": {}, "export": None}
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "vault"
        shutil.copytree(vault_path, copy)
        try:
            result, stops = export(project, Path(tmp) / "mirror", copy, replace=True, key=key), []
        except Stop as e:
            result, stops = None, e.problems
    # The scanner's findings have their own point in the report.
    stops = [line for line in stops if line not in secrets_found]
    mentions = {}
    for stub, (rows, rings, addresses) in named.items():
        mentions[stub] = [f"{'its own test: ' if own else ''}{path}"
                          + (f" (uses {len(names)} of its names {uses} time{'s' * (uses != 1)})" if names else "")
                          for path, _, names, uses, own in rows]
        mentions[stub] += [f"through {caller}: {', '.join(others[:3])}{' ...' if len(others) > 3 else ''}"
                           for caller, others in rings]
        mentions[stub] += [f"by its address {address!r}: {', '.join(p for p, _ in places[:5])}"
                           f"{' ...' if len(places) > 5 else ''}" for address, places in addresses]
        if not mentions[stub]:
            del mentions[stub]
    return {"stops": stops, "secrets": secrets_found, "identifiers": lines, "places": places,
            "mentions": mentions, "export": result}


def requirement_state(vault):
    """Every requirement `brief` kept, with whether it is answered.

    Returns (rows, stale): rows are (id, requirement, state, note). A requirement that gives
    names is answered by rules: state "rules" once the policy leaves nothing of any of them.
    Anything else cannot be checked by a program and is answered by a person, with [[settled]]
    in the policy: state "settled", note is their words. Otherwise the state is "open".
    stale are the ids of [[settled]] that fit no requirement, of a document as it was before.
    """
    known = [(e.words, e.mode) for e in vault.entities]
    literals = [(lit.text, lit.inside) for lit in vault.literals]
    rows, seen = [], set()
    for row in (vault._load("brief.json") or {}).get("requirements", []):
        rid = requirement_id(row["kind"], row["quote"])
        seen.add(rid)
        visible = [name for name in row["names"] if hidden_by(name, known, literals) != "all"]
        if rid in vault.settled:
            rows.append((rid, row, "settled", vault.settled[rid]))
        elif row["kind"] == "name" and row["names"] and not visible:
            rows.append((rid, row, "rules", ""))
        else:
            rows.append((rid, row, "open", ", ".join(visible)))
    return rows, sorted(set(vault.settled) - seen)


def reading(vault):
    """(id of the saved reading of the document, whether the policy confirms it), or None without one."""
    saved = vault._load("brief.json")
    if saved is None:
        return None
    rid = reading_id(saved.get("document", ""), saved.get("requirements", []))
    return rid, vault.document_read == rid


def open_requirements(vault):
    """Lines for a refusal: the requirements of the document that nothing answers yet."""
    lines = []
    read = reading(vault)
    if read and not read[1]:
        # The list below is what a model took from the document. It misses requirements and
        # names as it misses anything else, and only a person can say that it did not.
        lines.append(f"the document of rules was read by a model and nobody has confirmed the reading: compare "
                     f"the requirements with the document (`brief` prints the sentences that gave none), then "
                     f"write document_read = \"{read[0]}\" at the top of the policy")
    for rid, row, state, note in requirement_state(vault)[0]:
        if state == "open":
            what = f"no rule hides {note}" if note else "no answer"
            lines.append(f"requirement {rid} of the document of rules ({row['kind']}, line {row['line']}): "
                         f"{what}: {row['quote']}")
    if lines:
        lines.append("a name is answered by its rule; anything else by [[settled]] with id and how in the "
                     "policy, once you have done what it asks; `requirements` lists them all")
    return lines


def locate(project, vault_path, url, call=None, progress=None, key=None, fresh=False, stats=None):
    """Files that, by a local model, hold what a requirement of the document describes.

    For the open requirements that leaving files at home may answer: the workings of a
    part, what must not be shown at all, a kind of thing a file may be about. Reads what
    export would read; a file behind a stub is read as it really is. Never touches the
    policy: it returns, per requirement, (id, requirement, [(path, what the policy already
    does with it, pieces of the file that hold it, pieces of the file)]), the files most
    of which hold the requirement first; the list is None for a requirement that was not
    asked about because one request holds no more.
    Answers are cached per piece, as for `suspect`; `fresh` ignores the cache.
    """
    vault = Vault(vault_path, need_entities=False, key=key)
    if vault._load("brief.json") is None:
        raise Stop("no requirements: run brief on the document of rules first")
    waiting = [(rid, row) for rid, row, state, _ in requirement_state(vault)[0]
               if state == "open" and row["kind"] in locating.KINDS]
    # One request holds so many rules. The rest are returned as not asked, with None for
    # their files: answered requirements leave the list, and the next run reaches them.
    rows, later = waiting[:locating.MAX_RULES], waiting[locating.MAX_RULES:]
    if not rows:
        return []
    files = {}
    for path, (_, data) in read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip()).items():
        text = None if data is None or vault.is_withheld(path) else as_text(data)
        if text is not None:
            files[path] = text
    # The model is given the sentence, not the quote: a quote may have lost what it speaks of.
    # Two requirements from one sentence are one question, and get the same files.
    asked = [" ".join((row.get("sentence") or row["quote"]).split()) for _, row in rows]
    rules = list(dict.fromkeys(asked))
    memo = AnswerCache(vault, "locate-cache.json", locating.request_id(locating.system_prompt(rules)), int, fresh)
    by_rule, pieces = locating.locate(files, rules, call or http_transport(url), progress, memo)
    found = {i: by_rule.get(rules.index(text), {}) for i, text in enumerate(asked)}
    memo.close()
    if stats is not None:
        stats.update(asked=memo.asked, reused=memo.hits, files=len(files))
    return [(rid, row, [(path, "already behind a stub" if path in vault.stubs else "", held, pieces[path])
                        for path, held in sorted(found.get(i, {}).items(),
                                                 key=lambda item: (-item[1] / pieces[item[0]], -item[1], item[0]))])
            for i, (rid, row) in enumerate(rows)] + [(rid, row, None) for rid, row in later]


def list_requirements(vault_path, key=None):
    """The saved requirements and their state, without the model. Changes nothing."""
    vault = Vault(vault_path, need_entities=False, key=key, read_only=True)
    if vault._load("brief.json") is None:
        raise Stop("no requirements: run brief on the document of rules first")
    rows, stale = requirement_state(vault)
    rid, confirmed = reading(vault)
    return {"rows": rows, "stale": stale, "reading": rid, "confirmed": confirmed}


def brief(project, vault_path, document, url, call=None, key=None):
    """A document of rules in plain words, split by a local model into requirements.

    Never touches the policy. Every requirement carries the place of the document that
    states it; the lines that gave no requirement are returned too, for a human to read:
    the model misses requirements as it misses names. A name the document gives is looked
    up in the files export would read. The vault keeps the requirements, so that later
    steps can use them without asking the model again.
    """
    vault = Vault(vault_path, need_entities=False, key=key)
    source = Path(document).resolve()
    text = as_text(source.read_bytes()) if source.is_file() else None
    if text is None:
        raise Stop(f"brief: {document} is not a UTF-8 text file; save the document as plain text or Markdown")
    files = {}
    for path, (_, data) in read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip()).items():
        body = None if data is None or vault.is_withheld(path) else as_text(data)
        if body is not None:
            files[path] = body
    found, uncovered, unused = requirements(text, call or http_transport(url))
    known = [(e.words, e.mode) for e in vault.entities]
    literals = [(lit.text, lit.inside) for lit in vault.literals]
    names = {}
    for row in found:
        for name in row["names"]:
            names.setdefault(name, ground(name, files, known, literals))
    # The document says what is hidden: in the mirror it would tell the agent where to look.
    root = Path(project).resolve()
    inside = str(source.relative_to(root)) if source.is_relative_to(root) else None
    exported = inside if inside in files else None
    vault.write("brief.json", json.dumps({"document": sha(text.encode("utf-8")), "requirements": found},
                                         ensure_ascii=False, indent=1))
    vault.audit("brief", requirements=len(found), uncovered=len(uncovered))
    state, stale = requirement_state(vault)
    rid, confirmed = reading(vault)
    return {"requirements": found, "names": names, "uncovered": uncovered, "unused": unused,
            "lines": text.count("\n") + 1, "exported": exported, "reading": rid, "confirmed": confirmed,
            "state": {rid: (how, note) for rid, _, how, note in state}, "stale": stale}


def suggest(project, vault_path, url, call=None, progress=None, show_all=False, key=None, fresh=False, stats=None):
    """Names the dictionary may be missing, as report lines for a human.

    Never touches the policy. It only remembers, in the vault, what it showed, so
    that `reviewed` can later hide those candidates without asking the model again.
    Returns (lines, number of candidates hidden as already reviewed).

    If `brief` has read a document of rules, the kinds of things it asks to hide are
    added to the request: the model then also lists their instances in the files.
    """
    vault = Vault(vault_path, need_entities=False, key=key)  # a new project starts with none
    files = {}
    for path, (_, data) in read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip()).items():
        text = None if data is None or vault.is_withheld(path) else as_text(data)
        if text is not None:
            files[path] = text
    # Cached before the dictionary filter: a name that later becomes an entity is hidden by
    # the filter, not by a stale answer.
    # What the document of rules asks to hide without listing it (`brief`) is looked for too.
    kinds = list(dict.fromkeys(
        " ".join((row.get("sentence") or row["quote"]).split())
        for row in (vault._load("brief.json") or {}).get("requirements", [])
        if row.get("kind") == "kind" and isinstance(row.get("quote"), str)))
    system = system_prompt(kinds)
    if stats is not None:
        stats["omitted"] = kinds[MAX_KINDS:]
    memo = AnswerCache(vault, "suggest-cache.json", request_id(system), str, fresh)
    found = propose(files, call or http_transport(url), [(e.words, e.mode) for e in vault.entities], progress,
                    memo=memo, system=system)
    memo.close()
    if stats is not None:
        stats.update(asked=memo.asked, reused=memo.hits, kinds=len(kinds))
    seen = set() if show_all else set(vault._load("reviewed.json", []))
    hidden = [c for c in found if c.casefold() in seen]
    shown = {c: paths for c, paths in found.items() if c.casefold() not in seen}
    vault.write("suggested.json", json.dumps(sorted(shown), ensure_ascii=False, indent=1))
    lines = grouped([(repr(c), path, "suggested") for c, paths in shown.items() for path in paths])
    return lines, len(hidden)


class AnswerCache:
    """The model's answers for pieces of text it has already seen, kept in the vault.

    A key is a keyed hash of the request, the model and the piece. For `suspect` the value
    is a list of line offsets, and neither says anything about the text without the vault's
    key. For `suggest` the value is the list of candidate names, which is as private as the
    list `suggest` already keeps for `reviewed`; an encrypted vault seals both. Only what
    the current run used survives it, so the cache follows the project instead of growing.
    """
    EVERY = 50

    def __init__(self, vault, name, request, item, fresh=False):
        self.vault, self.NAME, self.request, self.secret = vault, name, request, vault.secret_key()
        old = {} if fresh else vault._load(name, {})
        self.old = {k: v for k, v in old.items()
                    if isinstance(v, list) and all(isinstance(n, item) and not isinstance(n, bool) for n in v)}
        self.used, self.hits, self.asked = {}, 0, 0

    def _key(self, model, piece):
        return hmac.new(self.secret, f"{self.request}\0{model}\0{piece}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def get(self, model, piece):
        key = self._key(model, piece)
        if key in self.old:
            self.used[key] = self.old[key]
            self.hits += 1
            return self.old[key]
        return None

    def put(self, model, piece, offsets):
        self.used[self._key(model, piece)] = offsets
        self.asked += 1
        if self.asked % self.EVERY == 0:   # a long run that is interrupted keeps what it has paid for
            self.vault.write(self.NAME, json.dumps({**self.old, **self.used}))

    def close(self):
        self.vault.write(self.NAME, json.dumps(self.used))


def suspect(project, vault_path, url, call=None, progress=None, show_all=False, key=None, fresh=False, stats=None):
    """Lines that a local model takes for a secret and the rule scanner does not report.

    Report lines for a human, one per file, with line numbers only: the output of this
    tool can end up in front of the agent, so no value and no line text is printed.
    Reads what export would read. Like `suggest`, it only remembers in the vault what it
    showed, so that `reviewed` can hide those lines next time.
    Returns (lines, number of flagged lines hidden as already reviewed).

    A line is remembered by a keyed fingerprint of its text, not by its number: it stays
    hidden when the file shifts or the line moves, and comes back when its text changes.

    Answers are cached per piece of text, so a second run asks the model only about what
    changed; `fresh` ignores the cache. `stats`, if given, receives pieces asked and reused.
    """
    vault = Vault(vault_path, need_entities=False, key=key)
    files = {}
    for path, (_, data) in read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip()).items():
        text = None if data is None or vault.is_withheld(path) else as_text(data)
        if text is not None:
            files[path] = text
    memo = AnswerCache(vault, "suspect-cache.json", REQUEST_ID, int, fresh)
    found = suspect_lines(files, call or http_transport(url), progress, memo)
    memo.close()
    if stats is not None:
        stats.update(asked=memo.asked, reused=memo.hits)
    secret, seen = vault.secret_key(), set() if show_all else set(vault._load("reviewed-lines.json", []))
    report, shown, hidden = [], set(), 0
    for path, numbers in sorted(found.items()):
        text, fresh = files[path].split("\n"), []
        for n in numbers:
            mark = fingerprint(secret, text[n - 1].strip())
            if mark in seen:
                hidden += 1
            else:
                fresh.append(n)
                shown.add(mark)
        if fresh:
            report.append(f"{path}: line{'s' if len(fresh) > 1 else ''} {', '.join(map(str, fresh))}")
    vault.write("suspected.json", json.dumps(sorted(shown)))
    return report, hidden


def write_stub(project, vault_path, path, keep=(), replace=False):
    """Types the stand-in of a committed JS/TS module, or JSON data file, into <vault>/stubs/<path>.

    Reads the committed file, never the working tree, like export. Touches neither the
    policy nor the vault's state: the [[stub]] rule is still written by a person, after
    reading the result. Returns the report of make_stub plus the file that was written.
    """
    vault_path = Path(vault_path).resolve()
    if not (vault_path / "policy.toml").is_file():
        raise Stop(f"no policy: {vault_path / 'policy.toml'}")
    if path.startswith("/") or ".." in path.split("/"):
        raise Stop("stub: the path is relative to the project")
    blobs = read_blobs(project, git(project, "rev-parse", "HEAD").decode().strip())
    text = as_text(blobs[path][1]) if path in blobs and blobs[path][1] is not None else None
    if text is None:
        raise Stop(f"stub: {path} is not a text file of this commit")
    # A JSON file is data: its stand-in is a sample. Anything else is taken for a module.
    if path.endswith(".json"):
        # Invented strings are random letters, and now and then they spell a name from the
        # dictionary; export would then stop on a leak that is not one. Such a sample is thrown
        # away and made again. The policy is read as plain text: no key is needed for that.
        policy = tomllib.loads((vault_path / "policy.toml").read_text("utf-8"))
        names = {"".join(e.get("words", [])).casefold() for e in policy.get("entity", [])} - {""}
        for _ in range(50):
            stand_in, report = make_sample(text, keep)
            flat = re.sub(r"[\W_]+", "", stand_in.casefold())
            if not any(name in flat for name in names):
                break
        else:
            raise Stop("stub: every sample made happened to spell a name from the policy; run it again")
    elif path.endswith((".py", ".pyi")):
        stand_in, report = make_py_stub(text, keep)
    elif path.endswith((".js", ".cjs")) and not re.search(r"^export ", text, re.M) \
            and re.search(r"^(?:module\.exports|exports\.[\w$]+)\s*=", text, re.M):
        stand_in, report = make_cjs_stub(text, keep)
    else:
        stand_in, report = make_stub(text, keep, typescript=path.endswith((".ts", ".tsx", ".mts", ".cts")))
    target = vault_path / "stubs" / path
    if target.exists() and not replace:
        raise Stop(f"stub: {target} already exists; pass --replace to overwrite it")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(stand_in, "utf-8")
    return {**report, "file": str(target), "lines": stand_in.count("\n")}


def mark_reviewed(vault_path, key=None, which=None):
    """The candidates of the last `suggest` are judged: do not show them again.

    A candidate that became an entity needs no entry here, the dictionary hides it;
    marking it anyway is harmless. Matching ignores letter case, like `allow`.
    """
    vault = Vault(vault_path, need_entities=False, key=key)
    last, last_lines = vault._load("suggested.json"), vault._load("suspected.json")
    if last is None and last_lines is None:
        raise Stop("no result to mark: run suggest first, or suspect")
    if which not in (None, "names", "lines", "both"):
        raise Stop(f"reviewed: unknown choice {which!r}")
    if which is None and last and last_lines:
        # One judgement must not silently cover a list nobody has looked at.
        raise Stop(f"two lists are waiting: {len(last)} names from suggest and {len(last_lines)} lines from "
                   f"suspect; pass --names, --lines or --both")
    if which == "names":
        last_lines = None
    elif which == "lines":
        last = None
    if last is None and last_lines is None:
        raise Stop(f"no {which} to mark: run {'suggest' if which == 'names' else 'suspect'} first")
    seen = set(vault._load("reviewed.json", []))
    fresh = {c.casefold() for c in last or []} - seen
    result = {"added": len(fresh), "total": len(seen | fresh)}
    if last is not None:
        vault.write("reviewed.json", json.dumps(sorted(seen | fresh), ensure_ascii=False, indent=1))
        vault.write("suggested.json", "[]")
    if last_lines is not None:
        # The lines of the last `suspect`, by fingerprint: the same judgement, kept apart from names.
        seen_lines = set(vault._load("reviewed-lines.json", []))
        fresh_lines = set(last_lines) - seen_lines
        vault.write("reviewed-lines.json", json.dumps(sorted(seen_lines | fresh_lines)))
        vault.write("suspected.json", "[]")
        result.update(lines_added=len(fresh_lines), lines_total=len(seen_lines | fresh_lines))
    vault.audit("reviewed", added=len(fresh), lines_added=result.get("lines_added", 0))
    return result


def list_mirror(mirror):
    """Non-ignored files in the mirror.

    The mirror's own .git is agent-writable, and its config can run commands, so
    it is never used: a throwaway git dir only applies the .gitignore rules.
    """
    with tempfile.TemporaryDirectory() as tmp:
        env = {"GIT_CONFIG_GLOBAL": os.devnull}
        git(tmp, "init", "-q", env=env)
        out = git(mirror, f"--git-dir={tmp}/.git", f"--work-tree={Path(mirror).resolve()}",
                  "ls-files", "-o", "--exclude-standard", "-z", env=env)
    return [p.decode("utf-8") for p in out.split(b"\0")[:-1]]


def read_mirror_file(mirror, path):
    """Bytes, or None if absent. Refuses anything reached through a symlink."""
    root = Path(mirror).resolve()
    target = root / path
    if not os.path.lexists(target):
        return None
    if target.resolve() != target or not target.is_file():
        raise Stop(f"{path}: not a plain file inside the mirror")
    return target.read_bytes()


def verify(mirror, vault_path, key=None):
    vault = Vault(vault_path, key=key)
    files, problems = {}, []
    root = Path(mirror).resolve()
    # Everything on disk, ignored files included: the agent can read those too.
    def unreadable(error):
        problems.append(f"{Path(error.filename).relative_to(root).as_posix()}: cannot be read, so it cannot be checked")

    for folder, dirs, names in os.walk(root, onerror=unreadable):
        # A link to a folder is not walked into, and what the agent reads through it would go unchecked.
        problems += [f"{(Path(folder) / d).relative_to(root).as_posix()}: not a plain directory inside the mirror"
                     for d in dirs if (Path(folder) / d).is_symlink()]
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in names:
            path = (Path(folder) / name).relative_to(root).as_posix()
            try:
                text = as_text(read_mirror_file(root, path))
            except Stop as e:
                problems += e.problems
                continue
            if text is None:
                problems.append(f"{path}: binary, cannot be checked")
            else:
                files[path] = text
    problems += leaks(vault.codebook(), files, vault.allow) + vault.secrets(files)
    if problems:
        raise Stop(problems)
    return {"checked": len(files)}


def status(vault_path, key=None):
    """Summary of the active export, or None if there is none. Changes nothing."""
    manifest = Vault(vault_path, need_entities=False, key=key, read_only=True).manifest()  # a new project starts with none
    if not manifest:
        return None
    return {"base": manifest["base"], "exported": len(manifest["files"]),
            "withheld": len(manifest["withheld"])}


def import_changes(project, mirror, vault_path, accept=(), key=None):
    check_layout(project, mirror, vault_path, key)
    vault = Vault(vault_path, key=key)
    manifest, book = vault.manifest(), vault.codebook()
    base, known = manifest["base"], manifest["files"]
    base_files = read_blobs(project, base)
    accept = {norm(a) for a in accept}
    changes, deleted, problems = {}, [], []  # problems use mirror names: they may reach the agent

    # Short words the real project already has, in any letter case: only a word that is
    # new to the project can be an abbreviation the agent made up.
    familiar = None

    offset, moved = None, None

    def moved_text(text, back=False, keys=()):
        """The shift as export applied it: hidden literals are left to the codebook."""
        nonlocal offset
        offset = offset or vault.offset()
        spans = [(start, start + len(lit)) for start, lit in book.literal_hits(text)]
        return shift_text(text, offset, back, spans, keys)

    def moved_numbers():
        """Coordinates as the mirror shows them in shifted files."""
        nonlocal moved, offset
        if moved is None:
            moved = set()
            for entry in known.values():
                if entry.get("shift"):
                    offset = offset or vault.offset()
                    real = base_files[entry["real"]][1].decode("utf-8")
                    keys = entry.get("keys", ())
                    shown = moved_text(real, keys=keys)
                    # Before the names are masked: the places are the same, and a stand-in is not a number.
                    moved |= moved_values(shown, [(a, a + len(lit)) for a, lit in book.literal_hits(shown)], keys)
        return moved

    moved_whole = None

    def moved_whole_numbers():
        """Whole numbers the mirror shows under shifted keys: a copy of one elsewhere stays moved."""
        nonlocal moved_whole
        if moved_whole is None:
            moved_whole = set()
            for entry in known.values():
                if entry.get("shift") and entry.get("keys"):
                    shown = moved_text(base_files[entry["real"]][1].decode("utf-8"), keys=entry["keys"])
                    moved_whole |= keyed_whole(shown, [(a, a + len(lit)) for a, lit in book.literal_hits(shown)],
                                               entry["keys"])
        return moved_whole

    plain = None

    def plain_numbers():
        """Numbers of a coordinate's shape that the mirror shows in files that are not shifted."""
        nonlocal plain
        if plain is None:
            plain = set()
            for entry in known.values():
                data = base_files[entry["real"]][1]
                if not entry.get("shift") and not entry.get("stub") and data is not None and as_text(data) is not None:
                    plain |= numbers(book.mask(as_text(data)))
        return plain

    def new_to_project(word):
        nonlocal familiar
        if familiar is None:
            familiar = set()
            for _, data in base_files.values():
                text = as_text(data) if data else None
                if text:
                    familiar.update(m.group().casefold() for m in WORD.finditer(text) if len(m.group()) in SHORT)
        return word.casefold() not in familiar

    for mpath in sorted({*known, *list_mirror(mirror)}):
        old = known.get(mpath)
        try:
            data = read_mirror_file(mirror, mpath)
        except Stop as e:
            problems += e.problems
            continue
        mode = None if data is None else "100755" if (Path(mirror) / mpath).stat().st_mode & 0o100 else "100644"
        if old and old.get("stub"):
            # The real file never left, so nothing written here can be merged into it; and a
            # deleted stub must not delete the file it stood for.
            if (old["sha256"], old["mode"]) != (data and sha(data), mode):
                problems.append(f"{mpath}: stands in for logic that was not exported and is read-only; "
                                f"put it back as it was exported")
            continue
        if data is None:
            deleted.append(old["real"])
            continue
        if old and (old["sha256"], old["mode"]) == (sha(data), mode):
            continue
        text = as_text(data)
        if text is None:
            problems.append(f"{mpath}: binary or not UTF-8, cannot be restored")
            continue
        path = book.unmask(mpath)
        # A file that was shifted comes back through the same offset, and so does a new file
        # the agent put where the policy shifts: it wrote its numbers in the mirror's space.
        # The rules are those of the export: the policy may have changed since.
        rules = manifest.get("shift_rules", vault.shift_rules)
        shifting = bool(old.get("shift")) if old else any(
            fnmatch.fnmatch(path, r[0] if isinstance(r, list) else r) for r in rules)
        keys = (old.get("keys", []) if old else vault.shift_keys(path, rules)) if shifting else []
        restored = book.unmask(text)
        if shifting:
            restored = moved_text(restored, back=True, keys=keys)
        again = book.mask(moved_text(restored, keys=keys) if shifting else restored)
        if book.mask(path) != mpath or again != text:
            problems.append(f"{mpath}: restored text does not mask back to what the agent wrote")
        if not old and (path in base_files or vault.is_withheld(path)):
            problems.append(f"{mpath}: would overwrite a file that was not exported")

        # In mirror text a key may stand under its masked name.
        mkeys = sorted(set(keys) | {book.mask(k) for k in keys})
        before, had_short, had_whole = set(), set(), set()
        if old:
            masked = base_files[old["real"]][1].decode("utf-8")
            masked = book.mask(moved_text(masked, keys=keys) if old.get("shift") else masked)
            if sha(masked.encode()) != old["sha256"]:
                raise Stop(f"{mpath}: vault does not match this project")
            before = set(masked.splitlines())
            had_short = short_numbers(masked, mkeys) | whole_numbers(masked)
            had_whole = whole_tokens(masked, mkeys)
            # A number under a key goes back by an offset cut to the places it has now. The same
            # value written with other places (54.6200 saved again as 54.62) would come back as
            # another place, so the agent's tool must not change how it is spelled.
            was = under_keys(masked, mkeys)
            for token in sorted(under_keys(text, mkeys) - was):
                if any(Decimal(token) == Decimal(t) for t in was) and norm(token) not in accept:
                    problems.append(f"{mpath}: {token} is a coordinate of this file written with a different "
                                    f"number of decimal places; it would come back as another place: write it "
                                    f"as it was, or pass --accept {token}")
        fresh = [(n, l) for n, l in enumerate(text.splitlines(), 1) if l not in before]
        for n, line in fresh + ([] if old else [("path", mpath)]):
            for fragment, pseudo in book.near_misses(line):
                if fragment not in accept:
                    problems.append(f"{mpath}:{n}: {fragment!r} looks like a damaged {pseudo!r}")
            for word, pseudo in book.abbreviations(line):
                if norm(word) not in accept and new_to_project(word):
                    problems.append(f"{mpath}:{n}: {word!r} looks like an abbreviation of {pseudo!r}; it would stay "
                                    f"as it is beside the restored name: rename it, or pass --accept {word}")
            # A number the agent wrote may equal a stand-in by chance, and would then be
            # restored to the real value without any other check noticing.
            # A moved coordinate copied into a file that is not shifted would stay moved after
            # import: a wrong place, silently.
            # In a shifted file a number with one to three places is not moved back. If the agent
            # wrote a coordinate that short, or a tool dropped its trailing zeros, it would stay
            # in the mirror's space; a rating of 4.5 looks the same, so a person decides.
            # A short number the file already had is not the agent's and is left alone.
            if shifting and n != "path":
                for token in sorted((short_numbers(line, mkeys) | whole_numbers(line)) - had_short):
                    if norm(token) not in accept:
                        problems.append(f"{mpath}:{n}: {token} has fewer than four decimal places or is whole, and "
                                        f"will not be moved back with the coordinates of this file; write a "
                                        f"coordinate with four or more places, or pass --accept {token} if it "
                                        f"is not one")
                # A file new to a shifted folder may be an old plain file moved there: its numbers
                # were never shifted, and moving them back would spoil them.
                if not old:
                    for token in sorted(numbers(line) & plain_numbers()):
                        if norm(token) not in accept:
                            problems.append(f"{mpath}:{n}: {token} stands unshifted in a file that is not "
                                            f"shifted, and here it would be moved back as a coordinate; pass "
                                            f"--accept {token} if it is one")
            if n != "path" and moved_whole_numbers():
                for token in sorted(t for t in whole_tokens(line, mkeys) - had_whole
                                    if abs(int(t)) in moved_whole_numbers()):
                    if norm(token) not in accept:
                        problems.append(f"{mpath}:{n}: {token} equals a whole coordinate as the mirror shows it; "
                                        f"if it was copied from one it would stay shifted: pass --accept {token} "
                                        f"if it is another number")
            if not shifting:
                # By value: a tool may drop a trailing zero or the sign may be an operator.
                for token in sorted({t for t in DECIMAL.findall(line) if Decimal(t) in moved_numbers()}):
                    if norm(token) not in accept:
                        problems.append(f"{mpath}:{n}: {token} is a shifted coordinate from a data file and "
                                        f"would stay shifted here; pass --accept {token} if that is meant")
            for stand_in in book.literal_stand_ins(line):
                if norm(stand_in) not in accept:
                    problems.append(f"{mpath}:{n}: {stand_in!r} stands for a hidden value and will be "
                                    f"restored to it; pass --accept {stand_in} if the agent meant that")
        changes[path] = (mode, restored.encode())

    final = [*(set(base_files) - set(deleted) - set(changes)), *changes]
    folded = {}
    for path in final:
        if folded.setdefault(path.casefold(), path) != path and path in changes:
            problems.append(f"{book.mask(path)}: collides with another file, ignoring case")
    # A new file where the project has a folder, or a folder where it has a file, would take
    # the other out of the tree without a word: git keeps one of the two.
    final = {p.casefold() for p in ({*base_files} - {*deleted}) | {*changes}}
    folders = {p[:i] for p in final for i, c in enumerate(p) if c == "/"}
    for path in changes:
        folded = path.casefold()
        if folded in folders or any(folded[:i] in final for i, c in enumerate(folded) if c == "/"):
            problems.append(f"{book.mask(path)}: a file and a folder of the project would share this name")
    if problems:
        raise Stop(problems)
    if not changes and not deleted:
        return {"branch": None, "changed": [], "deleted": []}

    # Built with a private index: R's working tree, index and current branch stay untouched.
    with tempfile.TemporaryDirectory() as tmp:
        env = {**IDENTITY, "GIT_INDEX_FILE": f"{tmp}/index"}
        git(project, "read-tree", base, env=env)
        rows = [f"0 {'0' * 40}\t{p}\0" for p in deleted]
        for path, (mode, data) in changes.items():
            oid = git(project, "hash-object", "-w", "--stdin", "--no-filters", data=data).decode().strip()
            rows.append(f"{mode} {oid}\t{path}\0")
        git(project, "update-index", "-z", "--index-info", data="".join(rows).encode(), env=env)
        tree = git(project, "write-tree", env=env).decode().strip()
        # Whatever the checks above missed: nothing leaves the tree that import did not mean to remove.
        gone = [p for p in git(project, "diff-tree", "-r", "-z", "--no-renames", "--diff-filter=D", "--name-only",
                               base, tree).decode().split("\0") if p and p not in deleted]
        if gone:
            raise Stop(f"import would remove {len(gone)} files it was not asked to remove; nothing was created")
        commit = git(project, "commit-tree", tree, "-p", base, "-m",
                     "chore: import agent changes", env=env).decode().strip()
    branch = f"lychyna/import-{commit[:10]}"
    git(project, "update-ref", f"refs/heads/{branch}", commit)
    vault.audit("import", base=base, commit=commit, changed=sorted(changes), deleted=deleted)
    return {"branch": branch, "changed": sorted(changes), "deleted": deleted}
