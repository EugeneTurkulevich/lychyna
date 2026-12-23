"""Reversible lexeme substitution: forms, pseudonym generation, mask/unmask."""
import re
import secrets
from dataclasses import dataclass

LETTER = r"[^\W\d_]"
UPPER = "A-ZА-ЯІЇЄҐ"
LOWER = "a-zа-яіїєґ"
SEPARATORS = ("", "_", "-", " ", ".")
ALPHABETS = {
    "latin": ("bdfgklmnprstvz", "aeiou"),
    "cyrillic": ("бвгдзклмнпрст", "аеиоу"),
}


class Stop(Exception):
    """Fail-closed: the operation was refused, nothing was handed over."""

    def __init__(self, problems):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("\n".join(self.problems))


@dataclass(frozen=True)
class Entity:
    words: tuple
    # "name": replaced anywhere; "word": only on identifier-word boundaries; "capital": for a
    # name that is also an ordinary word, only where it is written as a name (see CAPITAL_BEFORE).
    mode: str
    pseudo: tuple = ()
    spellings: tuple = ()  # irregular letter case, e.g. "GTurbo" for ("gturbo",)


# Where a capitalised word is a name and not the first word of a sentence: right after an
# opening quote, bracket or tag («Садиби», (Садиби, <b>Садиби), or after a word, a number or , ; : – and one space (у застосунку
# Садиби). At the start of a line or after a full stop it may be the ordinary word, and is left.
CAPITAL_BEFORE = r"""(?:(?<=[«"'“„‘`(\[>])|(?<=[\w,;:–—\-)] ))"""


def norm(text):
    """Casefold and drop separators, line by line (newlines are kept)."""
    return "\n".join(re.sub(r"[\W_]+", "", line.casefold()) for line in text.splitlines())


def forms(words):
    """Every separator x case style. The order is the same for real and pseudo words."""
    cap = [w[0].upper() + w[1:] for w in words]
    cases = (
        list(words),
        [w.upper() for w in words],
        cap,
        [words[0], *cap[1:]],
        [cap[0], *words[1:]],
    )
    return [sep.join(case) for sep in SEPARATORS for case in cases]


def spelled(spelling, pseudo):
    """`pseudo` (joined, lowercase) in the letter case of an irregular real spelling."""
    return "".join(c.upper() if spelling[min(i, len(spelling) - 1)].isupper() else c
                   for i, c in enumerate(pseudo))


def pairs(entity):
    """(real, pseudo) for everything that is replaced: regular forms, then listed spellings."""
    if entity.mode == "capital":
        # «Садиби» and САДИБИ are the name; садиби in a sentence is the word and stays.
        real, pseudo = entity.words[0], entity.pseudo[0]
        return [(real.capitalize(), pseudo.capitalize()), (real.upper(), pseudo.upper())]
    result = list(zip(forms(entity.words), forms(entity.pseudo)))
    for spelling in entity.spellings:
        if spelling.casefold() != "".join(entity.words):
            raise Stop(f"spelling {spelling!r} is not {''.join(entity.words)!r} in another letter case")
        result.append((spelling, spelled(spelling, "".join(entity.pseudo))))
    return result


# One word of an identifier or of prose: an upper-case run, or a lower-case run with an
# optional capital in front. `fix(TVT): tvtConfig` gives TVT, tvt, Config.
WORD = re.compile(rf"[{UPPER}]+(?![{LOWER}])|[{UPPER}]?[{LOWER}]+")
VOWELS = set("aeiouyаеєиіїоуюя")
SHORT = range(2, 7)  # lengths at which a word can be somebody's abbreviation


def follows(letters, word):
    """`letters` occur in `word` in this order, starting with its first letter: tvt in norvak."""
    if not letters or letters[0] != word[0]:
        return False
    rest = iter(word)
    return all(ch in rest for ch in letters)


@dataclass(frozen=True)
class Literal:
    """An exact string to hide: a number, an id, a coordinate. Letters, digits, punctuation.

    Unlike an Entity it has no generated forms: every spelling is listed on its own.
    """
    text: str
    inside: bool = False  # also inside longer identifiers; by default only as a whole token
    pseudo: str = ""


WIDE_LITERAL = 5  # from this length a literal is also searched for widely when checking for leaks
TOKEN = r"[^\W_]"  # a letter or a digit: what a whole-token literal must not touch
CYRILLIC_LOWER = "абвгдежзиклмнопрстуфхцчшю"


def literal_pattern(text, inside):
    body = re.escape(text)
    return body if inside else rf"(?<!{TOKEN}){body}(?!{TOKEN})"


def check_literal(text):
    if len(text) < 2 or "\n" in text or text != text.strip() or not any(ch.isalnum() for ch in text):
        raise Stop(f"literal {text!r}: need 2+ characters on one line, with a letter or a digit")


def same_shape(text):
    """A random string of the same shape: digit for digit, letter for letter of the same
    script and case; everything else is kept, so `41.20637` stays a decimal number."""
    out = []
    for i, ch in enumerate(text):
        if ch.isdigit():
            lead = i == 0 or not text[i - 1].isdigit()
            out.append(secrets.choice("123456789" if lead and ch != "0" else "0123456789"))
        elif ch.isalpha():
            pool = CYRILLIC_LOWER if re.match("[а-яіїєґ]", ch.lower()) else "abcdefghijklmnopqrstuvwxyz"
            pick = secrets.choice(pool)
            out.append(pick.upper() if ch.isupper() else pick)
        else:
            out.append(ch)
    return "".join(out)


def assign_literals(literals, corpus, name_keys):
    """Keep known literal pseudonyms, invent the missing ones, refuse an unsafe set.

    A digit pseudonym restores falsely far more easily than letter gibberish, so a new
    one must not occur in the original the way its literal is matched, and no member of
    the set may contain another. `name_keys` are the real and pseudo keys of the name entities.
    """
    for lit in literals:
        check_literal(lit.text)
    if len({lit.text for lit in literals}) != len(literals):
        raise Stop("the same literal is listed twice")
    reals, taken, problems, result = [lit.text for lit in literals], [], [], []

    def keeps_a_part(pseudo, text):
        """41.20637 -> 41.83920 still shows the degrees: no whole run of the original may survive."""
        return bool(set(re.findall(r"[^\W_]{2,}", text)) & set(re.findall(r"[^\W_]{2,}", pseudo)))

    def clash(pseudo, text):
        others = [r for r in reals if r != text] + taken
        return any(pseudo in o or o in pseudo for o in others) \
            or any(k in norm(pseudo) for k in name_keys)

    for lit in literals:
        if lit.pseudo:
            if clash(lit.pseudo, lit.text) or lit.pseudo == lit.text:
                problems.append(f"literal pseudonym {lit.pseudo!r} overlaps another hidden value")
            if re.search(literal_pattern(lit.pseudo, lit.inside), corpus):
                problems.append(f"literal pseudonym {lit.pseudo!r} occurs in the original")
            taken.append(lit.pseudo)
    if problems:
        raise Stop(problems)
    for lit in literals:
        pseudo = lit.pseudo
        for _ in range(0 if pseudo else 400):
            candidate = same_shape(lit.text)
            # Judged by the literal's own matching rule: for a whole-token literal the short
            # stand-in may sit inside longer strings, where neither mask nor unmask looks.
            if candidate != lit.text and not keeps_a_part(candidate, lit.text) and not clash(candidate, lit.text) \
                    and not re.search(literal_pattern(candidate, lit.inside), corpus):
                pseudo = candidate
                taken.append(pseudo)
                break
        if not pseudo:
            raise Stop(f"literal {lit.text!r}: no safe stand-in exists, every string of this shape "
                       "already occurs in the project; withhold the files that hold it instead")
        result.append(Literal(lit.text, lit.inside, pseudo))
    return result


def near_pattern(key):
    """Matches `key` itself or anything one edit (or one swap) away from it."""
    alts = {re.escape(key)}
    for i in range(len(key)):
        alts.add(re.escape(key[:i]) + ".?" + re.escape(key[i + 1:]))
        alts.add(re.escape(key[:i]) + "." + re.escape(key[i:]))
        if i + 1 < len(key):
            alts.add(re.escape(key[:i] + key[i + 1] + key[i] + key[i + 2:]))
    return re.compile("|".join(sorted(alts, key=len, reverse=True)))


def wide_pattern(words):
    return re.compile(r"[\W_]{0,3}".join(map(re.escape, words)), re.IGNORECASE)


def check_words(words):
    if not words:
        raise Stop("entity without words")
    for w in words:
        if len(w) < 2 or not w.isalpha() or w != w.lower() or w.upper().lower() != w:
            raise Stop(f"entity word {w!r}: need 2+ letters, lowercase, no digits")


def set_problems(pseudo, others, real_keys):
    """The reversibility conditions on normalised keys, for one new member of the set."""
    p, problems = "".join(pseudo), []
    for r in real_keys:
        if r in p or p in r:
            problems.append(f"pseudonym {p!r} overlaps a real name")
    if any(p.startswith(p[k:]) for k in range(1, len(p))):
        problems.append(f"a suffix of pseudonym {p!r} is also its prefix")
    for q in ("".join(o) for o in others):
        if p in q or q in p:
            problems.append(f"one of pseudonyms {p!r}, {q!r} is contained in the other")
        for x, y in ((p, q), (q, p)):
            if any(y.startswith(x[k:]) for k in range(1, len(x))):
                problems.append(f"a suffix of pseudonym {x!r} is a prefix of {y!r}")
    return problems


def is_fresh(pseudo, normalised):
    """No trace of a new pseudonym in the original: keeps import alarms meaningful."""
    key = "".join(pseudo)
    return not any(w in normalised for w in {key, *pseudo}) \
        and not near_pattern(key).search(normalised)


def invent(words, extra=0):
    script = "cyrillic" if re.search("[а-яіїєґ]", "".join(words)) else "latin"
    consonants, vowels = ALPHABETS[script]
    return tuple(
        "".join(secrets.choice(vowels if i % 2 else consonants)
                for i in range(max(len(w), 5) + extra))
        for w in words
    )


def assign(entities, corpus):
    """Keep known pseudonyms, invent the missing ones, refuse an unsafe set.

    `corpus` is the original text, paths included. A known pseudonym is refused only
    if one of its exact forms occurs there (condition 2); the stricter is_fresh() is
    for new ones, otherwise an accepted near miss would block every later export.
    """
    real_keys = ["".join(e.words) for e in entities]
    done, problems = [], []
    for e in entities:
        check_words(e.words)
        if e.pseudo:
            check_words(e.pseudo)
            if len(e.pseudo) != len(e.words):
                raise Stop(f"{e.words}: pseudonym must have the same number of words")
            problems += set_problems(e.pseudo, done, real_keys)
            if any(form in corpus for _, form in pairs(e)):
                problems.append(f"pseudonym {' '.join(e.pseudo)!r} occurs in the original")
            done.append(e.pseudo)
    if problems:
        raise Stop(problems)
    normalised, result = norm(corpus), []
    for e in entities:
        pseudo = e.pseudo
        for attempt in range(0 if pseudo else 200):
            # Large projects contain most short strings, so grow instead of giving up.
            candidate = invent(e.words, extra=attempt // 20)
            if not set_problems(candidate, done, real_keys) and is_fresh(candidate, normalised):
                pseudo = candidate
                done.append(pseudo)
                break
        if not pseudo:
            raise Stop(f"{e.words}: no safe pseudonym found")
        result.append(Entity(e.words, e.mode, pseudo, e.spellings))
    return result


class Codebook:
    def __init__(self, entities, literals=()):
        self.entities, self.literals = entities, list(literals)
        self.to_pseudo, self.to_real = {}, {}
        alternatives = []
        for e in entities:
            for real, pseudo in pairs(e):
                if self.to_pseudo.get(real, pseudo) != pseudo or self.to_real.get(pseudo, real) != real:
                    raise Stop(f"ambiguous form {real!r} <-> {pseudo!r}")
                if real not in self.to_pseudo:
                    alternatives.append((real, e.mode))
                self.to_pseudo[real], self.to_real[pseudo] = pseudo, real
        back = [(pseudo, "name") for pseudo in self.to_real]
        for lit in self.literals:
            if lit.text in self.to_pseudo or lit.pseudo in self.to_real:
                raise Stop(f"ambiguous literal {lit.text!r} <-> {lit.pseudo!r}")
            self.to_pseudo[lit.text], self.to_real[lit.pseudo] = lit.pseudo, lit.text
            mode = "name" if lit.inside else "token"
            alternatives.append((lit.text, mode))
            back.append((lit.pseudo, mode))
        alternatives.sort(key=lambda a: -len(a[0]))
        back.sort(key=lambda a: -len(a[0]))
        # An empty alternation would match everywhere; "(?!)" never matches.
        self._mask = re.compile("|".join(self._bounded(*a) for a in alternatives) or "(?!)")
        # A whole-token literal is restored only as a whole token too: its stand-in is
        # short and may sit inside something longer that the agent wrote.
        self._unmask = re.compile("|".join(self._bounded(*a) for a in back) or "(?!)")
        self._near = [(e, near_pattern("".join(e.pseudo))) for e in entities]
        self._wide = [(e, wide_pattern(e.words)) for e in entities]
        self._as_name = {e.words: re.compile(self._bounded(e.words[0].capitalize(), "capital"))
                         for e in entities if e.mode == "capital"}

    @staticmethod
    def _bounded(form, mode):
        body = re.escape(form)
        if mode == "name":
            return body
        if mode == "token":
            return literal_pattern(form, False)
        if mode == "capital":
            # All capitals anywhere; with one capital only where a name stands, not a sentence's first word.
            return rf"(?<!{LETTER}){body}(?!{LETTER})" if form.isupper() else rf"{CAPITAL_BEFORE}{body}(?!{LETTER})"
        left = rf"(?<!{LETTER})"
        if form[0].isupper():
            left = rf"(?:{left}|(?<=[{LOWER}]))"
        right = rf"(?!{LETTER})"
        if form[-1].islower():
            right = rf"(?:{right}|(?=[{UPPER}]))"
        return left + body + right

    def mask(self, text):
        return self._mask.sub(lambda m: self.to_pseudo[m.group()], text)

    def unmask(self, text):
        return self._unmask.sub(lambda m: self.to_real[m.group()], text)

    def plain_word(self, entity, text, m):
        """A capital-mode name where it is the ordinary word and may stay: alone in a sentence in
        lower case, or capitalised as the first word of a sentence or line. Prose is the narrow
        case: the word stands between spaces, line ends, sentence punctuation, quotes, brackets
        or tags. Next to anything else (садиби_db, my.садиби.json, user@садиби, x=садиби,
        //садиби) it is the name whatever its case."""
        start, end = m.span()
        before, after = text[start - 1:start], text[end:end + 1]
        before2, after2 = text[max(0, start - 2):max(0, start - 1)], text[end + 1:end + 2]
        # After a tag (<p>садиби) the text of the page begins; other openers must open a word.
        opens = before == ">" or before in "«\"'“„‘(" and (not before2 or before2.isspace() or before2 in "«\"'“„‘(>")
        # A hyphen between two words of the language is prose (садиби-музеї); next to ASCII it is an identifier.
        joined_before = before == "-" and before2.isalpha() and not before2.isascii()
        joined_after = after == "-" and after2.isalpha() and not after2.isascii()
        closes = after in ".,;:!?…)»\"'”’<" and (not after2 or after2.isspace() or after2 in ".,;:!?…)»\"'”’</")
        if not (not before or before.isspace() or opens or joined_before):
            return False
        if not (not after or after.isspace() or closes or joined_after):
            return False
        if m.group() == entity.words[0]:
            return True
        return m.group() == entity.words[0].capitalize() and not self._as_name[entity.words].match(text, start)

    def real_hits(self, text, allow=(), strict=False):
        """Wide search for real names. Yields (offset, whole word around the hit). `strict` is
        for a path or a decoded fragment, where no occurrence of a capital-mode name is prose."""
        for entity, pattern in self._wide:
            for m in pattern.finditer(text):
                if entity.mode == "capital" and not strict and self.plain_word(entity, text, m):
                    continue
                start, end = m.span()
                while start and text[start - 1].isalnum():
                    start -= 1
                while end < len(text) and text[end].isalnum():
                    end += 1
                word = text[start:end]
                if word.casefold() not in allow:
                    yield m.start(), word

    def literal_leaks(self, text, allow=(), shortest=0):
        """Wider than the mask, like the search for names: a literal of WIDE_LITERAL or more
        characters is looked for in any letter case and inside longer tokens. Yields
        (offset, literal, whole token around the hit). A shorter literal is looked for by
        its own rule only: wide, it would match by chance everywhere."""
        for lit in self.literals:
            if len(lit.text) < shortest:
                continue
            wide = len(lit.text) >= WIDE_LITERAL
            own = re.compile(literal_pattern(lit.text, lit.inside))
            pattern = re.compile(re.escape(lit.text), re.IGNORECASE) if wide else own
            for m in pattern.finditer(text):
                start, end = m.span()
                while start and text[start - 1].isalnum():
                    start -= 1
                while end < len(text) and text[end].isalnum():
                    end += 1
                # `allow` excuses only the extra, wide hits. What the literal's own rule
                # matches is the hidden value itself and is always reported.
                exact = m.group() == lit.text and own.match(text, m.start())
                if exact or text[start:end].casefold() not in allow:
                    yield m.start(), lit.text, text[start:end]

    def literal_hits(self, text, shortest=0):
        """Exact search for hidden literals, each by its own matching rule. Yields (offset, literal)."""
        for lit in self.literals:
            if len(lit.text) >= shortest:
                for m in re.finditer(literal_pattern(lit.text, lit.inside), text):
                    yield m.start(), lit.text

    def abbreviations(self, text):
        """Short words that may be the agent's own abbreviation of a pseudonym.

        unmask() cannot restore `TVT` made from `norvak`: after import it would stand
        beside the real name, derived from a word the real project never had. Yields
        (word as written, pseudonym). A guess by shape: an all-capitals word, or a
        lower-case one without vowels, of 2-6 letters, that is the pseudonym's letters in
        order from its first one, optionally after one letter of something else
        (`ATG` for "ANE Totugikon"); or the initials of a pseudonym of several words.

        Letters inside a literal's stand-in are not words: a random stand-in such as
        `4x9tn` would otherwise read as `tn`, an abbreviation, whenever the agent uses it.
        The stand-in itself is reported by literal_stand_ins().
        """
        for lit in self.literals:
            text = re.sub(literal_pattern(lit.pseudo, lit.inside), lambda m: " " * len(m.group()), text)
        for found in WORD.finditer(text):
            word = found.group()
            low = word.casefold()
            if len(low) not in SHORT or not (word.isupper() or not VOWELS & set(low)):
                continue
            for e in self.entities:
                initials = "".join(w[0] for w in e.pseudo)
                made = any(follows(low, w) or (len(low) > 2 and follows(low[1:], w)) for w in e.pseudo) \
                    or (len(e.pseudo) > 1 and initials in low)
                if made and low not in e.pseudo:
                    yield word, " ".join(e.pseudo)
                    break

    def literal_stand_ins(self, text):
        """Stand-ins of hidden literals that occur in the text and would be restored."""
        return sorted({lit.pseudo for lit in self.literals
                       if re.search(literal_pattern(lit.pseudo, lit.inside), text)})

    def near_misses(self, text):
        """Pseudonym-like fragments that unmask() would silently leave behind."""
        rest = norm(self._unmask.sub("\n", text))
        for e, pattern in self._near:
            for m in pattern.finditer(rest):
                yield m.group(), " ".join(e.pseudo)
            for word in e.pseudo if len(e.pseudo) > 1 else ():
                if word in rest:
                    yield word, " ".join(e.pseudo)
