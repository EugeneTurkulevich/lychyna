"""shift: coordinates in data files move by one secret offset, and move back at import.

For a repository of data there are thousands of coordinates and no list of them to write.
Every decimal number with four or more places in the chosen files gets the same offset
added. The offset has three places, fewer than any number it touches, so adding and taking
away are exact in decimal arithmetic and the text comes back digit for digit. Distances and
the order of points survive, which is the point: an agent can still compute on the data.

What it does not give: the shape of a route stays visible and a distinctive one can be
laid over a map of the world; and one known point reveals the offset, and with it every
other point. It hides where, not what.
"""
import re
import secrets
from decimal import ROUND_DOWN, ROUND_HALF_UP, Decimal

# Up to three digits before the point, four or more after it; not a part of a longer token
# such as a version (1.2.3456) or an identifier. A leading zero (05.2026, a month and a
# year) is not how a coordinate is written, and would not come back as it was.
# It may follow an escaped line break inside a JSON string (\n50.4501), end a sentence
# (50.4501.) or carry a hemisphere letter (50.4501N), or follow a percent-encoded comma or
# space in an address (%2C30.5234). It never starts inside such an escape: in %205.1234 the
# number is 5.1234, not 205.1234. A percent sign alone hides nothing: '%50.4501%' is 50.4501.
NUMBER = re.compile(r"(?:(?<![\w.])(?<!%[0-9A-Fa-f])(?!(?<=%)\d{3})|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))-?(?:0|[1-9]\d{0,2})\.\d{4,}"
                    r"(?![0-9_]|\.\d|[A-MO-RT-VX-Za-mo-rt-vx-z]|[NSEWnsew]\w)")
# Anything of this shape that NUMBER does not take is left where it is: reported at export.
BROAD = re.compile(r"\d{1,3}\.\d{4,}")


# A number with fewer places than the rule above takes: not moved, so in a shifted file a
# coordinate written this short would stay where the mirror shows it.
SHORT_NUMBER = re.compile(r"(?<![\w.])-?(?:0|[1-9]\d{0,2})\.\d{1,3}"
                          r"(?![0-9_]|\.\d|[A-MO-RT-VX-Za-mo-rt-vx-z]|[NSEWnsew]\w)")


def new_offset():
    """3 to 25 degrees either way: far enough to land elsewhere, near enough to stay on the globe."""
    whole = secrets.randbelow(23) + 3
    sign = "-" if secrets.randbelow(2) else ""
    return f"{sign}{whole}.{secrets.randbelow(999) + 1:03d}"


def keyed(keys):
    """The value of one of these JSON keys, written with up to three places or none: "lat": 50.45."""
    names = "|".join(re.escape(k) for k in sorted(keys))
    return re.compile(rf'"(?:{names})"\s*:\s*(-?(?:0|[1-9]\d{{0,2}})(?:\.\d{{1,3}})?)(?![\w.])')


def moves(text, keep=(), keys=()):
    """The numbers the shift takes: [(start, end, places)], in order. `places` is None for a
    number of four or more places, which gets the whole offset, and the count of places for a
    short number under one of `keys`, which gets the offset cut to those places.

    `keep` is a list of (start, end) spans that are left as they are: the places of hidden
    literals, which get their own stand-in and must not be moved as well. Only a literal that
    covers the whole number keeps it: a short one that matches its fraction alone (8080 in
    50.8080) must not leave the rest of the coordinate real.
    """
    def kept(start, end):
        return any(a <= start and end <= b for a, b in keep)

    # A whole number of the long form stays: shifted, 0.0000 would be the offset itself in
    # plain sight, and 1.0000 or 90.0000 would give it to whoever guesses them.
    found = [(*m.span(), None) for m in NUMBER.finditer(text) if Decimal(m.group()) % 1 and not kept(*m.span())]
    if keys:
        found += [(*m.span(1), len(m.group(1).partition(".")[2])) for m in keyed(keys).finditer(text)
                  if Decimal(m.group(1)) and not kept(*m.span(1))]
    return sorted(found)


def shift_text(text, offset, back=False, keep=(), keys=()):
    """Adds the offset to every number `moves` lists, or takes it away with back=True.

    A short number under a key gets the offset cut to its own places (50.45 + 4.17), so it
    keeps its precision and comes back digit for digit; its place is then right to that
    precision, which is all it ever said.
    """
    offset, out, at = Decimal(offset), [], 0
    for start, end, places in moves(text, keep, keys):
        step = offset if places is None else offset.quantize(Decimal(1).scaleb(-places), rounding=ROUND_DOWN)
        token = Decimal(text[start:end])
        out += [text[at:start], format(token - step if back else token + step, "f")]
        at = end
    return "".join(out) + text[at:]


def numbers(text):
    return set(NUMBER.findall(text))


def short_numbers(text, keys=()):
    """Short numbers the shift leaves alone: those under `keys` are moved, so they are not here."""
    if keys:
        text = keyed(keys).sub(lambda m: m.group()[:m.start(1) - m.start()], text)
    return set(SHORT_NUMBER.findall(text))


MONTH_YEAR = re.compile(r"(?:0[1-9]|1[0-2])\.(?:19|20)\d{2}")


def unmoved(text):
    """Line numbers of coordinate-shaped numbers the shift leaves alone and that may still be
    coordinates: a number glued to letters, one written with a leading zero, and a whole
    number, which is never moved.

    A piece of a dotted chain (a date 10.09.2026, a version 1.2.3456) or of a longer number
    (1234.5678), and a month with a year (05.2026), are not coordinates, and a repository of
    travel notes is full of such dates: they are not listed.
    """
    taken = [m.span() for m in NUMBER.finditer(text) if Decimal(m.group()) % 1]
    lines = set()
    for m in BROAD.finditer(text):
        before, token, after = text[m.start() - 1:m.start()], m.group(), text[m.end():m.end() + 2]
        if any(a <= m.start() and m.end() <= b for a, b in taken):
            continue
        if before == "." or before.isdigit() or (after[:1] == "." and after[1:].isdigit()) \
                or (MONTH_YEAR.fullmatch(token) and not after[:1].isdigit()):
            continue
        lines.add(text.count("\n", 0, m.start()) + 1)
    return sorted(lines)


def guessable(text, keys=()):
    """Moved numbers whose real value is easy to guess: next to zero (0.0001), or a common
    fraction (0.5000, 0.2500); under a key, also anything up to one ("lat": 1). Each gives the
    offset away to whoever guesses it. The list cannot be complete: one known point does the
    same, and that is this method's limit."""
    found = {t for t in NUMBER.findall(text)
             if Decimal(t) % 1 and (abs(Decimal(t)) < Decimal("0.01") or Decimal(t) % 1 in COMMON)}
    if keys:
        found |= {m.group(1) for m in keyed(keys).finditer(text)
                  if Decimal(m.group(1)) and (abs(Decimal(m.group(1))) <= 1 or Decimal(m.group(1)) % 1 in COMMON)}
    return found


INTEGER = re.compile(r"(?<![\w.])-?\d{1,3}(?![\w.])")


def keyed_whole(text, keep=(), keys=()):
    """Whole numbers the shift moves under keys ("lat": 50), without their sign. A copy of one
    elsewhere is a bare 50: no check can tell it from a count, so they are reported."""
    return {abs(int(text[start:end])) for start, end, places in moves(text, keep, keys) if places == 0}


def whole_tokens(text, keys=()):
    """Bare whole numbers of this text, those under `keys` left out."""
    if keys:
        text = keyed(keys).sub(lambda m: m.group()[:m.start(1) - m.start()], text)
    return set(INTEGER.findall(text))


def under_keys(text, keys):
    """Every number under one of these keys, as written, at any precision."""
    names = "|".join(re.escape(k) for k in sorted(keys))
    return set(re.findall(rf'"(?:{names})"\s*:\s*(-?\d+(?:\.\d+)?)(?![\w.])', text)) if keys else set()


COMMON = {Decimal("0.5"), Decimal("0.25"), Decimal("0.75"), Decimal("0.1")}


def values(text):
    """Every coordinate-shaped number as a value, however it is spelled: 050.4501, -50.4501
    and 50.4501N are one."""
    return {Decimal(t) for t in re.findall(r"(?<![\d.])\d{1,3}\.\d{4,}(?!\d|\.\d)", text)}


def moved_values(text, keep=(), keys=()):
    """The values shift_text does move in this text, without their sign."""
    return {abs(Decimal(text[start:end])) for start, end, _ in moves(text, keep, keys)}


# Any decimal with three or more places: what a coordinate looks like once copied or rounded.
ANY = re.compile(r"(?:(?<![\d.])(?<!%[0-9A-Fa-f])(?!(?<=%)\d{3})|(?<=%[0-9A-Fa-f]{2}))\d{1,3}\.\d{3,}(?!\d|\.\d)")


# Any decimal at all: a copied coordinate may have lost every trailing zero (40.5000 -> 40.5).
DECIMAL = re.compile(r"(?:(?<![\d.])(?<!%[0-9A-Fa-f])(?!(?<=%)\d{3})|(?<=%[0-9A-Fa-f]{2}))\d{1,3}\.\d+(?!\d|\.\d)")


AFTER_PERCENT = re.compile(r"(?<=%)\d{3}\.\d+(?!\d|\.\d)")
# In a file that is shifted the two readings cannot both be moved, so it is refused.
AMBIGUOUS = re.compile(r"%\d{3}\.\d{4,}")


def ambiguous(text):
    return sorted({text.count("\n", 0, m.start()) + 1 for m in AMBIGUOUS.finditer(text)})


def lookalikes(real):
    """real: values that are moved. Returns the table `twin_count` reads: the values, and each
    one cut or rounded to three or more places (50.450123 -> 50.4501, 50.450): beside the moved
    number a rounded copy gives the offset away just as the full one does."""
    short = set()
    for value in real:
        places = -value.as_tuple().exponent
        for p in range(3, places):
            for rounding in (ROUND_DOWN, ROUND_HALF_UP):
                cut = value.quantize(Decimal(1).scaleb(-p), rounding=rounding)
                if cut % 1:
                    short.add((p, cut))
    return set(real), short


def twin_count(text, table, moved=()):
    """How many numbers of this text equal a moved value or a shortened one. `moved` are the
    spans the shift takes in this text: those are the moved numbers themselves."""
    exact, short = table
    found = set()
    # Equal by value at any precision (50.45 beside a moved 50.4500); a shortened copy counts
    # from three places, since two places match by chance.
    # After a percent sign three digits may be a number or an escape and a digit (%120.5234 is
    # 120.5234, or %12 and 0.5234): DECIMAL reads the second, AFTER_PERCENT the first, and both
    # go through the same comparison.
    for pattern in (DECIMAL, AFTER_PERCENT):
        for m in pattern.finditer(text):
            if any(a <= m.start() and m.end() <= b for a, b in moved):
                continue
            value = Decimal(m.group())
            if value in exact or (len(m.group().split(".")[1]), value) in short:
                found.add(m.group())
    return len(found)


def moved_spans(text, keep=(), keys=()):
    return [(start, end) for start, end, _ in moves(text, keep, keys)]


def stuck(text, offset, keep=(), keys=()):
    """Line numbers of numbers this offset cannot move and bring back: the moved value is whole
    (49.8770 + 10.123 = 60.0000, which is then left alone), has four digits before the point,
    or, for a short number under a key, is zero."""
    offset, lines = Decimal(offset), set()
    for start, end, places in moves(text, keep, keys):
        if places is None:
            there = format(Decimal(text[start:end]) + offset, "f")
            bad = not NUMBER.fullmatch(there) or not Decimal(there) % 1
        else:
            there = Decimal(text[start:end]) + offset.quantize(Decimal(1).scaleb(-places), rounding=ROUND_DOWN)
            bad = not there or abs(there) >= 1000
        if bad:
            lines.add(text.count("\n", 0, start) + 1)
    return sorted(lines)


def whole_numbers(text):
    """Numbers of a coordinate's shape that are whole: never moved, in either direction."""
    return {t for t in NUMBER.findall(text) if not Decimal(t) % 1}
