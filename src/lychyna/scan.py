"""verify: independent wide check of what the agent would actually see."""
import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

SAMPLES = 3
# In the base64 and hex views a short string of digits turns up by chance, so a hidden
# literal shorter than this is not searched for there. The other views are searched in full.
DECODED_LITERAL = 6
NOISY_VIEWS = ("base64", "hex")


def decoded_views(text, shortest=4):
    """Plain text plus cheaply decodable disguises of it.

    `shortest` is the length of the shortest hidden name: a run of readable characters inside
    decoded binary data is kept from that length on."""
    yield "text", text
    folded = unicodedata.normalize("NFKC", text)
    if folded != text:
        yield "unicode-normalised", folded
    if "%" in text:
        yield "percent-encoded", unquote(text)
    if JSON_ESCAPE.search(text):
        # A quote, slash or tab written with a backslash, and a character outside the basic
        # plane written as two \u halves: a hidden value spelled that way is still that value.
        yield "json-unescaped", JSON_ANY.sub(json_char, text)
    if "\\u" in text:
        yield "\\u-escaped", re.sub(
            r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
    # A block wrapped over lines (a certificate) is one value: a name may sit across the break.
    for token in [m.group() for m in re.finditer(r"[A-Za-z0-9+/_-]{8,}={0,2}", text)] + wrapped_blocks(text):
        raw = token.rstrip("=").replace("-", "+").replace("_", "/")
        # One character over a multiple of four cannot be decoded; the rest of the block still can.
        raw = raw[:-1] if len(raw) % 4 == 1 else raw
        try:
            data = base64.b64decode(raw + "=" * (-len(raw) % 4))
        except binascii.Error:
            continue
        plain = readable(data, shortest)
        if plain:
            yield "base64", plain
    for m in re.finditer(r"(?:[0-9a-fA-F]{2}){4,}", text):
        plain = readable(bytes.fromhex(m.group()), shortest)
        if plain:
            yield "hex", plain


BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-"


def wrapped_blocks(text):
    """Base64 wrapped over lines, each block joined into one value. Read line by line: one pass.

    A block may begin at the end of a line (`cert = "MIIB...`) and end at the start of one
    (`...QUJD"`); a line with padding ends its block. Pieces quoted one by one are not joined."""
    blocks, run = [], []

    def flush():
        nonlocal run
        if len(run) > 1:
            # The first pieces may not belong to the block (the end of a comment, a label):
            # with them the rest decodes shifted. Whatever their length, one of the four
            # starting points reads the rest as it was written.
            joined = "".join(run)
            blocks.extend(joined[k:] for k in range(4))
        run = []

    for line in text.split("\n") + [""]:
        body = line.strip(" \t\r")
        head = body[:len(body) - len(body.lstrip(BASE64_CHARS))]
        rest = body[len(head):]
        whole = rest in ("", "=", "==")
        if run:
            # A last piece may be two characters and padding; added at the end it shifts nothing.
            if len(head) >= 2:
                run.append(head)
                if len(head) >= 4 and whole and not rest:
                    continue
            flush()
        tail = body[len(body.rstrip(BASE64_CHARS)):]
        # A rule of dashes or underscores is base64 by its letters only.
        if len(tail) >= 40 and tail.strip("-_"):
            run = [tail]
    return blocks


def readable(data, shortest=4):
    """The text inside decoded bytes. Bytes that are text as a whole are returned whole; from
    anything else (a certificate, a packed record) the runs of printable characters as long as
    the shortest hidden name, and never shorter than four: a name inside binary data is still
    that name, and one bad byte must not hide it. A name of three letters or fewer is not
    looked for there: in random bytes it turns up by chance."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        runs = re.findall(r"[^\ufffd\x00-\x1f\x7f]{%d,}" % max(4, min(shortest, 6)),
                          data.decode("utf-8", errors="replace"))
        return "\n".join(runs)


JSON_ESCAPE = re.compile(r"""\\["\\/bfnrt]|\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}""")
JSON_ANY = re.compile(r"""\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\(["\\/bfnrt])""")


def json_char(m):
    if m.group(1):
        return chr(0x10000 + ((int(m.group(1), 16) - 0xD800) << 10) + int(m.group(2), 16) - 0xDC00)
    if m.group(3):
        code = int(m.group(3), 16)
        return m.group() if 0xD800 <= code <= 0xDFFF else chr(code)
    return {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}.get(m.group(4), m.group(4))


def grouped(hits):
    """hits: [(label, path, where)] -> one line per label, most frequent first.

    A group is one human decision, so groups are never cut; only samples are.
    """
    groups = {}
    for label, path, where in hits:
        groups.setdefault(label, []).append((path, where))
    lines = []
    for label, places in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0])):
        files = len({path for path, _ in places})
        samples = "; ".join(f"{path}: {where}" for path, where in places[:SAMPLES])
        more = ", e.g." if len(places) > SAMPLES else ":"
        lines.append(f"{label}: {len(places)} hit{'s' * (len(places) != 1)} in "
                     f"{files} file{'s' * (files != 1)}{more} {samples}")
    return lines


# One letter of Ukrainian or Russian in Latin, in the plainest scheme. Schemes differ (и is y or
# i, г is h or g, ц is ts or c), so both sides are then reduced by `skeleton` to what they share.
CYRILLIC = {"а": "a", "б": "b", "в": "v", "г": "h", "ґ": "h", "д": "d", "е": "e", "є": "e", "ё": "e", "ж": "zh",
            "з": "z", "и": "i", "і": "i", "ї": "i", "й": "i", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
            "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "h", "ц": "ts", "ч": "ch", "ш": "sh",
            "щ": "shch", "ь": "", "ъ": "", "ы": "i", "э": "e", "ю": "u", "я": "a", "ʼ": "", "'": ""}
WORD_ANY = re.compile(r"[^\W\d_]+(?:['ʼ][^\W\d_]+)?")


def skeletons(word):
    """What a word sounds like, whichever alphabet it is written in: `sadyby` and `садиби` give
    the same. A Latin `c` may be ts, k or s, so a Latin word gives up to three."""
    word = word.casefold()
    if re.search("[а-яіїєґё]", word):
        variants = ["".join(CYRILLIC.get(ch, ch) for ch in word)]
    else:
        base = word.replace("shch", "щ").replace("sch", "щ").replace("kh", "h").replace("ph", "f").replace("th", "t")
        base = base.replace("ch", "ч").replace("q", "k").replace("x", "ks").replace("w", "v")
        variants = [base.replace("c", c) for c in ("ts", "k", "s")] if "c" in base else [base]
        variants = [v.replace("щ", "shch").replace("ч", "ch") for v in variants]
    out = set()
    for v in variants:
        v = v.replace("g", "h").replace("y", "i").replace("j", "i")
        v = re.sub(r"(.)\1+", r"\1", v)                     # doubled letters
        out.add(re.sub(r"i([eua])", r"\1", v))               # ye/ie, yu/iu, ya/ia against е/є, ю, я
    return out


def other_script_hits(codebook, text, allow=()):
    """Hidden names written in the other alphabet: the entity is `sadyby`, the text says «Садиби».
    Yields (offset, word). Only whole words, with a case ending or without, and only names of
    four letters or more: a shorter one meets a chance twin on every page."""
    wanted = {}
    for entity in codebook.entities:
        # The name as a whole: one word of a name in two words (`server` of `mail server`) is an
        # ordinary word in the other alphabet too.
        name = "".join(entity.words)
        if len(name) >= 4:
            for key in skeletons(name):
                wanted.setdefault(key, set()).add(bool(re.search("[а-яіїєґё]", name.casefold())))
    if not wanted:
        return
    # A name that is also an ordinary word (capital mode) is ordinary in its other cases too:
    # «садибів» beside `sadyby` is the ordinary word, not the project. Such a name has no stem here.
    ordinary = {key for e in codebook.entities if e.mode == "capital" for key in skeletons("".join(e.words))}
    stems = {name: (name if name in ordinary else name[:-1] if name[-1] in "aeiou" and len(name) > 4 else name,
                    scripts, name not in ordinary)
             for name, scripts in wanted.items()}
    # A capital-mode name's own word is judged by `real_hits`, place by place; not here.
    allow = set(allow) | {e.words[0] for e in codebook.entities if e.mode == "capital"}
    seen = {}
    for m in WORD_ANY.finditer(text):
        word = m.group()
        folded = word.casefold()
        if folded in allow:
            continue
        if folded not in seen:
            cyrillic = bool(re.search("[а-яіїєґё]", folded))
            # A twin is in the alphabet the name is not written in.
            # With a case ending too: `teplodim` is also «теплодімом», «Садиби» is «Садибів».
            # The stem is the name without its last vowel; up to three more letters may follow.
            seen[folded] = len(folded) >= 4 and any(
                (not cyrillic) in scripts
                and (key == name or bends and key.startswith(stem) and len(key) - len(stem) <= 3)
                for key in skeletons(folded) for name, (stem, scripts, bends) in stems.items())
        if seen[folded]:
            yield m.start(), word


def leaks(codebook, files, allow, shown=None):
    """files: {path: text}. Returns human-readable problems; empty means clean.

    `shown` maps a path to the name the reader knows it by.
    Grouped by the casefolded word, which is exactly what one `allow` entry covers.
    """
    allow = {a.casefold() for a in allow}
    hits = []
    shortest = min((len("".join(e.words)) for e in codebook.entities), default=4)
    for path, text in files.items():
        name = (shown or {}).get(path, path)
        for _, view in decoded_views(path, shortest):
            for _, word in codebook.real_hits(view, allow, strict=True):
                hits.append((repr(word.casefold()), name, "path"))
            for _, word in other_script_hits(codebook, view, allow):
                hits.append((f"{word.casefold()!r} (reads as a hidden name in another alphabet)", name, "path"))
            for _, literal, token in codebook.literal_leaks(view, allow):
                hits.append((f"hidden value {literal!r}" + (f" in {token!r}" if token != literal else ""), name, "path"))
        for kind, view in decoded_views(text, shortest):
            # A view of the whole text (normalised, unescaped) still holds its prose; a fragment
            # decoded from base64 or hex is no sentence, and there the word is the name.
            for offset, word in codebook.real_hits(view, allow, strict=kind in NOISY_VIEWS):
                where = f"line {view.count(chr(10), 0, offset) + 1}" if kind == "text" else kind
                hits.append((repr(word.casefold()), name, where))
            if kind == "text":
                # A name spelled in percent or \\u escapes is no sentence: each decoded run is
                # searched by itself, where no occurrence of a capital-mode name is prose.
                for run in re.findall(r"(?:%[0-9A-Fa-f]{2}){2,}", view):
                    for _, word in codebook.real_hits(unquote(run), allow, strict=True):
                        hits.append((repr(word.casefold()), name, "percent-encoded"))
                for run in re.findall(r"(?:\\u[0-9a-fA-F]{4}){2,}", view):
                    decoded = re.sub(r"\\u([0-9a-fA-F]{4})", lambda u: chr(int(u.group(1), 16)), run)
                    for _, word in codebook.real_hits(decoded, allow, strict=True):
                        hits.append((repr(word.casefold()), name, "\\u-escaped"))
            if kind not in NOISY_VIEWS:
                for offset, word in other_script_hits(codebook, view, allow):
                    hits.append((f"{word.casefold()!r} (reads as a hidden name in another alphabet)", name,
                                 f"line {view.count(chr(10), 0, offset) + 1}" if kind == "text" else kind))
            literal_min = DECODED_LITERAL if kind in NOISY_VIEWS else 0
            for offset, literal, token in codebook.literal_leaks(view, allow, literal_min):
                where = f"line {view.count(chr(10), 0, offset) + 1}" if kind == "text" else kind
                hits.append((f"hidden value {literal!r}" + (f" in {token!r}" if token != literal else ""), name, where))
    lines = grouped(hits)
    if len(lines) > 1:
        lines.insert(0, f"{len(hits)} name hits, {len(lines)} distinct words; "
                        "each word needs an entity or an allow entry")
    return lines


# Values that point at a place, a person or an account by themselves. Renaming does not
# touch them; each one needs a [[literal]], a withheld file, or a decision to let it go.
IDENTIFIERS = [
    ("decimal with 4+ places (coordinate?)", re.compile(r"(?<![\w.])-?[1-9]\d{0,2}\.\d{4,}(?![\w.])")),
    ("phone number", re.compile(r"(?<![\w+])\+\d[\d ()-]{8,16}\d(?!\w)")),
    ("e-mail", re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
    ("IP address", re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                              r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w.])")),
    ("IPv6 address", re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f:]*[0-9A-Fa-f]{3})(?:[0-9A-Fa-f]{1,4}:){2,7}"
                                r"(?::?[0-9A-Fa-f]{1,4}){1,6}(?![\w:.])")),
    # A name that resolves only inside somebody's network. Only in an address, after an at
    # sign or as the start of a quoted string: anywhere else `plan.local` is a property in code.
    ("internal host name", re.compile(r"(?:(?<=://)|(?<=@)|(?<=[\"'`]))(?:[a-z0-9][a-z0-9-]*\.)+"
                                      r"(?:internal|intranet|corp|lan|local|home\.arpa)(?![\w-]|\.[a-z])", re.I)),
    # A dependency that does not come from the public registry names its owner: a git or
    # ssh address, a tarball, a registry or package index of one's own.
    ("dependency from a repository", re.compile(r"(?:git\+(?:https?|ssh)://|git://|ssh://git@|git@[\w.-]+:|"
                                                r"(?<=[\"'\s=])(?:github|gitlab|bitbucket):(?=[\w.-]+/))"
                                                r"[^\s\"'`<>#,)]+")),
    ("package registry", re.compile(r"(?i)(?:registry\s*[=:]\s*[\"']?|index-url[\s=]+|find-links[\s=]+|"
                                    r"trusted-host[\s=]+|GOPROXY\s*=\s*|GOPRIVATE\s*=\s*)"
                                    r"((?:https?://)?[\w.-]+\.[a-z]{2,}[^\s\"',]*)")),
    ("package scope", re.compile(r"(?<![\w/.@-])@[a-z0-9][a-z0-9._-]*(?=/[a-z0-9][\w.-]*[\"'@:\s])")),
    ("cloud project id", re.compile(r"(?<![\w-])[a-z][a-z0-9]{2,}-(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{5,8}(?![\w-])")),
]
# Reserved values, per kind and matched whole: `user@example.com.evil.net` is not example.com,
# and nothing is exempt among coordinates, phone numbers and project ids.
HARMLESS = {
    "e-mail": re.compile(r"@(?:[\w-]+\.)*(?:example\.(?:com|org|net)|(?:[\w-]+\.)*(?:example|test|invalid)"
                         r"|localhost(?:\.localdomain)?)$"),
    "IP address": re.compile(r"^(?:127(?:\.\d{1,3}){3}|0\.0\.0\.0|255(?:\.\d{1,3}){3})$"),
    "internal host name": re.compile(r"(?i)^metadata\.google\.internal$"),
    "package registry": re.compile(r"^(?:https?://)?(?:registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org"
                                   r"|files\.pythonhosted\.org|proxy\.golang\.org|crates\.io|index\.crates\.io"
                                   r"|repo\.maven\.apache\.org|repo1\.maven\.org|rubygems\.org"
                                   r"|download\.pytorch\.org)(?:[/:]|$)"),
    # Scopes of widely used public packages. The list is short on purpose: a scope it does
    # not know is reported, and a person says whether it is theirs.
    "package scope": re.compile(r"^@(?:types|babel|jest|eslint|eslint-community|typescript-eslint|rollup|vitejs|vitest"
                                r"|angular|vue|nuxt|nestjs|aws-sdk|smithy|google-cloud|googlemaps|firebase|mui|emotion"
                                r"|testing-library|playwright|sentry|reduxjs|tanstack|radix-ui|swc|esbuild|npmcli"
                                r"|nodelib|jridgewell|humanwhocodes|anthropic-ai|modelcontextprotocol|octokit|actions"
                                r"|grpc|opentelemetry|prisma|trpc|storybook|svgr|react-native|expo|capacitor|ionic"
                                r"|fortawesome|popperjs|floating-ui|headlessui|heroicons|tailwindcss|next|remix-run"
                                r"|sveltejs|apollo|graphql-tools|hapi|fastify|koa|turf|mapbox|maplibre|esri|arcgis"
                                r"|isaacs|pkgjs|tsconfig|sinclair|bcoe|istanbuljs|ungap|webassemblyjs|xtuc)$"),
}
# In a private range an address names nobody, but it draws the network; said in the label.
PRIVATE_IP = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)")
# Four numbers that are the value of "version", or follow the name of a browser product in a
# User-Agent (Chrome/120.0.0.0), are a version, not an address. Nothing else is: not after
# "build" or "release", not after a word and a space, not in the path of an address
# (http://edge/203.0.113.9). An address in a private range is never taken for a version.
# What is left: `version: 203.0.113.9` is not reported.
VERSION_BEFORE = re.compile(
    r"(?i)(?:(?<![a-z])version[\"']?[ \t]*[=:][ \t]*[\"']?v?"
    r"|(?<![\w/.:-])(?:chrome|chromium|headlesschrome|crios|firefox|fxios|safari|applewebkit|edg|edga|edgios|opr"
    r"|samsungbrowser|yabrowser|ucbrowser|fbav|version)/)$")
LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "poetry.lock", "go.sum")


def identifiers(files, still_visible):
    """files: {path: text}. Report lines for identifying values that masking leaves as they are.

    `still_visible(value)` is falsy when the rules hide the value, "partly" when a part of
    four or more letters or digits survives masking, and true when nothing is hidden.
    Only a report: these shapes also match harmless numbers, so nothing is refused.
    """
    hits = []
    for path, text in files.items():
        if path.rsplit("/", 1)[-1] in LOCKFILES:
            continue
        for kind, pattern in IDENTIFIERS:
            for m in pattern.finditer(text):
                value = m.group(m.lastindex or 0)
                if kind == "IP address" and not PRIVATE_IP.search(value) and VERSION_BEFORE.search(text, max(0, m.start() - 24), m.start()):
                    continue
                exempt = HARMLESS.get(kind)
                state = None if exempt and exempt.search(value) else still_visible(value)
                if state:
                    if kind == "IP address" and PRIVATE_IP.search(value):
                        kind_shown = "IP address in a private range"
                    else:
                        kind_shown = kind
                    hits.append((f"{kind_shown} {value!r}" + (" (partly hidden)" if state == "partly" else ""),
                                 path, f"line {text.count(chr(10), 0, m.start()) + 1}"))
    return grouped(hits)
