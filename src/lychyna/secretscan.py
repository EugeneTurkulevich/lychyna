"""Secret scanner: detect and refuse. It never replaces anything.

The rules below the first eleven and every filter were chosen by measurement on a
labelled corpus (CredData): a rule stays only if most of what it
adds is a real secret there.

Rules are specific formats, not entropy: entropy alone floods on ordinary code.
A finding is reported as path, line, rule and a keyed fingerprint; the value itself
is never printed, because the tool's output can end up in front of the agent.
"""
import hashlib
import hmac
import re

from .scan import grouped

KEYWORD = (r"(?:passw(?:or)?d|passwd|pwd|secret(?:[_-]?key)?|token|credentials?"
           r"|(?:api|access|private|auth)[_-]?key)")

# (rule id, literal needles, pattern, group holding the secret value).
# A regex runs only on files that contain one of its needles: plain substring search
# is far cheaper, and most files contain none.
RULES = [
    ("private-key", ("PRIVATE KEY",), re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,256}"), 0),  # header + bounded tail
    ("aws-access-key", ("AKIA", "ASIA", "ABIA", "ACCA", "A3T"), re.compile(
        r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), 0),
    ("github-token", ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"), 0),
    ("slack-token", ("xox", "xapp-", "hooks.slack.com"), re.compile(
        r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}|\bxapp-\d-[A-Z0-9]+-\d+-[A-Za-z0-9]+"
        r"|hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9+/]{43,46}"), 0),
    ("google-api-key", ("AIza",), re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0),
    ("stripe-key", ("k_live_", "k_test_", "k_prod_"), re.compile(r"\b[sr]k_(?:live|test|prod)_[0-9A-Za-z]{10,}"), 0),
    # Prefixed tokens. Shapes are those of the gitleaks 8.21.2 rule set, except GOCSPX-, which it
    # lacks: no source gives that body's length, so any 20+ characters after the prefix count.
    ("google-oauth-secret", ("GOCSPX-",), re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}"), 0),
    ("postman-key", ("PMAK-",), re.compile(r"\bPMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{34}"), 0),
    ("newrelic-key", ("NRAK-", "NRII-", "NRJS-"), re.compile(
        r"\bNR(?:AK-[A-Za-z0-9]{27}|II-[A-Za-z0-9-]{32}|JS-[0-9a-f]{19})"), 0),
    ("gitlab-token", ("glpat-", "gldt-", "glrt-", "glft-", "glsoat-", "glffct-", "glptt-", "gloas-",
                      "glagent-", "glimt-", "glcbt-"), re.compile(
        r"\bgl(?:pat|dt|rt|ft|soat|ffct)-[\w-]{20,}|\bglptt-[0-9a-f]{40}|\bgloas-[\w-]{64}"
        r"|\bglagent-[\w-]{50}|\bglimt-[\w-]{25}|\bglcbt-[0-9a-zA-Z]{1,5}_[\w-]{20}"), 0),
    ("npm-token", ("npm_",), re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), 0),
    ("sendgrid-key", ("SG.",), re.compile(r"\bSG\.[A-Za-z0-9=_.-]{66}"), 0),
    ("twilio-key", ("SK",), re.compile(r"\bSK[0-9a-fA-F]{32}\b"), 0),
    ("shopify-token", ("shp",), re.compile(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"), 0),
    ("digitalocean-token", ("_v1_",), re.compile(r"\bdo[opr]_v1_[a-f0-9]{64}"), 0),
    ("databricks-token", ("dapi",), re.compile(r"\bdapi[a-f0-9]{32}(?:-\d)?\b"), 0),
    ("huggingface-token", ("hf_", "api_org_"), re.compile(r"\b(?:hf|api_org)_[a-zA-Z]{34}\b"), 0),
    ("pypi-token", ("pypi-AgEIcHlwaS5vcmc",), re.compile(r"pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}"), 0),
    ("vault-token", ("hvs.", "hvb."), re.compile(r"\bhv[sb]\.[\w-]{90,300}"), 0),
    ("pulumi-token", ("pul-",), re.compile(r"\bpul-[a-f0-9]{40}\b"), 0),
    ("rubygems-token", ("rubygems_",), re.compile(r"\brubygems_[a-f0-9]{48}\b"), 0),
    ("doppler-token", ("dp.pt.",), re.compile(r"\bdp\.pt\.[A-Za-z0-9]{43}"), 0),
    ("linear-key", ("lin_api_",), re.compile(r"\blin_api_[A-Za-z0-9]{40}"), 0),
    ("grafana-token", ("glc_", "glsa_", "eyJrIjoi"), re.compile(
        r"\bglc_[A-Za-z0-9+/]{32,400}={0,3}|\bglsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}|\beyJrIjoi[A-Za-z0-9]{70,400}={0,3}"), 0),
    ("planetscale-token", ("pscale_",), re.compile(r"\bpscale_(?:tkn|oauth|pw)_[\w=.-]{32,64}"), 0),
    ("square-token", ("sq0atp-", "sq0csp-"), re.compile(r"\bsq0(?:atp|csp)-[\w-]{22,60}"), 0),
    ("age-secret-key", ("AGE-SECRET-KEY-1",), re.compile(r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"), 0),
    ("sk-key", ("sk-",), re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), 0),
    ("jwt", ("eyJ",), re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), 0),
    ("url-credentials", ("://",), re.compile(
        r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@'\"<>]+:([^\s/@'\"<>]+)@"), 1),
    # password = "literal", "api_key": 'literal', token: str = b"literal".
    # The keyword must end the identifier: token_type and password_prompt are not secrets.
    ("assignment", (), re.compile(
        rf"(?i){KEYWORD}[\"']?(?:[ \t]*:[ \t]*[\w.\[\]|, ]+?)?[ \t]*(?:=>|:=|=|:)\s*"
        rf"[bfru]{{0,2}}[\"']([^\"'\s]{{8,}})[\"']"), 1),
    # Unquoted: DB_PASSWORD=x (.env), password: x (YAML), db.password=x (properties),
    # "- API_KEY=x" (compose).
    ("bare-assignment", (), re.compile(
        rf"(?im)^[ \t]*(?:-[ \t]+|export[ \t]+)?(?P<key>[\w.-]*{KEYWORD})[ \t]*[=:][ \t]*"
        # The line may end with a comment and with CR: git keeps CRLF in -text files.
        rf"(?P<value>[^\s\"'#]{{8,}})(?:[ \t]+#[^\r\n]*|[ \t]*)\r?$"), "value"),
    # Authorization: Basic dXNlcjpwYXNz..., Bearer <opaque token>.
    ("auth-header", ("asic ", "earer ", "ASIC ", "EARER "), re.compile(
        r"(?i)\b(?:basic|bearer)[ \t]+([A-Za-z0-9+/_.~-]{20,}={0,2})"), 1),
    # password2 = "literal", password_confirmation: "literal".
    ("assignment-suffixed", (), re.compile(
        rf"(?i){KEYWORD}(?:\d{{1,2}}|_confirm(?:ation)?|_b64|_base64)[\"']?[ \t]*(?:=>|:=|=|:)\s*"
        rf"[bfru]{{0,2}}[\"']([^\"'\s]{{8,}})[\"']"), 1),
    # Passwords of 4-7 characters, quoted and unquoted. Passwords only: a short token is rare,
    # a short word after `token:` is not.
    ("short-password", (), re.compile(
        r"(?i)(?<![a-z])(?P<key>\w*(?:passw(?:or)?d|passwd|pwd))[\"']?[ \t]*(?:=>|:=|=|:)\s*[\"'](?P<value>[!-~]{4,7})(?<![:.])[\"']"), "value"),
    ("short-password-bare", (), re.compile(
        r"(?im)^[ \t]*(?:-[ \t]+|export[ \t]+)?(?P<key>[\w.-]*(?:passw(?:or)?d|passwd|pwd))[ \t]*[=:][ \t]*"
        r"(?P<value>[^\s\"'#,;(){}\[\]<>]{4,7})[ \t]*\r?$"), "value"),
    # password: changeme, DB_PASSWORD=changemeplease - letters only, in one case.
    ("bare-word", (), re.compile(
        rf"(?im)^[ \t]*(?:-[ \t]+|export[ \t]+)?(?P<key>[\w.-]*{KEYWORD})(?:=|:[ \t]+)(?P<value>[A-Za-z]{{8,}})[ \t]*\r?$"), "value"),
    # ... -e MYSQL_ROOT_PASSWORD=x ..., API_KEY=x \ : an upper-case variable anywhere in a line.
    ("env-inline", ("=",), re.compile(
        rf"(?<![\w$.-])(?P<key>[A-Z][A-Z0-9_]*{KEYWORD.upper()})=(?P<value>[^\s\"'`$<>{{}}%\[\]()|;,&\\]{{6,}})"), "value"),
    # ?token=x, &api_key=x with a value that is not a plain word.
    ("url-parameter", ("?", "&"), re.compile(
        r"(?i)[?&]\w*(?:token|secret|password|passwd|api_?key)=((?=[\w%.~+/=-]*\d|[\w%.~+/=-]*[a-z][\w%.~+/=-]*[A-Z]|[\w%.~+/=-]*[A-Z][\w%.~+/=-]*[a-z])[\w%.~+/=-]{12,})"), 1),
    # Any name ending in "key" with 32+ hex digits or 40+ base64 characters.
    ("key-material", (), re.compile(
        r"(?i)(?<![\w.-])(?P<key>[\w.-]*key)[\"']?[ \t]*[=:][ \t]*[\"']?(?P<value>(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{32,}"
        r"|(?=[A-Za-z0-9+/]*\d)(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[A-Z])[A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/])"), "value"),
    # --password x, --token=x, openssl pass:x, curl -u user:x.
    ("command-line", ("--", "pass:", "-u "), re.compile(
        r"(?i)(?:--(?:password|passwd|token|secret|api-key)(?:=|[ \t]+)[\"']?|\bpass:|(?:--user|-u)[ \t]+[\"']?[\w.@-]+:)"
        r"([^\s\"'<>${}\[\]()|;,%/]{5,})"), 1),
]
# Rules whose value is free text and therefore may be a template instead of a literal.
FREE_TEXT = {"url-credentials", "assignment", "bare-assignment", "auth-header", "assignment-suffixed",
             "short-password", "short-password-bare", "bare-word", "env-inline", "url-parameter", "command-line"}
# Placeholder shapes, not characters: "Pa$$w0rd" is a password, "${DB_PASS}" is not.
PLACEHOLDER = re.compile(
    r"\$\{[^}]*\}|^\$\w+$|\{\{.*\}\}|\{[\w.!:]*\}|%\(\w+\)s|%s|^<.*>$|^[xX*.#_-]+$"
    # These describe the whole value: inside a longer one ("p%40ss%2Fw0rd%21") they prove nothing.
    r"|^\$\w*\(.*\)[:.]?$|^#\{|^%[A-Za-z_]\w*%$|^(.)\1+$")
# A value that is one of these words stands for a secret instead of being one.
NOT_VALUE = frozenset("""password passwd pass pwd secret token redacted undefined null none nil true false
    string str text bool boolean int object any value yes no empty blank required optional example default
    unknown invalid mypassword yourpassword username""".split())
# keystore.password, ssh-privatekey, Access-Token: the name of a setting, not its value.
# The keyword must be the whole last segment: "mysecretpassword" is a password.
SETTING_NAME = re.compile(rf"(?i)^[a-z]+(?:[._-][a-z]+)*[._-]{KEYWORD}s?$")
# An unquoted value that is a call, an index or a bare name is code, not a literal.
# An optional type (`token: String?,`) is code too, but only for known type names:
# any other word ending in "?" may be a password.
CODE = re.compile(r"[()\[\]]|^[&@!?]|\{$|->|::|^0x[0-9A-Fa-f]+[,;]?$|^[A-Za-z_][A-Za-z_.]*[,;]?$"
                  r"|^(?:String|Substring|Data|Int|UInt|Bool|Double|Float|URL|UUID|Date|Any)\?[,;]?$")


# Key material anywhere after the header, whatever joins them (a line break, quotes, a comma,
# "." or "+", a call): 20+ base64 characters, not all letters - that would be an identifier.
# Fails towards reporting: only a tail with nothing of this kind is taken for plain code.
KEY_BODY = re.compile(r"(?<![A-Za-z0-9+/=])(?=[A-Za-z0-9+/=]*[0-9+/])[A-Za-z0-9+/=]{20,}")


def same_name(key, value):
    """`self.maxToken = maxToken`, `maxToken: other.maxToken,`: a field copied by name, not a literal."""
    # Exactly the same name, optionally behind `owner.`: "password=password123" is still a literal.
    return value.rstrip(",;").rsplit(".", 1)[-1] == key.rsplit(".", 1)[-1]


# KAS-ECC-CDH_B-409_C5, DEFAULT_PASSWORD, ALICE_sect571r1: a reference to a named thing.
# Segments are short: a prefixed token (GOCSPX-..., PMAK-..., NRAK-...) has a long one and stays reported.
CONSTANT_NAME = re.compile(r"^[A-Z]{2,}[A-Za-z0-9]{0,14}(?:[_-][A-Za-z0-9]{1,16})+$")


def patterned(value):
    """000102030405..., 0b0b0b0b..., 0123456789abcdef...: a test vector, not key material."""
    if len(set(value.lower())) <= 4:
        return True
    try:
        data = bytes.fromhex(value)
    except ValueError:
        return False
    steps = sum(1 for a, b in zip(data, data[1:]) if (b - a) % 256 in (0, 1, 255, 16, 17))
    return steps * 2 >= len(data)


def fingerprint(key, value):
    """Keyed, so a weak password cannot be guessed back from the report."""
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]


def find(text):
    """Yields (offset, rule, value); overlapping findings are reported once."""
    taken = []
    for rule, needles, pattern, group in RULES:
        if needles and not any(n in text for n in needles):
            continue
        for m in pattern.finditer(text):
            value, (start, end) = m.group(group), m.span(group)
            if rule in FREE_TEXT and (PLACEHOLDER.search(value) or value.casefold().rstrip(".:,;!") in NOT_VALUE):
                continue
            if rule == "bare-assignment" and (CODE.search(value) or same_name(m.group("key"), value)):
                continue
            if rule in ("bare-assignment", "env-inline") and CONSTANT_NAME.search(value):
                continue
            # Not for a URL: the place between ":" and "@" is always a credential.
            if rule in FREE_TEXT and rule not in ("auth-header", "url-credentials") and SETTING_NAME.search(value):
                continue
            if rule in ("bare-word", "short-password-bare", "env-inline", "short-password") and same_name(m.group("key"), value):
                continue
            if rule == "bare-word" and not (value.islower() or value.isupper()):
                continue
            # Only a recognisable stand-in is skipped, and only in CamelCase (YourToken, MyApiKey):
            # after VAR= any other letters may be the secret itself, "mysecretpassword" included.
            if rule == "env-inline" and re.fullmatch(
                    r"[A-Z_]+|[~.]?/.*|(?:[Yy]our|[Mm]y|[Ss]ome|[Tt]he|[Ee]xample|[Dd]ummy|[Ii]nsert|[Ss]ample|[Ff]ake)"
                    r"(?:[A-Z][a-z]+){0,3}(?:Token|Key|Secret|Password|Passwd|Pwd|Value)", value):
                continue
            if rule == "short-password" and re.search(
                    r"(?i)label|title|hint|prompt|placeholder|message|msg|text|error|forgot|change|reset|^no|invalid|wrong",
                    m.group("key")):
                continue
            if rule == "key-material" and ("pub" in m.group("key").lower() or patterned(value)):
                continue
            # A header in the middle of a line is a key only if key material follows somewhere:
            # code that merely mentions the header, such as .replace(/-----BEGIN PRIVATE KEY-----/, ""),
            # goes on with more code instead.
            if rule == "private-key" and start and text[start - 1] != "\n" and not KEY_BODY.search(
                    value.split("-----", 2)[-1]):
                continue
            if any(start < e and s < end for s, e in taken):
                continue
            taken.append((start, end))
            yield start, rule, value


def secret_problems(files, key, allowed=(), shown=None):
    """files: {path: text}. One line per distinct secret; empty means clean.

    `shown` maps a path to the name the reader knows it by.
    """
    allowed, hits = set(allowed), []
    for path, text in files.items():
        for offset, rule, value in find(text):
            mark = fingerprint(key, value)
            if mark not in allowed:
                where = f"line {text.count(chr(10), 0, offset) + 1} [{rule}]"
                hits.append((f"possible secret {mark}", (shown or {}).get(path, path), where))
    lines = grouped(hits)
    if lines:
        # Deliberately no advice on how to keep a secret in the code and still export:
        # the finding is the problem, and the tool does not help to live with it.
        lines.append("a secret does not belong in code: move it out of the repository and replace "
                     "(rotate) it; only if a finding is not a secret, list its fingerprint in allow_secret")
    return lines
