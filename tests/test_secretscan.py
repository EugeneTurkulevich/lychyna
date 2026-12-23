import re

import pytest

from lychyna.codebook import Codebook, Entity, Stop
from lychyna.scan import leaks
from lychyna.secretscan import find, fingerprint, secret_problems
from lychyna.workflow import export, verify
from test_workflow import commit, env  # noqa: F401  (fixture)

KEY = b"k" * 32
# Assembled at run time so that no scanner, ours included, sees a token in this file.
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GITHUB = "ghp_" + "a1B2" * 9
JWT = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJl"])
PEM = "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEow\n-----END RSA PRIVATE " + "KEY-----\n"
SECRETS = [
    ("private-key", PEM),
    ("aws-access-key", f"key_id = {AWS}\n"),
    ("github-token", f"curl -H 'Authorization: {GITHUB}'\n"),
    ("slack-token", "xox" + "b-123456789012-abcdefghij\n"),
    ("google-api-key", "AIza" + "B" * 35 + "\n"),
    ("stripe-key", "sk_" + "live_" + "a1" * 12 + "\n"),
    ("sk-key", "sk-" + "ant-" + "a1b2" * 8 + "\n"),
    ("jwt", f"Bearer {JWT}\n"),
    ("url-credentials", "DSN = 'postgres://app:hunter2hunter2@db.internal:5432/main'\n"),
    ("url-credentials", "CACHE = 'redis://:hunter2hunter2@cache.internal:6379/0'\n"),
    ("assignment", 'db_password = "hunter2hunter2"\n'),
    ("assignment", "{\"apiKey\": \"0123456789abcdef\"}\n"),
    ("assignment", "client_secret: 'q9w8e7r6t5y4'\n"),
    ("assignment", "SECRET_KEY = 'django-insecure-0123456789'\n"),
    ("assignment", "password: str = 'hunter2hunter2'\n"),
    ("assignment", "token = b'hunter2hunter2'\n"),
    ("assignment", "password = 'Pa$$w0rd!2024'\n"),
    ("bare-assignment", "export DB_PASSWORD=hunter2hunter2\n"),
    ("bare-assignment", "PASSWORD=hunter2hunter2\n"),
    ("bare-assignment", "export API_KEY=0123456789abcdef\n"),
    ("bare-assignment", "db:\n  password: hunter2hunter2\n"),
    ("bare-assignment", "environment:\n  - DB_PASSWORD=hunter2hunter2\n"),
    ("bare-assignment", "db.password=hunter2hunter2\n"),
    ("bare-assignment", "AUTH_TOKEN=Pa$$w0rd!2024\n"),
    ("bare-assignment", "password=password123\n"),
    ("bare-assignment", "password: Welcome!\n"),
    ("bare-assignment", "password: CorrectHorse?\n"),
    ("bare-assignment", "DB_PASSWORD=hunter2hunter2\r\nNEXT=1\r\n"),
    ("bare-assignment", "DB_PASSWORD=hunter2hunter2  # production\n"),
    ("bare-assignment", "password: hunter2hunter2 # rotate me\r\n"),
    ("assignment", "password = 'hunter2hunter2'\r\n"),
    ("private-key", "-----BEGIN PRIVATE " + "KEY-----\n" + "MIIEvQ\n" * 3000),
    ("private-key", 'pem = "-----BEGIN PRIVATE ' + 'KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n"\n'),
    ("private-key", 'String pem = "-----BEGIN PRIVATE ' + 'KEY-----\\n" +\n    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";\n'),
    ("private-key", "private_key: |\n  -----BEGIN PRIVATE " + "KEY-----\n  MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"),
    ("private-key", '#   key: "-----BEGIN RSA PRIVATE ' + 'KEY-----\n#     MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n'),
    ("private-key", 'k = "-----BEGIN RSA PRIVATE ' + 'KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,3E17\n\n'
                    'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n'),
    ("private-key", 'keys = ["-----BEGIN PRIVATE ' + 'KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "-----END"]\n'),
    ("private-key", "$k = '-----BEGIN PRIVATE " + "KEY-----' . 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC';\n"),
    ("private-key", 'sb.append("-----BEGIN PRIVATE ' + 'KEY-----").append("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC");\n'),
    ("private-key", "+-----BEGIN PRIVATE " + "KEY-----\n+MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"),
    ("auth-header", "curl -H 'Authorization: Basic " + "dXNlcjpodW50ZXIy" + "aHVudGVyMg==" + "'\n"),
    ("auth-header", "Authorization: Bearer " + "q9W8e7R6" * 4 + "\n"),
    ("assignment-suffixed", "password2 = 'hunter2hunter2'\n"),
    ("assignment-suffixed", 'password_confirmation: "hunter2hunter2"\n'),
    ("short-password", "password = 'hunt3r'\n"),
    ("short-password-bare", "DB_PASSWD=hunt3r\n"),
    ("short-password-bare", "  password: hunter\n"),
    ("bare-word", "password: changeme\n"),
    ("bare-word", "DB_PASSWORD=changemeplease\n"),
    ("env-inline", "docker run -e MYSQL_ROOT_PASSWORD=hunter2hunter2 -d mysql\n"),
    ("url-parameter", "GET /hook?token=" + "dSrkceWbBHVj68GL" + "&team=1\n"),
    ("key-material", "Key = " + "9f86d081884c7d65" + "9a2feaa0c55ad015" + "\n"),
    ("command-line", "mysql --password=hunter2hunter2 -h db\n"),
    ("command-line", "curl -u admin:hunter2hunter2 http://db.test/\n"),
    # Filters must not excuse a real value that merely contains a placeholder shape.
    ("url-credentials", "DSN = 'postgres://app:p%40ss%2Fw0rd%21@db.internal/main'\n"),
    ("url-credentials", "DSN = 'postgres://app:my-secret-token@db.internal/main'\n"),
    ("assignment", "password = 'mysecretpassword'\n"),
    ("assignment", "password = 'abcxxxxxxxx$(9'\n"),
    ("bare-assignment", "DB_PASSWORD=ab***cd%USER%ef12\n"),
    ("google-oauth-secret", "CLIENT_SECRET=" + "GOCSPX-" + "a1B2c3D4e5F6g7" * 2 + "\n"),
    ("postman-key", "API_KEY=" + "PMAK-" + "0a1b2c3d" * 3 + "-" + "0a1b2c3d4e" * 3 + "0a1b" + "\n"),
    ("newrelic-key", "API_KEY=" + "NRAK-" + "A1B2C3D4E" * 3 + "\n"),
    ("newrelic-key", "x: " + "NRAK-" + "a1b2c3d4e" * 3 + "\n"),
    ("postman-key", "x: " + "PMAK-" + "0A1B2C3D" * 3 + "-" + "0A1B2C3D4E" * 3 + "0A1B" + "\n"),
    ("google-oauth-secret", "x: " + "GOCSPX-" + "a1B2c3D4" * 4 + "\n"),
    ("aws-access-key", "id = " + "ABIA" + "ABCDEFGHIJKLMNOP" + "\n"),
    ("slack-token", "xapp" + "-1-A0B1C2D3E4F-1234567890123-" + "a1b2c3d4" * 4 + "\n"),
    ("slack-token", "https://hooks.slack" + ".com/services/" + "T0A1B2C3D/B0A1B2C3D/" + "a1B2c3D4" * 3 + "\n"),
    ("stripe-key", "sk_" + "test_" + "a1" * 12 + "\n"),
    ("gitlab-token", "x: " + "glpat" + "-" + "a1B2c3D4e5" * 2 + "\n"),
    ("npm-token", "//registry.npmjs.org/:_authToken=" + "npm" + "_" + "a1B2c3D4e5F6" * 3 + "\n"),
    ("sendgrid-key", "x: " + "SG" + "." + "a1B2c3D4e5F" * 2 + "." + "a1B2c3D4e5F" * 3 + "a1B2c3D4e5\n"),
    ("twilio-key", "x: " + "SK" + "0a1b2c3d" * 4 + "\n"),
    ("shopify-token", "x: " + "shpat" + "_" + "0a1b2c3d" * 4 + "\n"),
    ("digitalocean-token", "x: " + "dop" + "_v1_" + "0a1b2c3d" * 8 + "\n"),
    ("databricks-token", "x: " + "dapi" + "0a1b2c3d" * 4 + "\n"),
    ("huggingface-token", "x: " + "hf" + "_" + "aBcDeFgHiJkLmNoPq" * 2 + "\n"),
    ("pypi-token", "x: " + "pypi-" + "AgEIcHlwaS5vcmc" + "a1B2c3D4e5" * 6 + "\n"),
    ("vault-token", "x: " + "hvs" + "." + "a1B2c3D4e5" * 10 + "\n"),
    ("pulumi-token", "x: " + "pul" + "-" + "0a1b2c3d" * 5 + "\n"),
    ("rubygems-token", "x: " + "rubygems" + "_" + "0a1b2c3d" * 6 + "\n"),
    ("doppler-token", "x: " + "dp" + ".pt." + "a1B2c3D4e5" * 4 + "a1B\n"),
    ("linear-key", "x: " + "lin" + "_api_" + "a1B2c3D4e5" * 4 + "\n"),
    ("grafana-token", "x: " + "glsa" + "_" + "a1B2c3D4" * 4 + "_" + "0a1b2c3d" + "\n"),
    ("planetscale-token", "x: " + "pscale" + "_tkn_" + "a1B2c3D4" * 5 + "\n"),
    ("square-token", "x: " + "sq0atp" + "-" + "a1B2c3D4e5F" * 2 + "\n"),
    ("age-secret-key", "AGE-SECRET" + "-KEY-1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" + "QPZRY9X8GF2TVDW0S3JN54KHCE" + "\n"),
    ("bare-assignment", "API_KEY=ADMIN-a1B2c3D4e5F6g7H8i9J0\n"),
    ("env-inline", "docker run -e MYSQL_ROOT_PASSWORD=CorrectHorseBattery -d mysql\n"),
    ("env-inline", "export API_TOKEN=kXqPzRtYwLmNbVcD\n"),
    ("env-inline", "docker run -e MYSQL_ROOT_PASSWORD=mysecretpassword -d mysql\n"),
]
HARMLESS = """
password = ""
password = os.environ["DB_PASSWORD"]
password = getpass.getpass()
DB_PASSWORD=${DB_PASSWORD}
API_TOKEN=settings.token
token = "{{ vault_token }}"
api_key = "<your key>"
password_prompt = "Enter the password: "
token_type = "bearer-token"
if password == "": pass
url = "https://example.test/a:b/c@d"
url = "postgres://user:${PASS}@host/db"
secret = "xxxxxxxxxxxx"
connect(user=user, password=password,
        token=self.token)
password: Optional[str] = None
token: bytes
token = tokens[0]
token = f"{prefix}{value}"
header = "Bearer %s" % token
API_KEY=$API_KEY
password: <password>
        self.cb1MillisecondsPerToken = cb1MillisecondsPerToken
            cb2MillisecondsPerToken: value.cb2MillisecondsPerToken,
                                      token: String?,
PrivateKey=KAS-ECC-CDH_B-409_C5
PASSWORD=DEFAULT_PASSWORD
STATUS_INVALID_TOKEN = 0xC0000465,
token: &v3.Token{
pwd = conn->proxypasswd;
access_token: @shop.token,
Key = 000102030405060708090a0b0c0d0e0f
Key = 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b
"public-key": "1eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2"
auth_token = "test-token"
KEYSTORE_PASSWORD = "keystore.password"
password: undefined
password: Password
"password": "Parol:",
url = "mysql://user:password@localhost/db"
url = "ws://127.0.0.1:#{@port}/ws"
header = "Bearer authentication"
mysqladmin --password=%MYSQL_PASSWORD% create db
export GITHUB_TOKEN=YourToken
PORKBUN_API_KEY=yyyyyy
curl "https://api.test/auth?token=TOKEN_HERE&pretty=1"
"""
HARMLESS += 'PKCS1_HEADER = "-----BEGIN RSA PRIVATE ' + 'KEY-----";\n'
HARMLESS += ('const body = pem.replace(/-----BEGIN PRIVATE ' + 'KEY-----/, "").replace(/-----END PRIVATE '
             + 'KEY-----/, "").replace(/\\s+/g, ""); const binaryDerEncodedKeyMaterial = atob(body);\n')


@pytest.mark.parametrize("rule, text", SECRETS)
def test_rule_finds_its_format(rule, text):
    assert [r for _, r, _ in find("x = 1\n" + text)] == [rule]


def test_harmless_code_is_not_reported():
    assert not list(find(HARMLESS))


def test_report_is_grouped_and_never_shows_the_value():
    files = {"a.py": 'x = 1\npassword = "hunter2hunter2"\n', "b.env": "DB_PASSWORD=hunter2hunter2\n",
             "c.py": f"k = '{AWS}'\n"}
    problems = secret_problems(files, KEY)
    assert len(problems) == 3  # two distinct secrets and the hint
    text = "\n".join(problems)
    assert "hunter2" not in text and AWS not in text
    assert "2 hits in 2 files: a.py: line 2 [assignment]; b.env: line 1 [bare-assignment]" in text
    mark = fingerprint(KEY, "hunter2hunter2")
    assert mark in text and mark != fingerprint(b"other" * 8, "hunter2hunter2")
    assert len(secret_problems(files, KEY, [mark])) == 2
    assert not secret_problems(files, KEY, [mark, fingerprint(KEY, AWS)])


@pytest.mark.parametrize("rule, text", SECRETS)
def test_export_refuses_a_secret(env, rule, text):
    r, m, v = env
    (r / "conf.txt").write_text(text)
    commit(r)
    with pytest.raises(Stop, match=re.escape(f"[{rule}]")) as stop:
        export(r, m, v)
    assert "conf.txt" in str(stop.value)  # the real name: export talks to the human
    assert not any(part in str(stop.value) for part in ("hunter2", AWS, GITHUB, "MIIEow"))
    assert not m.exists() and not (v / "manifest.json").exists()


def test_allowed_fingerprint_and_withheld_file_unblock(env):
    r, m, v = env
    (r / "conf.txt").write_text('password = "hunter2hunter2"\n')
    (r / "prod.key").write_text(PEM)  # withheld by the default list: never scanned, never exported
    commit(r)
    with pytest.raises(Stop) as stop:
        export(r, m, v)
    mark = re.search(r"secret ([0-9a-f]{12}):", str(stop.value)).group(1)
    policy = v / "policy.toml"
    policy.write_text(f'allow_secret = ["{mark}"]\n' + policy.read_text())
    assert "prod.key" in export(r, m, v)["withheld"]
    assert (v / "fingerprint.key").stat().st_mode & 0o777 == 0o600
    verify(m, v)
    (m / "notes.txt").write_text(f"token: '{GITHUB}'\n")
    with pytest.raises(Stop, match="notes.txt"):
        verify(m, v)


def test_name_report_has_one_line_per_distinct_word():
    book = Codebook([Entity(("arc",), "word", ("gudep",))])
    files = {f"f{i}.py": "search(x)\nSearch = archive\nmonarch\n" for i in range(5)}
    lines = leaks(book, files, [])
    assert lines[0].startswith("20 name hits, 3 distinct words")
    assert lines[1] == "'search': 10 hits in 5 files, e.g. f0.py: line 1; f0.py: line 2; f1.py: line 1"
    assert [line.split(":")[0] for line in lines[2:]] == ["'archive'", "'monarch'"]
    assert leaks(book, files, ["search", "archive", "monarch"]) == []
    assert leaks(book, {"arc.py": ""}, []) == ["'arc': 1 hit in 1 file: arc.py: path"]


def test_export_reports_real_paths_and_verify_mirror_paths(env):
    r, m, v = env
    (r / "blue_river/conf.py").write_text('password = "hunter2hunter2"\nx = "monarch"\n')
    commit(r)
    with pytest.raises(Stop) as stop:
        export(r, m, v)
    assert str(stop.value).count("blue_river/conf.py: line") == 2
    assert "tarno_vokel" not in str(stop.value)
