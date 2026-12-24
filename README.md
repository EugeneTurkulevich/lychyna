# lychyna

A masked mirror of a git project for a cloud coding agent, and the way back for its changes.

*Lychyna* (личина) is a Ukrainian word for a mask or a guise: the face something wears in
front of strangers.

```
real project  ──export──▶  masked mirror  ──(agent works here)──▶  verify  ──import──▶  branch in the real project
                 names replaced, files withheld,                     same checks        real names restored,
                 leaks and secrets stop the export                    again              you review and merge
```

`lychyna` copies the committed state of a repository into a separate folder where project,
product and people names are replaced by invented words, chosen files are left out, and
chosen modules are replaced by signature-only stand-ins. A cloud agent works in that folder.
Its changes come back into the real repository as a separate branch with the real names
restored. Everything that knows the real names stays in a *vault* outside both folders.

> **Status: prototype.** The full cycle works and is covered by 431 tests, but read
> [What this does not do](#what-this-does-not-do) before you point it at a private
> project. Name replacement does not hide what the code is about, and the secret scanner
> finds roughly half of real secrets. The last check before a mirror leaves your machine
> is a person reading it.

## Contents

- [Why](#why)
- [How it works](#how-it-works)
- [Install and run](#install-and-run)
- [A first export, step by step](#a-first-export-step-by-step)
- [The policy file](#the-policy-file)
- [Commands](#commands)
- [What is checked automatically](#what-is-checked-automatically)
- [When a command refuses](#when-a-command-refuses)
- [Withheld logic: stand-ins](#withheld-logic-stand-ins)
- [Data instead of code](#data-instead-of-code)
- [Names that are also ordinary words, and other alphabets](#names-that-are-also-ordinary-words-and-other-alphabets)
- [Encrypting the vault](#encrypting-the-vault)
- [A document of rules](#a-document-of-rules)
- [Hints from a local model](#hints-from-a-local-model)
- [What was measured](#what-was-measured)
- [What this does not do](#what-this-does-not-do)
- [Development](#development)
- [License](#license)

## Why

A cloud coding agent needs the code to work on it. Often the code itself is not the
sensitive part: the names in it are (the client, the product, the people, the internal
hosts), together with a handful of files and one or two modules whose rules are the
business. `lychyna` lets the agent have the rest.

It is built on a few decisions:

- **Fail closed.** Any check that does not pass stops the command. No mirror is written,
  no branch is created.
- **Reversible or nothing.** Every exported file must turn back into its original byte
  for byte, or the export is refused.
- **Secrets are not masked.** A secret found in the code stops the export. The tool will
  not help keep one in a repository.
- **The human merges.** Import creates a branch. It never touches your working tree,
  your index or your current branch.
- **Local.** `export`, `verify` and `import` need no network and are meant to run with
  none.

## How it works

Three places, all separate folders:

| Place | What it holds | Who sees it |
|---|---|---|
| **Project** | Your real git repository | You |
| **Mirror** | A fresh git repository with one commit: masked files | The agent |
| **Vault** | `policy.toml`, the map of real names to stand-ins, the state of the active export, an audit log, your hand-written stand-ins | You; can be encrypted |

**Export** reads the committed state (git objects, not the working directory, so an
ignored `.env` cannot slip in). Binary files, files that are not UTF-8, symlinks,
files that are secrets as a whole and anything matched by `withhold` are not exported and
are listed. Text files are masked. Before anything is written, the round trip is checked
byte for byte, path collisions are checked, and the result is searched for leaks and
secrets. Then the mirror is created as a new git repository with a neutral author.

**Verify** runs the same leak search on the mirror after the agent has worked in it.

**Import** is a three-way merge of the exported base, your project and the unmasked
mirror. It builds a branch `lychyna/import-<commit>` from the recorded base commit that
contains only the files the agent changed. The mirror's own git configuration is never
used: the agent could have changed it, and git configuration can run commands.

Stand-ins for names are invented pronounceable words (`BlueRiver` → `TarnoVokel`), kept
in the vault and stable across exports, in every spelling the name has:
`BlueRiver`, `blue_river`, `BLUE-RIVER`, `blueRiver`, `blue river`.

## Install and run

Requirements: `git`, and either Docker or Python 3.11+.

### Docker (recommended)

Nothing is installed on the host and the tool runs without network access.

```sh
docker build -t lychyna .

run() { docker run --rm --network none \
          -v "$PROJECT:/r" -v "$MIRROR:/m" -v "$VAULT:/v" lychyna "$@"; }

run export --project /r --mirror /m --vault /v
run verify --mirror /m --vault /v
run status --vault /v
# ... the agent works in $MIRROR ...
run import --project /r --mirror /m --vault /v     # creates the branch lychyna/import-*
```

Read-only commands can mount the project read-only (`-v "$PROJECT:/r:ro"`).

### pip

```sh
pip install .
lychyna export --project ~/src/app --mirror ~/mirrors/app --vault ~/vaults/app
```

The project, the mirror and the vault must be three folders none of which is inside
another; the commands check this.

## A first export, step by step

1. **Create a vault folder** outside the project and write `policy.toml` in it with the
   names you know must not leave (see [The policy file](#the-policy-file)).
2. **Run `preflight`.** It rehearses the export on a copy of the vault and prints one
   numbered list of things to decide: what the export would refuse, what the secret
   scanner reports, which identifying values the rules leave visible, which exported
   files talk about a stubbed module, and the warnings the export will print. Nothing is
   written.
   ```sh
   run preflight --project /r --vault /v
   ```
3. **Decide each point**: add an entity, allow a chance match, withhold a file, move a
   secret out of the repository. Run `preflight` again until it says
   `export would pass`.
4. **Optionally ask a local model** for names you forgot (`suggest`) and for lines that
   look like secrets (`suspect`).
5. **Export, and read the mirror once.** No check finds a fact about a hidden name that
   is told in words ("the icon shows the first letter of the name, S").
6. **Let the agent work in the mirror**, then `verify` and `import`, review the branch and
   merge it yourself.

## The policy file

`<vault>/policy.toml`, written by hand. Unknown keys are refused.

```toml
document_read = "2a6a05b0"        # only with a document of rules: its reading is confirmed
allow = ["search", "archive"]     # words where a match is a coincidence
withhold = ["contracts/*"]        # never exported
allow_secret = ["3a65d47a4ea2"]   # a fingerprint from the report: this is not a secret

[[entity]]
words = ["blue", "river"]         # BlueRiver, blue_river, BLUE-RIVER, ...

[[entity]]
words = ["arc"]
mode = "word"                     # only as a separate word of an identifier

[[entity]]
words = ["gturbo"]
spellings = ["GTurbo"]            # irregular capitalisation is listed explicitly

[[literal]]
text = "41.20637"                 # an exact string: a number, an id; as a whole word only
[[literal]]
text = "depot12b"
inside = true                     # also inside longer identifiers (depot12bPlan)

[[stub]]
path = "billing/pricing.py"       # the logic stays home; the mirror gets a stand-in
with = ["tests/test_pricing*.py"] # files that stay home together with it

[[shift]]
files = ["trips/*.json"]          # coordinates in these files move by a secret offset
keys = ["lat", "lon"]             # optional: numbers under these JSON keys move at any precision

[[settled]]
id = "3fa91c"                     # a requirement of the document of rules, by the id `brief` prints
how = "pricing.py is behind a stub, its tests stay home"
```

| Key | Meaning |
|---|---|
| `allow` | Words that look like a hidden name by chance. A word listed here is not reported as a leak. |
| `withhold` | File patterns that are never exported. |
| `allow_secret` | Fingerprints of scanner findings you have judged to be false alarms. A fingerprint is meaningful only for this vault; the value itself is never printed. |
| `[[entity]]` | A name to hide, as a list of its words. `mode` is `name` (default: everywhere, also inside longer identifiers), `word` (only the word itself) or `capital` (only where it is written as a name; see [below](#names-that-are-also-ordinary-words-and-other-alphabets)). `spellings` lists irregular capitalisations. `pseudo` fixes the stand-in instead of letting the tool invent one. |
| `[[literal]]` | An exact string to hide. It is replaced by a string of the same shape (digit for digit, letter for letter) so that format checks in the code keep working. Each spelling is listed separately. |
| `[[stub]]` | A file whose content stays home. The mirror gets the stand-in you put in `<vault>/stubs/<same path>`. `with` lists files that stay home with it. |
| `[[shift]]` | Data files whose coordinates move by one secret offset kept in the vault. |
| `document_read` | Your confirmation that the requirements `brief` took from a document of rules were compared with the document. See [A document of rules](#a-document-of-rules). |
| `[[settled]]` | Your answer to a requirement of that document which no rule can show to be met: `id` names it, `how` says what was done. |

## Commands

Every command takes `--vault`; most take `--project`; `export`, `verify` and `import`
take `--mirror`. `--key` (or the environment variable `LYCHYNA_KEY_FILE`) names the key
file of an encrypted vault.

| Command | What it does | Writes |
|---|---|---|
| `export` | Makes the mirror. `--replace` abandons the previous export. | mirror, vault |
| `verify` | Searches the mirror for leaks after the agent has worked. | nothing |
| `import` | Brings the agent's changes back as a branch. `--accept <fragment>` lets through a fragment that only looks like a damaged stand-in. | a branch in the project, vault |
| `status` | Shows the active export: base commit, exported and withheld counts. | nothing |
| `preflight` | Everything to read before the first export, as one list of decisions. Exit code 1 if the export would be refused. | nothing |
| `scan` | Runs the secret scanner over what would be exported. Exit code 1 on findings. | nothing |
| `identifiers` | Lists coordinates, phone numbers, e-mails, IP addresses, cloud project ids, internal host names, private registries, repository dependencies and package scopes that the rules leave visible. A report only; it also fires on harmless numbers. | nothing |
| `fields --keys label` | Prints the values under a JSON key as ready `[[literal]]` rules. | nothing |
| `stub --path <file>` | Writes the stand-in of a module or a sample of a JSON file into the vault. `--keep <name>` keeps a function whole. | vault |
| `mentions` | For each stubbed module, the exported files that name it, what they take from it, and the files that name those; for a page mounted at an address, the links and buttons that lead to it. | nothing |
| `brief --document <file>` | Asks a local model to split a plain-word document of rules into requirements. | vault |
| `requirements` | Lists the saved requirements and whether each is answered. Exit code 1 while any is open or the reading is not confirmed. | nothing |
| `locate` | Asks a local model which files hold what an open requirement describes. | vault (cache) |
| `suggest` | Asks a local model for names missing from the policy. | vault (cache) |
| `suspect` | Asks a local model for lines that look like a hard-coded secret. | vault (cache) |
| `reviewed` | Remembers the last `suggest` / `suspect` lists as judged (`--names`, `--lines`, `--both`). | vault |
| `keygen` | Creates a key file. | the key file |
| `encrypt` | Encrypts an existing vault. | vault |

`status` prints, for example:

```
base 3f2a91c07b: 108 exported, 2 not exported
```

## What is checked automatically

**On export**

- *Round trip.* `unmask(mask(file))` must equal the file byte for byte.
- *Leaks.* Real names are searched for in the masked text, in paths, and in decoded views
  of the text: percent-encoding, `\u` escapes, JSON escapes, base64, hex, and decomposed
  Unicode.
- *The name in another alphabet.* A hidden Latin name written in Cyrillic, or the other
  way round, is a leak, also with a case ending.
- *Secrets.* Any scanner finding that is not in `allow_secret` stops the export.
- *Rules that match nothing.* A `[[stub]]` path, a `with` pattern or a `[[shift]]` pattern
  that matches no file is refused: a typo there would otherwise export the real file.
- *Path collisions* between masked paths.

**Export warnings** (the export passes, a person should look)

- a hidden name replaced inside the address of somebody else's service, where the
  stand-in breaks the address and shows which word it stands for;
- a hidden name that also stands in lower case inside sentences as an ordinary word;
- a `capital`-mode name at the start of a sentence, where it cannot be told from the word;
- exported files that mention a stubbed module;
- a stand-in whose real file has changed since the stand-in was written;
- shifted coordinates that are easy to guess, short numbers left unshifted;
- uncommitted changes in the project, and an unencrypted vault.

**On import** the command stops if

- unmasking and masking a changed file again does not give the same text (for example,
  the agent wrote a real name);
- a changed line holds a near match of a stand-in or a separate word of one;
- a stand-in file was changed or deleted;
- a file is binary, is a symlink, collides with another path, or would overwrite a file
  that was not exported;
- a shifted coordinate was copied into a file that is not shifted, a number with too few
  decimals was added to a shifted file, or the precision of a coordinate was changed;
- the agent used the stand-in of a literal in a new line (pass `--accept <stand-in>` if
  that is what you want).

## When a command refuses

`export` and `verify` either pass completely or refuse and print one line per decision:

```
STOP: export refused
  'search': 1003 hits in 108 files, e.g. a.py: line 66; b.py: line 149; b.py: line 152
  possible secret 3a65d47a4ea2: 1 hit in 1 file: conf.py: line 256 [assignment]
```

- **A word**: add it as an `[[entity]]`, or to `allow` if the match is a coincidence.
- **A secret**: move it out of the repository and rotate it. If the finding is not a
  secret, add its fingerprint to `allow_secret`.

## Withheld logic: stand-ins

A `[[stub]]` rule keeps a file's content at home. The mirror gets the stand-in from
`<vault>/stubs/<same path>`: the same classes and signatures, no bodies. The stand-in is
masked and checked like any exported file. The agent can read it and call it but not
change it; the real file is not touched on import.

The `stub` command writes the stand-in for you:

```sh
run stub --project /r --vault /v --path worker/pricing.js --keep distanceKm
```

| Input | What stays | What goes |
|---|---|---|
| JavaScript ES module | exported names and signatures | bodies (replaced by `missing()`), values, comments |
| CommonJS module | `require` lines, the `module.exports` name list, function names and parameters | bodies, values, top-level statements with side effects (counted in the report) |
| TypeScript (`.ts`, `.tsx`) | type declarations, imports, signatures with their types | bodies, values (`undefined as any`), default values |
| Python | imports, names and signatures of functions and classes, attribute names | bodies, docstrings, comments, default values, constant values, literals in decorators and annotations |
| JSON | the structure and the keys | see [Data instead of code](#data-instead-of-code) |

`--keep name` (or `--keep Class.method` for Python) keeps a function whole and reports
what it uses and will not find. A line the command does not recognise is not guessed: the
command stops and asks you to write that stand-in by hand. **Read the result before you
add the rule.**

A stand-in hides the code, not the logic. Tests and callers describe what a module does,
often down to its thresholds. `export` warns which exported files mention a stubbed
module, and `mentions` shows where and what they take from it:

```sh
run mentions --project /r --vault /v
```

List the files that feed the module values and check its answers under `with`. If the
same rules also exist somewhere else (a client module and a server copy), each place
needs its own `[[stub]]`; the tool finds the second place only if it imports the first.

## Data instead of code

A repository of data cannot list every coordinate as a literal. There are two ways.

**A sample instead of the file.** For a `.json` file, `stub` writes a sample: the same
structure and keys, two records from every list, every string and number replaced by an
invented one of the same shape. `--keep kind` keeps the real values under the key `kind`
(for enumerations such as a record type). It is then an ordinary `[[stub]]` rule: the
agent sees the schema, not the data, and cannot change the file.

**A coordinate shift.** A `[[shift]]` rule adds one secret offset from the vault to every
number with four or more decimal places in the named files; `import` subtracts it again,
also from new coordinates the agent added there. With `keys = ["lat", "lon"]`, numbers
under those JSON keys move at any precision. Distances and the order of points survive,
so the agent can compute on the data.

A shift hides *where*, not *what*. The shape of a route stays visible, and one recognised
point gives away the offset and with it every other point. If place names stay next to
the points, a shift hides nothing. `export` refuses when the same coordinates stand
unshifted in another exported file, and warns about numbers that are easy to guess.

The `identifiers` command shows which identifying values the current rules leave visible,
and `fields --keys label` turns the values of a JSON key into `[[literal]]` rules. A
literal hides one exact spelling as a whole word: inflected or translated forms of a
place name stay visible, and `export` will stop on them.

## Names that are also ordinary words, and other alphabets

**`mode = "capital"`** is for a one-word name that is also an ordinary word of the
project's own subject (an app called «Садиби», "Estates", about estates). Replacing the
word everywhere puts the stand-in into ordinary sentences, and the reader sees which word
used to be there. In this mode only the word *written as a name* is replaced: in all
capitals, right after an opening quote, bracket or tag, or capitalised in the middle of a
sentence. The lower-case word in prose stays. A capitalised word at the start of a
sentence cannot be told from the ordinary word; it is left, and `export` says how many
such places there are and where. The leak search is wider than the replacement: inside an
identifier, a file name, a host name, a path or a decoded view the word is the name
whatever its case.

**The other alphabet.** If the policy hides `sadyby`, the text «Садиби» is the same name.
Both spellings are reduced to a common "sound", and a whole word that matches a hidden
name of four letters or more stops `export` and `verify` until it is added as an entity
or to `allow`. Case endings are covered (a stem plus up to three letters), except for a
name that has a `capital`-mode entity: that one is an ordinary word in its other cases
too.

## Encrypting the vault

The map of stand-ins, the manifest, the audit log, the caches and the fingerprint key are
encrypted with AES-256-GCM when the commands are given a key file. `policy.toml` stays in
the clear: a person writes it.

```sh
run keygen --key /k/vault.key                 # once; keep the key file OUTSIDE the vault
run export --project /r --mirror /m --vault /v --key /k/vault.key
run encrypt --vault /v --key /k/vault.key     # encrypt a vault that already exists
```

`LYCHYNA_KEY_FILE` can be set instead of `--key`. Without the key, or with another key,
an encrypted vault does not open; a damaged or swapped file stops the command.
**A lost key cannot be recovered:** work from the active mirror can then not be imported,
and the next export gets new stand-ins.

## A document of rules

A project often comes with a document that says, in plain words, what must not be shown
to outsiders. It is derived from the agreement with the customer and written by someone
who knows the agreement and not the code. Such a document is prose, so only a model can
read it; here it is a model running on the same machine, as in
[Hints from a local model](#hints-from-a-local-model). Legal analysis of the agreement
itself is not what this does.

```sh
docker run --rm -v "$PROJECT:/r:ro" -v "$VAULT:/v" -v "$RULES_DIR:/d:ro" lychyna \
  brief --project /r --vault /v --document /d/rules.md --model-url http://host.docker.internal:8080
```

`brief` prints the document split into requirements. The model never writes a rule: a
requirement is kept only if its quote stands in the document (white space and word
endings aside), so each one points at the sentence that states it. The kind of a
requirement says what the tool can do about it:

| Kind | Example | What happens next |
|---|---|---|
| `whole` | "records of real customers never leave the premises" | no rule satisfies it: settle it with the author of the document before any export |
| `name` | "the customer's name, Zorian Bank" | a ready `[[entity]]` or `[[literal]]` rule, with the number of matches in the project |
| `kind` | "addresses of the bank's branches" | `suggest` then also looks for such things; `locate` names files that are about them |
| `logic` | "the way a loan application is scored" | `locate` names the files; they get `[[stub]]` or `withhold` |
| `secret` | "passwords and access keys" | the secret scanner, `scan`, `suspect` |
| `other` | anything else | read it |

At the end `brief` prints the sentences of the document that gave no requirement, and
the lines of the model's answer it threw away. Read both: the model misses requirements
as it misses names. The document is taken as text or Markdown. If it is a file of the
project itself, the command reminds you to withhold it: in the mirror it would tell the
agent what is hidden.

**Once a document has been read, export refuses until it is answered.**

- **You confirm the reading.** Compare the list with the document and write
  `document_read = "<id>"` at the top of the policy, with the id `brief` prints. The id
  depends on the text of the document and on the list of requirements: a change in
  either needs a new confirmation.
- **Every requirement needs an answer.** One that gives names is answered by rules, as
  soon as the policy leaves nothing of any of the names. The rest cannot be checked by a
  program and are answered by you with `[[settled]]`, when you have done what the
  requirement asks. `requirements` shows the state of each without the model.

A vault in which `brief` was never run behaves as before.

`locate` helps with requirements that describe a part of the system in words. The model
reads every exported file piece by piece and says which of the open requirements the
piece holds; the report lists files under each requirement with the share of the file
that holds it, whole files first. A file that is about what the requirement names stays
home; a file with one piece in ten more likely mentions it. The model names no file
itself: an answer is only the number of a requirement, and the file is the one that was
read.

```sh
docker run --rm -v "$PROJECT:/r:ro" -v "$VAULT:/v" lychyna \
  locate --project /r --vault /v --model-url http://host.docker.internal:8080
```

When such a file is a page, give it a `[[stub]]` rule and run `mentions`: it also lists
the lines that hold the address the page is mounted at, which is where the buttons and
links to it are.

## Hints from a local model

Optional commands show committed files to a model running **on the same machine**.
The model address is accepted only for `127.0.0.1`, `localhost` and
`host.docker.internal`; the server must offer an OpenAI-compatible
`/v1/chat/completions`. These, `brief` and `locate` are the only commands that need
network access.

```sh
docker run --rm -v "$PROJECT:/r:ro" -v "$VAULT:/v" lychyna \
  suggest --project /r --vault /v --model-url http://host.docker.internal:8080
```

- **`suggest`** prints names that are not in the policy. They are candidates for a
  person: the command changes no rule and does not affect export, and the model misses
  names too.
- **`suspect`** is a second pass over secrets: the model gets numbered lines and returns
  the numbers of those where it sees a hard-coded secret value. Lines the rule scanner
  already reports are not repeated; only paths and line numbers are printed.
- **`reviewed`** remembers the lists you have judged, so the next run shows only what is
  new (`--all` shows everything). A line is remembered by a fingerprint of its text: it
  stays hidden when it moves within the file and comes back when its text changes.

The model's answers are cached in the vault per piece of text, so a repeated run asks
only about what changed; `--fresh` asks about everything again.

## What was measured

The numbers below come from the prototype's own trials. Each agent trial is one
observation on one project, not a rate.

**The cycle.** Six trials ran the full export – agent – verify – import cycle with a
cloud coding agent on projects from 16 to 1,840 files (Python, Swift, TypeScript). In all
of them the leak check was clean before and after the agent, and import restored the real
names without manual fixes.

**Can the agent tell what the project is?**

- An open-source project was recognised from memory by its content, whatever the names.
- On a private project the agent named the real project name four times in a row, each
  time by a different route: the name written in another alphabet, the stand-in sitting
  in ordinary sentences, a comment about the first letter of the name. It stopped after
  three steps taken together: the other-alphabet spelling added to the policy, `capital`
  mode for the name, and the comment itself reworded in the project.
- The agent notices the masking itself every time: pronounceable words that are not real
  words, coordinates that are not in the right city, references to files that are absent.

**Can the agent rebuild a withheld module?**

- With the module's own test left in the mirror: about 90 % of its logic.
- With its tests at home but a server-side copy of the same rules exported: about three
  quarters.
- With stand-ins on both sides and 21 test files at home: limits, intervals, rounding and
  wording were not recovered, only what the user interface shows.

**The secret scanner** on the labelled CredData corpus (11,565 files, 15,285 true
secrets; rules tuned on two thirds, one third held out):

| Held-out part | Before tuning | After | Together with gitleaks |
|---|---|---|---|
| Recall (of 2,639 places) | 35.3 % | 56.5 % | 58.0 % |
| Precision by distinct values | 78.2 % | 88.6 % | – |
| Files with a secret where the scanner is silent (of 895) | 418 | 241 | 226 |

A local model as a second pass found 29 % of the secrets the rules had missed in a sample
of 150 files, and flagged 4 lines in 150 clean files (the rules flagged 40).

**A document of rules.** No document written by a customer's side was available; the
figures come from documents written for the trials, so they say that the mechanism works
and nothing about recall on a real one.

- Two invented one-page documents (Ukrainian and English): every point became a
  requirement of the right kind, about 9 seconds per document.
- A requirement about a subject ("nothing that mentions a given topic") on a private project of
  1,513 exported files, 95 minutes per pass. `suggest` found the concrete references in
  75 of the 94 lines that hold one; the word itself, in 244 lines, is a subject and not a
  name, and no candidate covers it. `locate` named 25 files: the 6 with most of their
  pieces about the subject were all right; of the other 19, with one piece each, 15 had
  no such line.
- Asked with the bare quote of a requirement instead of its sentence, `locate` named 47
  files, 38 of them without any such line: a quote cut out of its sentence loses what it
  speaks of.

**Data.** A coordinate shift was undone by the agent at once from the label of one city.
Hiding place names as literals in data with prose failed on inflected forms (649 literals,
910 remaining matches).

## What this does not do

- **It masks names, not meaning.** A project that can be recognised by its description,
  its architecture or its domain can be named by a model from memory.
- **It does not find secrets reliably.** The scanner knows common formats only; it misses
  values under names without a keyword, encoded values and short passwords. An empty
  report is not a guarantee. Keep secrets out of the repository.
- **It does not read for you.** A fact about a hidden name told in words is found by no
  check. Read the mirror before it leaves.
- **It does not hide that masking happened.**
- **Abbreviations the agent derives from a stand-in** (a tag made of its first letters)
  pass import and end up next to real names.
- **Stand-ins are generated for JavaScript, TypeScript, Python and JSON.** For other
  languages you write them by hand.
- **A coordinate shift does not hide the shape of a route**, numbers in exponent notation
  are not shifted, and one known point reveals the offset.
- **Other-alphabet detection** covers Latin and Cyrillic (Ukrainian) only.
- **A document of rules is read by a model, and the model misses things.** That is why
  the reading has to be confirmed by a person. `[[settled]]` is your word: whether a
  stand-in really hides what a requirement describes is not checked. Word and PDF files
  are not read.

## Development

Everything runs in a container without network access:

```sh
docker build -t lychyna .
docker run --rm --network none --entrypoint python lychyna -m pytest -q -p no:cacheprovider
```

Or locally: `pip install -e ".[test]" && pytest`.

| Module | Responsibility |
|---|---|
| `workflow` | The vault, export, verify, import, the export rehearsal, reports |
| `stubgen` | Stand-ins for JavaScript, TypeScript, Python, and JSON samples |
| `codebook` | The map of names: spellings, modes, invented words |
| `scan` | Leak search, the name in another alphabet, visible identifiers |
| `shift` | The coordinate shift and its checks |
| `secretscan` | The secret scanner's rules |
| `suggest`, `suspect` | Requests to the local model |
| `vaultcrypt` | Vault encryption |
| `cli` | Commands and report texts |

The only runtime dependency is `cryptography`; the rest is the standard library.

## License

[MIT](LICENSE)
