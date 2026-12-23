import random

import pytest

from lychyna.codebook import Codebook, Entity, Stop, assign, norm

BR = Entity(("blue", "river"), "name", ("tarno", "vokel"))
ACME = Entity(("acme",), "name", ("norvi",))
ARC = Entity(("arc",), "word", ("gudep",))


def test_styles_and_styles_agent_invents():
    book = Codebook([BR])
    for real, pseudo in [("BlueRiver", "TarnoVokel"), ("blueRiver", "tarnoVokel"),
                         ("blue_river", "tarno_vokel"), ("BLUE_RIVER", "TARNO_VOKEL"),
                         ("blue-river", "tarno-vokel"), ("Blue River", "Tarno Vokel"),
                         ("blueriver", "tarnovokel"), ("BLUERIVER", "TARNOVOKEL")]:
        assert book.mask(f"x{real}V2") == f"x{pseudo}V2"
        assert book.unmask(f"x{pseudo}V2") == f"x{real}V2"


def test_word_mode_boundaries():
    book = Codebook([ARC])
    assert book.mask("search archive arc ArcClient getArc ARC_URL arcLen arc2") == \
        "search archive gudep GudepClient getGudep GUDEP_URL gudepLen gudep2"
    assert [w for _, w in book.real_hits("search archive", {"search"})] == ["archive"]


def test_cyrillic_stem_keeps_the_ending():
    book = Codebook([Entity(("агротех",), "name", ("норвекс",))])
    assert book.mask("Агротехом, АГРОТЕХ") == "Норвексом, НОРВЕКС"
    assert book.unmask("Норвексові") == "Агротехові"


@pytest.mark.parametrize("pseudos, corpus, message", [
    ([("norvi",)], "xnorvix", "occurs"),
    ([("norvi",), ("xnorvix",)], "", "contained"),
    ([("vinov",)], "", "suffix"),                # overlaps itself
    ([("norvi",), ("vigud",)], "", "suffix"),    # overlaps another one
    ([("acmeo",)], "", "real name"),
])
def test_unsafe_pseudonyms_are_refused(pseudos, corpus, message):
    reals = [("acme",), ("zeta",)]
    with pytest.raises(Stop, match=message):
        assign([Entity(r, "name", p) for r, p in zip(reals, pseudos)], corpus)


def test_overlap_condition_is_really_needed():
    # "vinov" overlaps itself: context "vino" + pseudonym reads as another occurrence.
    book = Codebook([Entity(("acme",), "name", ("vinov",))])
    assert book.unmask(book.mask("vinoacme")) != "vinoacme"


def test_random_round_trips():
    rng = random.Random(7)
    pieces = ["acme", "Acme", "ACME", "blue", "river", "Blue", "_", "-", " ", ".", "\r\n", "\n",
              "arc", "Arc", "search", "acmebilling", "ї", "no", "r", "vi", "tar", "0", "\t"]
    for _ in range(3000):
        text = "".join(rng.choices(pieces, k=rng.randint(1, 40)))
        entities = assign([Entity(("blue", "river"), "name"), Entity(("acme",), "name"),
                           Entity(("arc",), "word")], norm(text))
        book = Codebook(entities)
        masked = book.mask(text)
        assert book.unmask(masked) == text
        assert "acme" not in masked.lower()


def test_known_pseudonym_tolerates_near_misses_but_new_one_avoids_them():
    assert assign([ACME], "norv norvx") == [ACME]
    for _ in range(50):
        pseudo = assign([Entity(("acme",), "name")], "norv tizav")[0].pseudo[0]
        assert pseudo not in ("norvi", "tizav")


def test_near_misses():
    book = Codebook([BR, ACME])
    assert not list(book.near_misses("NorviClient tarno_vokel nothing"))
    for damaged in ("Norv", "Norvvi", "Nrovi", "Norxi", "NoRvI", "tarno/vokel", "TarnoVokl",
                    "tarno", "VOKEL"):
        assert list(book.near_misses(f"x = {damaged}()")), damaged


def test_irregular_spelling_is_replaced_only_when_listed():
    plain = Codebook([Entity(("gturbo",), "name", ("norvik",))])
    assert plain.mask("GTurboFormatV1") == "GTurboFormatV1"  # export then refuses: verify is wide
    book = Codebook([Entity(("gturbo",), "name", ("norvik",), ("GTurbo",))])
    text = "GTurboFormatV1 gturbo GTURBO .gturbo Gturbo"
    assert book.mask(text) == "NOrvikFormatV1 norvik NORVIK .norvik Norvik"
    assert book.unmask(book.mask(text)) == text
    with pytest.raises(Stop, match="another letter case"):
        Codebook([Entity(("gturbo",), "name", ("norvik",), ("G-Turbo",))])
