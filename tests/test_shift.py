import json
from decimal import Decimal

import pytest

from lychyna.cli import main
from lychyna.codebook import Stop
from lychyna.shift import new_offset, numbers, shift_text
from lychyna.workflow import export, import_changes, verify
from test_workflow import commit, env, sh  # noqa: F401  (fixture)

TRIP = '''{"name": "Blue River tour", "points": [
  {"id": "p1", "lat": 50.45012, "lon": 30.523456, "nights": 2, "rating": 4.5},
  {"id": "p2", "lat": 49.8397, "lon": 24.02972, "note": "v1.2.3456 of the map, 12.5 km, -0.1275 west, 05.2026"}
]}
'''


def test_shift_is_exact_keeps_precision_and_distances():
    for _ in range(200):
        offset = new_offset()
        assert 3 <= abs(Decimal(offset)) < 26
        moved = shift_text(TRIP, offset)
        assert shift_text(moved, offset, back=True) == TRIP
        assert not numbers(moved) & numbers(TRIP)                       # every coordinate has moved
        a, b = json.loads(TRIP)["points"], json.loads(moved)["points"]
        assert abs((b[0]["lat"] - b[1]["lat"]) - (a[0]["lat"] - a[1]["lat"])) < 1e-9   # same spacing
        assert len(str(b[0]["lon"]).split(".")[1]) <= 6
    # Only coordinate-like numbers move: short decimals, versions and whole numbers stay.
    moved = shift_text(TRIP, "10.123")
    assert '"nights": 2' in moved and '"rating": 4.5' in moved and "v1.2.3456" in moved and "12.5 km" in moved \
        and "05.2026" in moved
    assert '"lat": 60.57312' in moved and '"lon": 40.646456' in moved and "9.9955 west" in moved
    # A tool that drops trailing zeros changes the text, not the value that comes back.
    assert shift_text("59.9627", "10.123", back=True) == "49.8397"
    assert shift_text("60.5730", "10.123", back=True) == "50.4500" and shift_text("60.573", "10.123", back=True) == "60.573"


def with_shift(v, files='["data/*.json"]'):
    (v / "policy.toml").write_text((v / "policy.toml").read_text() + f"\n[[shift]]\nfiles = {files}\n")


def test_listed_files_are_shifted_and_come_back_exactly(env, capsys):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text(TRIP)
    (r / "notes.md").write_text("Start at 50.45012, 30.523456 (see data).\n")
    commit(r)
    with_shift(v)
    # The same coordinates, real, in a file that is not shifted: beside their moved twins they
    # give the offset away, so nothing is exported until that file is dealt with.
    with pytest.raises(Stop, match="notes.md: holds 2 coordinates that are shifted in other files"):
        export(r, m, v)
    assert not m.exists()
    (r / "notes.md").write_text("Start: see data.\n")
    commit(r)
    assert main(["export", "--project", str(r), "--mirror", str(m), "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert "coordinates shifted in 1 files" in out
    assert "some numbers of a coordinate's shape are not moved" not in out   # versions and dates are not listed
    # 4.5 and 12.5 stay as they are: said aloud, because a short coordinate would stay too.
    assert "warning: 2 distinct numbers with fewer than four decimal places in 1 shifted files" in out
    assert "data/trip.json (2)" in out
    mirrored = (m / "data/trip.json").read_text()
    assert "50.45012" not in mirrored and "30.523456" not in mirrored and "Tarno Vokel tour" in mirrored
    verify(m, v)
    offset = json.loads((v / "shift.json").read_text())["offset"]
    assert (v / "shift.json").stat().st_mode & 0o777 == 0o600

    # The agent edits a name, moves one point by 0.001 and adds a point, all in the mirror's space.
    import re
    lat1, lon1, lat2, lon2 = re.findall(r'"l(?:at|on)": (-?[\d.]+)', mirrored)
    edited = mirrored.replace(lat1, str(Decimal(lat1) + Decimal("0.001")))
    added = str(Decimal(lat2) + Decimal("1.5"))
    edited = edited.replace("]}", f', {{"id": "p3", "lat": {added}, "lon": {lon2}}}]}}')
    (m / "data/trip.json").write_text(edited)
    (m / "data/extra.json").write_text(f'{{"lat": {added}}}\n')          # a new file where the policy shifts
    result = import_changes(r, m, v)
    sh(r, "git", "merge", "-q", result["branch"])
    back = (r / "data/trip.json").read_text()
    assert '"lat": 50.45112' in back and '"lon": 30.523456' in back and '"lat": 49.8397,' in back
    assert '"id": "p3", "lat": 51.3397, "lon": 24.02972' in back and "Blue River tour" in back
    assert (r / "data/extra.json").read_text() == '{"lat": 51.3397}\n'

    export(r, m.with_name("m2"), v, replace=True)                        # the offset is made once
    assert json.loads((v / "shift.json").read_text())["offset"] == offset


def test_a_moved_coordinate_copied_into_code_stops_import(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text(TRIP)
    commit(r)
    with_shift(v)
    export(r, m, v)
    import re
    moved = re.search(r'"lat": (-?[\d.]+)', (m / "data/trip.json").read_text()).group(1)
    (m / "tarno_vokel/start.py").write_text(f"START_LAT = {moved}\nOTHER = 12.34567\n")
    with pytest.raises(Stop, match=f"{moved} is a shifted coordinate from a data file") as stop:
        import_changes(r, m, v)
    assert "50.45012" not in str(stop.value) and "12.34567" not in str(stop.value)
    branch = import_changes(r, m, v, accept=[moved])["branch"]
    sh(r, "git", "merge", "-q", branch)
    assert (r / "blue_river/start.py").read_text() == f"START_LAT = {moved}\nOTHER = 12.34567\n"


def test_odd_spellings_of_numbers_come_back_as_they_were(env):
    r, m, v = env
    odd = '{"lat": 50.4501, "lon": +30.5234, "w": -0.0001, "range": "42.1234-42.5678", "when": "05.2026", "e": 1.2345e5}\n'
    (r / "data").mkdir()
    (r / "data/odd.json").write_text(odd)
    commit(r)
    with_shift(v)
    export(r, m, v)
    mirrored = (m / "data/odd.json").read_text()
    assert "50.4501" not in mirrored and "30.5234" not in mirrored and "42.5678" not in mirrored
    assert "05.2026" in mirrored and "1.2345e5" in mirrored            # not coordinates: left alone
    for offset in ("10.123", "-10.123", "-25.999", "3.001"):
        assert shift_text(shift_text(odd, offset), offset, back=True) == odd
    (m / "data/odd.json").write_text(mirrored.replace('"when"', '"month"'))
    sh(r, "git", "merge", "-q", import_changes(r, m, v)["branch"])
    assert (r / "data/odd.json").read_text() == odd.replace('"when"', '"month"')


def test_a_wrong_shift_rule_is_refused_and_nothing_is_made_without_one(env):
    r, m, v = env
    export(r, m, v)
    assert not (v / "shift.json").exists()
    (v / "policy.toml").write_text((v / "policy.toml").read_text() + '\n[[shift]]\nfiles = "data/*"\n')
    with pytest.raises(Stop, match="a shift needs files"):
        export(r, m.with_name("m2"), v, replace=True)


def test_a_short_number_written_into_a_shifted_file_stops_import(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text(TRIP)
    commit(r)
    with_shift(v)
    export(r, m, v)
    mirrored = (m / "data/trip.json").read_text()
    (m / "data/trip.json").write_text(mirrored.replace("]}", ', {"id": "p3", "lat": 51.4, "lon": 24.03, "rating": 3.5}]}'))
    with pytest.raises(Stop) as stop:
        import_changes(r, m, v)
    text = str(stop.value)
    assert "51.4 has fewer than four decimal places" in text and "24.03 has fewer" in text and "3.5 has fewer" in text
    assert "4.5 has fewer" not in text                                  # the old line is not the agent's
    assert import_changes(r, m, v, accept=["51.4", "24.03", "3.5"])["branch"]


def test_zero_stays_and_odd_neighbours_do_not_hide_a_coordinate():
    from lychyna.shift import guessable, unmoved
    text = 'a 0.0000 b -0.00000 c 50.4501N d 30.5234. e "x\\n49.8397" f 1.2.3456 g 05.2026 h 7.1234px i 90.0000\n'
    moved = shift_text(text, "10.123")
    assert "0.0000 b -0.00000" in moved and "90.0000" in moved           # shifted, a whole number shows the offset
    assert "60.5731N" in moved and "40.6464." in moved and "\\n59.9627" in moved
    assert "1.2.3456" in moved and "05.2026" in moved and "7.1234px" in moved
    assert shift_text(moved, "10.123", back=True) == text
    assert unmoved(text) == [1]                                          # the whole numbers and 7.1234px
    assert unmoved("lat 50.4501\nlon 30.5234\nv1.2.3456 on 10.09.2026, 05.2026, 1234.5678\n") == []
    assert unmoved("a 50.4501\nb 7.1234px\nc 0.0000\nd 90.0000\ne 050.4501\nf 09.1234\ng 12.2026\n") == [2, 3, 4, 5, 6]
    assert guessable("a 0.0001 b 12.5000 c 3.2500 d 50.4501 e 1.0000") == {"0.0001", "12.5000", "3.2500"}
    assert shift_text("lit 41.20637 and 50.45012", "10.123", keep=[(4, 12)]) == "lit 41.20637 and 60.57312"


def test_a_literal_stand_in_is_the_same_in_shifted_and_plain_files(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"home": 41.20637, "lat": 50.45012}\n')
    (r / "home.py").write_text("HOME = 41.20637\n")
    commit(r)
    (v / "policy.toml").write_text((v / "policy.toml").read_text()
                                   + '\n[[literal]]\ntext = "41.20637"\n\n[[shift]]\nfiles = ["data/*.json"]\n')
    # A literal keeps its own stand-in in a shifted file too: not moved, and the same everywhere,
    # so the plain file beside it shows nothing to compare with.
    export(r, m, v)
    import re
    plain = re.search(r"HOME = ([\d.]+)", (m / "home.py").read_text()).group(1)
    assert plain != "41.20637" and f'"home": {plain}' in (m / "data/trip.json").read_text()
    assert "50.45012" not in (m / "data/trip.json").read_text()          # the other number did move
    (m / "home.py").write_text(f"HOME = {plain}\nNOTE = 1\n")
    sh(r, "git", "merge", "-q", import_changes(r, m, v)["branch"])
    assert (r / "home.py").read_text() == "HOME = 41.20637\nNOTE = 1\n"


def test_guessable_whole_numbers_are_reported(env, capsys):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lat": 50.45012, "scale": 1.0000, "pole": 90.0000, "zero": 0.0000,\n'
                                      ' "half": 0.5000, "tiny": 0.0003}\n')
    commit(r)
    with_shift(v)
    assert main(["export", "--project", str(r), "--mirror", str(m), "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert "2 moved numbers in 1 files are easy to guess" in out and "learns the offset" in out
    assert "data/trip.json lines 1" in out                               # the whole numbers that stayed
    mirrored = (m / "data/trip.json").read_text()
    assert '"scale": 1.0000, "pole": 90.0000, "zero": 0.0000' in mirrored and "0.5000" not in mirrored


def test_a_twin_is_found_whatever_its_spelling(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lat": 50.45012}\n')
    (r / "notes.txt").write_text("start: 050.45012N\n")
    commit(r)
    with_shift(v)
    with pytest.raises(Stop, match="notes.txt: holds 1 coordinates that are shifted in other files"):
        export(r, m, v)


def test_a_short_literal_inside_a_coordinate_does_not_keep_it_real(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lat": 50.8083, "lon": 41.20637}\n')
    commit(r)
    (v / "policy.toml").write_text((v / "policy.toml").read_text() + '\n[[literal]]\ntext = "8083"\n'
                                   '[[literal]]\ntext = "41"\n\n[[shift]]\nfiles = ["data/*.json"]\n')
    export(r, m, v)
    shown = (m / "data/trip.json").read_text()
    import re
    assert '"lat": 50.' not in shown and not re.search(r"(?<!\d)8083(?!\d)", shown)
    assert not shown.rstrip("}\n").endswith("20637") and '"lon": 41.' not in shown


def test_a_shift_rule_that_matches_nothing_stops_the_export(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lat": 50.45012}\n')
    commit(r)
    with_shift(v, '["Data/*.json"]')
    with pytest.raises(Stop, match="shift rule 'Data/\\*.json' matches no file"):
        export(r, m, v)


def test_copies_the_shift_does_not_take_stop_the_export(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lat": 50.450123, "lon": 30.52345, "id": "p_50.450123x"}\n')
    commit(r)
    with_shift(v)
    with pytest.raises(Stop, match="data/trip.json: holds 1 coordinates in a form the shift does not move"):
        export(r, m, v)
    (r / "data/trip.json").write_text('{"lat": 50.450123, "url": "?q=50.450123%2C30.52345", "lon": 30.52345}\n')
    (r / "README.md").write_text("Start near 50.4501 (or 50.450).\n")
    commit(r)
    with pytest.raises(Stop, match="README.md: holds 2 coordinates that are shifted in other files") as stop:
        export(r, m, v)
    assert "data/trip.json" not in str(stop.value.problems)             # the address is moved whole now
    (r / "README.md").write_text("Start.\n")
    (r / "data/50.450123.txt").write_text("photo\n")
    commit(r)
    with pytest.raises(Stop, match="data/50.450123.txt: holds 1 coordinates"):
        export(r, m, v)


def test_an_offset_the_data_cannot_take_is_not_chosen_and_an_old_one_is_named(env):
    from lychyna.shift import stuck
    assert stuck("a 49.8770\nb 990.1234\nc 50.4501\n", "10.123") == [1, 2] and not stuck("a 49.8770\n", "10.124")
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text("\n".join(f'{{"lat": {n}.0010}}' for n in range(60, 90)) + "\n")
    commit(r)
    with_shift(v)
    export(r, m, v)
    assert not stuck((r / "data/trip.json").read_text(), json.loads((v / "shift.json").read_text())["offset"])
    import shutil
    shutil.rmtree(m)
    (v / "shift.json").write_text(json.dumps({"offset": "10.999"}))
    with pytest.raises(Stop, match="offset cannot move the number on lines 1, 2"):
        export(r, m, v, replace=True)


def test_import_stops_on_numbers_that_would_come_back_wrong(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "src").mkdir()
    (r / "data/trip.json").write_text('{"lat": 50.4501, "lon": 30.5230}\n')
    (r / "src/c.py").write_text("MILES = 0.621371\n")
    commit(r)
    with_shift(v, '["data/*"]')
    export(r, m, v)
    shown = json.loads((m / "data/trip.json").read_text())
    # An old plain file moved under the rule, a whole number and a short one with a letter,
    # and a moved coordinate copied out with its trailing zero dropped.
    (m / "src/c.py").rename(m / "data/conv.py")
    (m / "data/trip.json").write_text((m / "data/trip.json").read_text() + '{"lat": 61.0000, "n": "51.4N"}\n')
    (m / "notes.py").write_text(f"LON = {str(shown['lon']).rstrip('0')}\n")
    commit(m)
    with pytest.raises(Stop) as stop:
        import_changes(r, m, v)
    text = "\n".join(stop.value.problems)
    assert "0.621371 stands unshifted in a file that is not shifted" in text
    assert "61.0000 has fewer than four decimal places or is whole" in text and "51.4 has fewer" in text
    assert "is a shifted coordinate from a data file" in text and "notes.py:1" in text
    # The rules of the export decide, not the policy as it is now.
    (v / "policy.toml").write_text((v / "policy.toml").read_text().replace('["data/*"]', '["none/*"]'))
    assert "0.621371 stands unshifted" in "\n".join(pytest.raises(Stop, import_changes, r, m, v).value.problems)


def test_twins_are_found_after_an_escape_and_without_trailing_zeros(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lat": 50.4500, "lon": 30.5234}\n')
    (r / "a.txt").write_text("map?q=x%2030.5234\n")
    (r / "b.txt").write_text("near 50.45 north\n")
    (r / "c.txt").write_text("map?q=x%2050.4500\n")              # 50.4500 after %20, not 205 or 2050
    commit(r)
    with_shift(v)
    with pytest.raises(Stop) as stop:
        export(r, m, v)
    text = "\n".join(stop.value.problems)
    assert "a.txt: holds 1 coordinates" in text and "b.txt: holds 1 coordinates" in text
    assert "c.txt: holds 1 coordinates" in text
    assert shift_text("q=%205.1234%2C-7.5000", "10.123") == "q=%2015.2464%2C2.6230"


def test_short_numbers_under_named_keys_move_with_their_own_precision(env, capsys):
    text = '{"lat": 50.45, "lon": 30.5, "alt": 4.5, "n": {"lat": 49, "lon": -0.003, "lat2": 1.5}, "z": {"lat": 0, "lon": 0.0}}'
    moved = shift_text(text, "10.123", keys=["lat", "lon"])
    assert moved == ('{"lat": 60.57, "lon": 40.6, "alt": 4.5, "n": {"lat": 59, "lon": 10.120, "lat2": 1.5}, '
                     '"z": {"lat": 0, "lon": 0.0}}')
    assert shift_text(moved, "10.123", back=True, keys=["lat", "lon"]) == text
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"points": [{"lat": 50.45012, "lon": 30.523, "rating": 4.5},\n'
                                      ' {"lat": 49.84, "lon": 24.03111}]}\n')
    commit(r)
    (v / "policy.toml").write_text((v / "policy.toml").read_text()
                                   + '\n[[shift]]\nfiles = ["data/*.json"]\nkeys = ["lat", "lon"]\n')
    assert main(["export", "--project", str(r), "--mirror", str(m), "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert "1 distinct numbers with fewer than four decimal places" in out      # the rating only
    shown = (m / "data/trip.json").read_text()
    assert "30.523" not in shown and "49.84" not in shown and '"rating": 4.5' in shown
    # The agent adds a short point and changes nothing else: it comes back at its own precision.
    offset = Decimal(json.loads((v / "shift.json").read_text())["offset"])
    there = Decimal("48.62") + offset.quantize(Decimal("0.01"), rounding="ROUND_DOWN")
    (m / "data/trip.json").write_text(shown.replace("]}", f',\n {{"lat": {there}, "lon": {there}}}]}}'))
    commit(m)
    branch = import_changes(r, m, v)["branch"]
    got = sh(r, "git", "show", f"{branch}:data/trip.json").stdout
    assert got == ('{"points": [{"lat": 50.45012, "lon": 30.523, "rating": 4.5},\n'
                   ' {"lat": 49.84, "lon": 24.03111},\n {"lat": 48.62, "lon": 48.62}]}\n')
    with pytest.raises(Stop, match="keys of a shift is a list of JSON key names"):
        (v / "policy.toml").write_text((v / "policy.toml").read_text().replace('["lat", "lon"]', '["la t"]'))
        export(r, m, v, replace=True)


def test_a_percent_sign_alone_does_not_hide_a_number(env):
    assert shift_text("like '%50.4501%'", "10.123") == "like '%60.5731%'"
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lat": 50.4501}\n')
    (r / "q.sql").write_text("where c like '%50.4501%'\n")
    commit(r)
    with_shift(v)
    with pytest.raises(Stop, match="q.sql: holds 1 coordinates"):
        export(r, m, v)


def test_keyed_numbers_changed_in_precision_or_copied_whole_stop_the_import(env, capsys):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"acme_lat": 50.4470, "lon": 30, "lat": 0.5,\n "stay": 7}\n')
    (r / "notes.txt").write_text("plan\n")
    commit(r)
    (v / "policy.toml").write_text((v / "policy.toml").read_text()
                                   + '\n[[shift]]\nfiles = ["data/*.json"]\nkeys = ["acme_lat", "lat", "lon"]\n')
    assert main(["export", "--project", str(r), "--mirror", str(m), "--vault", str(v)]) == 0
    out = capsys.readouterr().out
    assert "1 coordinates under shifted keys in 1 files are whole numbers" in out
    assert "1 moved numbers in 1 files are easy to guess" in out
    shown = (m / "data/trip.json").read_text()
    data = json.loads(shown)
    assert "norvi_lat" in data                                           # the key itself is masked in the mirror
    # A tool saves the file again: trailing zeros go. And the whole longitude is copied out.
    (m / "data/trip.json").write_text(json.dumps(data) + "\n")
    (m / "notes.txt").write_text(f"plan\nmeet at {data['lon']}\n")
    commit(m)
    with pytest.raises(Stop) as stop:
        import_changes(r, m, v)
    text = "\n".join(stop.value.problems)
    assert f"{data['norvi_lat']} is a coordinate of this file written with a different number of decimal places" in text
    assert f"notes.txt:2: {data['lon']} equals a whole coordinate as the mirror shows it" in text
    assert "will not be moved back" not in text                          # a masked key is still a key


def test_a_number_after_a_percent_sign_and_three_digits_is_read_both_ways(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lon": 120.5234}\n')
    (r / "q.sql").write_text("where c like '%120.5234%'\n")
    commit(r)
    with_shift(v)
    with pytest.raises(Stop, match="q.sql: holds 1 coordinates"):
        export(r, m, v)
    (r / "q.sql").write_text("select 1\n")
    (r / "data/trip.json").write_text('{"lon": 120.5234, "q": "%120.5234%"}\n')
    commit(r)
    with pytest.raises(Stop, match="data/trip.json: on line 1 a number follows a percent sign and three digits"):
        export(r, m, v)


def test_a_shortened_copy_after_a_percent_sign_is_a_twin_too(env):
    r, m, v = env
    (r / "data").mkdir()
    (r / "data/trip.json").write_text('{"lon": 120.5234, "q": "%120.523%"}\n')
    (r / "q.sql").write_text("where c like '%120.523%'\n")
    commit(r)
    with_shift(v)
    with pytest.raises(Stop) as stop:
        export(r, m, v)
    text = "\n".join(stop.value.problems)
    assert "q.sql: holds 1 coordinates" in text and "data/trip.json: holds 1 coordinates in a form" in text
