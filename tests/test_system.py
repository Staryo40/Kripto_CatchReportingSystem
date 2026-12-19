from datetime import date

import pytest

from actor.audience.audience import UnknownID
from actor.server.server import Bin, NotReleased, RejectedMessage, Withheld
from crypto.keys import new_key, seal_key
from crypto.masking import M, message_id
from crypto.message import MESSAGE_BYTES, Header, seal_message
from data.names import Names
from data.seed_data import COMPANIES, SPECIES, ZONES, make_catches
from system import build, load

DEC = 2026 * 12 + 11
SMALL = {"A1": "Alpha", "A2": "Alpha", "B1": "Beta", "G1": "Gamma"}


@pytest.fixture
def small():
    return build(["Alpha", "Beta", "Gamma"], SMALL, ["Yellow", "White"], ["Tuna", "Squid"])


def totals(results):
    return {r.bin: r.total for r in results}


def test_every_total_of_a_random_fleet_is_the_true_sum():
    rows = make_catches(boats_per_company=4, seed=7)
    system = build(COMPANIES, {r["boat"]: r["company"] for r in rows}, ZONES, SPECIES)
    load(system, rows)
    results = system.close_and_open(DEC)
    opened = [r for r in results if r.half]
    assert len(opened) > 20
    for r in opened:
        # compare with the input, not with system.truth
        names = system.names
        expected = [x for x in rows
                    if (r.bin.company is None or x["company"] == names.companies[r.bin.company])
                    and (r.bin.zone is None or x["zone"] == names.zones[r.bin.zone])
                    and (r.bin.species is None or x["species"] == names.species[r.bin.species])]
        if r.bin.count == 3:
            assert r.total == len({(x["boat"], x["trip"]) for x in expected})
        else:
            assert r.total == sum(x["weight_g"] for x in expected)
        assert r.half.h != r.total


def test_example_with_three_catches(small):
    for boat, grams in (("A1", 2500), ("A2", 4000), ("B1", 3000), ("G1", 1000)):
        small.record(boat, "Yellow", "Tuna", grams)
    t = totals(small.close_and_open(DEC))
    assert t[Bin(1, DEC, company=0, species=0)] == 6500
    assert t[Bin(2, DEC, zone=0, species=0)] == 10500
    assert t[Bin(3, DEC, zone=0)] == 4


def test_message_size_and_sealing(small):
    catch = small.record("A1", "Yellow", "Tuna", 2500, send=False)
    assert len(catch.message) == MESSAGE_BYTES == 63
    for i in range(63):
        changed = bytearray(catch.message)
        changed[i] ^= 1
        with pytest.raises(RejectedMessage):
            small.server.receive(bytes(changed))
    with pytest.raises(RejectedMessage):
        small.server.receive(catch.message[:-1])
    assert not small.server.entries


def test_repeated_message_is_confirmed_but_counted_once(small):
    catch = small.record("A1", "Yellow", "Tuna", 2500)
    assert small.server.receive(catch.message) == catch.mid
    assert totals(small.close_and_open(DEC))[Bin(1, DEC, company=0, species=0)] == 2500


def test_same_weight_looks_different_every_time(small):
    a = small.record("A1", "Yellow", "Tuna", 2500)
    b = small.record("A1", "Yellow", "Tuna", 2500)
    assert a.mid != b.mid and not set(a.numbers) & set(b.numbers)
    assert a.numbers[0] == (2500 + a.server_masks[0] + a.audience_masks[0]) % M


def test_trip_flag(small):
    flags = [small.record("A1", z, "Tuna", 100).flag for z in ("Yellow", "Yellow", "White")]
    small.boats["A1"].start_trip()
    flags.append(small.record("A1", "Yellow", "Tuna", 100).flag)
    assert flags == [1, 0, 1, 1]


def test_release_rules(small):
    for boat in ("A1", "A2", "B1"):
        small.record(boat, "Yellow", "Tuna", 1000)
    company, zone = Bin(1, DEC, company=0, species=0), Bin(2, DEC, zone=0, species=0)
    with pytest.raises(NotReleased):
        small.server.half_open(company)
    with pytest.raises(NotReleased):
        small.server.close_period(DEC, date(2027, 1, 13))
    small.server.close_period(DEC, date(2027, 1, 14))
    small.server.half_open(company)
    with pytest.raises(NotReleased):
        small.server.half_open(company)  # only once
    with pytest.raises(Withheld):
        small.server.half_open(zone)  # two companies only


def test_late_entry_counts_in_the_next_month(small):
    small.record("A1", "Yellow", "Tuna", 1000)
    small.record("A2", "Yellow", "Tuna", 700, send=False)
    small.next_month()
    small.record("A1", "Yellow", "Tuna", 50)
    b = Bin(1, DEC, company=0, species=0)
    assert totals(small.close_and_open(DEC))[b] == 1000
    assert DEC in small.boats["A2"].server_keys  # still needed for sending
    small.send("A2")
    assert DEC not in small.boats["A2"].server_keys  # deleted after the confirmation
    assert totals(small.close_and_open(DEC + 1))[b._replace(period=DEC + 1)] == 750


def test_catch_waits_until_the_new_server_key_arrives(small):
    boat, period = small.boats["A1"], DEC + 1
    small.server.start_period(period)
    boat.start_period(period)
    catch = small.record("A1", "Yellow", "Tuna", 900)
    assert not catch.message and boat.waiting == [catch]
    boat.receive_server_key(period, small.server.locked_key(boat.number, period))
    small.send("A1")
    assert totals(small.close_and_open(period))[Bin(1, period, company=0, species=0)] == 900


def test_stolen_device_gets_no_new_key(small):
    small.server.report_stolen(small.boats["A1"].number)
    small.next_month()
    assert not small.boats["A1"].server_keys
    assert DEC + 1 in small.boats["A2"].server_keys


def test_unknown_id_makes_the_total_unreadable(small):
    small.record("A1", "Yellow", "Tuna", 1000)
    key = seal_key(small.boats["A1"].server_keys[DEC])
    small.server.receive(seal_message(key, Header(new_key(), 0, 0, 0, DEC), (1, 2, 3)))
    small.server.close_period(DEC, date(2027, 1, 14))
    with pytest.raises(UnknownID):
        small.kkp.open(small.server.half_open(Bin(1, DEC, company=0, species=0)))


def test_each_party_holds_only_its_own_keys(small):
    boat = small.boats["A1"]
    server = {*small.server.server_keys.values(), *small.server.delivery_keys.values()}
    kkp, scientists = small.kkp.devices["A1"], small.scientists.devices["A1"]
    assert not server & {boat.kkp_key, boat.scientist_key, boat.identity_key}
    assert set(kkp) == {boat.identity_key, boat.kkp_key}
    assert set(scientists) == {boat.identity_key, boat.scientist_key}
    assert message_id(boat.identity_key, DEC, 0) != message_id(boat.identity_key, DEC, 1)


def test_naming_rules():
    names = Names()
    assert names.add_company("alpha") == "Alpha"
    assert names.add_boat("Alpha", "a7") == "A7" and names.next_boat("Alpha") == "A8"
    assert names.add_zone("yellow") == "Yellow"
    names.add_company("Epsilon")
    for wrong in (lambda: names.add_company("Charlie"), lambda: names.add_company("Eta"),
                  lambda: names.add_boat("Alpha", "B1"), lambda: names.add_boat("Alpha", "A7"),
                  lambda: names.add_zone("Yellow")):
        with pytest.raises(ValueError):
            wrong()
