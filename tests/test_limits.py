from actor.server.server import Bin
from crypto.keys import seal_key
from crypto.masking import M, kkp_mask, server_masks
from crypto.message import open_message, seal_message
from system import build

DEC = 2026 * 12 + 11


def fleet():
    return build(["Alpha", "Beta"], {"A1": "Alpha", "B1": "Beta"}, ["Yellow"], ["Tuna"])


def test_server_alone_is_left_with_the_audience_mask():
    system = fleet()
    catch = system.record("A1", "Yellow", "Tuna", 2500)
    left = (catch.numbers[0] - catch.server_masks[0]) % M
    assert left == (2500 + catch.audience_masks[0]) % M != 2500


def test_server_and_kkp_together_open_a_single_entry():
    system = fleet()
    catch = system.record("A1", "Yellow", "Tuna", 2500)
    _, numbers = system.server.entries[catch.mid]
    s1 = server_masks(system.server.server_keys[DEC], catch.mid)[0]
    r1 = kkp_mask(system.kkp.devices["A1"].mask_key, catch.mid)
    assert (numbers[0] - s1 - r1) % M == 2500


def test_kkp_with_a_captured_device_opens_entries_of_other_boats():
    system = fleet()
    heard = system.record("A1", "Yellow", "Tuna", 2500).message
    stolen = system.boats["B1"].server_keys[DEC]
    header, numbers = open_message(seal_key(stolen), heard)
    r1 = kkp_mask(system.kkp.devices["A1"].mask_key, header.mid)
    assert (numbers[0] - server_masks(stolen, header.mid)[0] - r1) % M == 2500


def test_captured_device_changes_an_amount_unnoticed():
    system = fleet()
    heard = system.record("A1", "Yellow", "Tuna", 2500, send=False).message
    key = seal_key(system.boats["B1"].server_keys[DEC])
    header, (c1, c2, c3) = open_message(key, heard)
    system.server.receive(seal_message(key, header, ((c1 + 1000) % M, c2, c3)))
    results = {r.bin: r for r in system.close_and_open(DEC)}
    assert results[Bin(1, DEC, company=0, species=0)].total == 3500
