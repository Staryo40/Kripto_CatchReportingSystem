"""Measurements for the paper, written to data/results/."""
import csv
import math
import platform
import secrets
import statistics
from pathlib import Path
from time import perf_counter

from crypto import ascon
from crypto.keys import new_key, seal_key
from crypto.masking import kkp_mask, message_id, scientist_masks, server_masks
from crypto.message import HEADER, MESSAGE_BYTES, NUMBERS, TAG_BYTES, Header, seal_message
from system import build

RESULTS = Path(__file__).resolve().parents[1] / "data" / "results"
BENCHMARKS = RESULTS.parent / "benchmarks" / "nist_ascon.csv"
COMPANIES = ["Alpha", "Beta", "Gamma", "Delta", "Epsilon"]
PAILLIER_BITS = 2048


def save(name, rows):
    RESULTS.mkdir(parents=True, exist_ok=True)
    with open(RESULTS / f"{name}.csv", "w", newline="") as file:
        writer = csv.DictWriter(file, rows[0])
        writer.writeheader()
        writer.writerows(rows)
    print(f"\n{name}")
    for row in rows:
        print("  " + "  ".join(f"{k}={v}" for k, v in row.items()))


def milliseconds(action, repeat):
    times = []
    for _ in range(repeat):
        start = perf_counter()
        action()
        times.append((perf_counter() - start) * 1000)
    return statistics.median(times)


def is_prime(n, rounds=40):
    """Miller-Rabin."""
    if any(n % p == 0 for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def new_prime(bits):
    while True:
        n = secrets.randbits(bits) | 3 << (bits - 2) | 1
        if is_prime(n):
            return n


class Paillier:
    def __init__(self, bits=PAILLIER_BITS):
        p, q = new_prime(bits // 2), new_prime(bits // 2)
        self.n, self.n2 = p * q, (p * q) ** 2
        self.private = math.lcm(p - 1, q - 1)
        self.inverse = pow(self.private, -1, self.n)
        self.bytes = (self.n2.bit_length() + 7) // 8

    def encrypt(self, m):
        r = secrets.randbelow(self.n - 1) + 1
        return (1 + m * self.n) * pow(r, self.n, self.n2) % self.n2

    def add(self, a, b):
        return a * b % self.n2

    def decrypt(self, c):
        return (pow(c, self.private, self.n2) - 1) // self.n * self.inverse % self.n


def message_size(paillier):
    readable = HEADER.size
    save("message_size", [
        {"method": "plain", "readable": readable, "numbers": NUMBERS.size, "tag": 0,
         "total_bytes": readable + NUMBERS.size},
        {"method": "ours", "readable": readable, "numbers": NUMBERS.size, "tag": TAG_BYTES,
         "total_bytes": MESSAGE_BYTES},
        {"method": f"paillier-{PAILLIER_BITS}", "readable": readable,
         "numbers": 3 * paillier.bytes, "tag": TAG_BYTES,
         "total_bytes": readable + 3 * paillier.bytes + TAG_BYTES},
    ])


def ascon_rounds():
    key, mid = new_key(), new_key()
    steps = {
        "message ID": lambda: message_id(key, 1, 1),
        "server masks": lambda: server_masks(key, mid),
        "KKP mask": lambda: kkp_mask(key, mid),
        "scientist masks": lambda: scientist_masks(key, mid),
        "seal": lambda: seal_message(key, Header(mid, 1, 1, 1, 1), (1, 2, 3)),
        "(once per period) seal key": lambda: seal_key(key),
    }
    rows, total = [], 0
    for step, action in steps.items():
        before = ascon.rounds_done
        action()
        rounds = ascon.rounds_done - before
        rows.append({"step": step, "rounds": rounds})
        total += 0 if step.startswith("(") else rounds
    rows.append({"step": "total per entry", "rounds": total})

    system = build(["Alpha"], {"A1": "Alpha"}, ["Yellow"], ["Tuna"])
    before = ascon.rounds_done
    system.boats["A1"].record(0, 0, 2500)
    assert ascon.rounds_done - before == total, "the steps do not add up to a real entry"
    save("ascon_rounds", rows)


def chip_estimate():
    # our masks cost the same as hashing 24, 48, 32 and 40 bytes
    with open(BENCHMARKS, newline="") as file:
        measured = list(csv.DictReader(file))
    rows = []
    for m in measured:
        time = sum(int(m[k]) for k in ("h(24)", "h(48)", "h(32)", "h(40)", "enc(32:32)"))
        ms = time / 1000 if m["unit"] == "us" else time / (int(m["mhz"]) * 1000)
        rows.append({"chip": m["chip"], "core": m["core"], "mhz": m["mhz"],
                     "ram_kb": m["ram_kb"], "code": m["choice"], "ms_per_entry": round(ms, 2),
                     "cycles_per_entry": round(ms * int(m["mhz"]) * 1000),
                     "flash_bytes": int(m["hash_flash"]) + int(m["aead_flash"])})
    save("chip_estimate", rows)


def compare_with_paillier(paillier, entries=300):
    values = [secrets.randbelow(500_000) + 1 for _ in range(entries)]
    system = build(["Alpha"], {"A1": "Alpha"}, ["Yellow"], ["Tuna"])
    boat = system.boats["A1"]
    numbers = iter(values)
    ours = milliseconds(lambda: boat.record(0, 0, next(numbers)), entries)

    sample = values[:30]
    ciphertexts = []
    theirs = milliseconds(lambda: ciphertexts.append(
        [paillier.encrypt(v) for v in (sample[len(ciphertexts)],) * 2 + (1,)]), len(sample))
    total = 1
    for c in ciphertexts:
        total = paillier.add(total, c[0])
    assert paillier.decrypt(total) == sum(sample)
    save("boat_time", [
        {"method": "ours", "ms_per_entry": round(ours, 3)},
        {"method": f"paillier-{PAILLIER_BITS}", "ms_per_entry": round(theirs, 3)},
        {"method": "ratio", "ms_per_entry": round(theirs / ours, 1)},
    ])


def scaling(sizes=(100, 300, 1000, 3000, 10000), per_boat=50):
    rows = []
    for entries in sizes:
        boats = {f"{COMPANIES[i % 5][0]}{i // 5 + 1}": COMPANIES[i % 5]
                 for i in range(max(5, entries // per_boat))}
        system = build(COMPANIES, boats, ["Yellow", "White", "Violet"],
                       ["Tuna", "Skipjack", "Squid"])
        names = list(boats)
        for i in range(entries):
            system.record(names[i % len(names)], ("Yellow", "White", "Violet")[i // 7 % 3],
                          ("Tuna", "Skipjack", "Squid")[i // 11 % 3],
                          secrets.randbelow(500_000) + 1, send=False)
        messages = [c.message for b in system.boats.values() for c in b.outbox.values()]
        start = perf_counter()
        for message in messages:
            system.server.receive(message)
        receive = perf_counter() - start
        for name in names:
            boat = system.boats[name]
            for c in boat.outbox.values():
                system.truth.append((c.period, boat.company, c.zone, c.species, c.grams, c.flag))
        system.server.closed.add(system.period)
        start = perf_counter()
        halves = [system.server.half_open(b) for b in sorted(system.server.bins)]
        half_open = perf_counter() - start
        start = perf_counter()
        totals = [(system.kkp if h.bin.count == 1 else system.scientists).open(h) for h in halves]
        audience = perf_counter() - start
        assert totals == [system.true_total(h.bin) for h in halves]
        rows.append({"entries": entries, "boats": len(boats), "bins": len(halves),
                     "correct": len(totals), "receive_s": round(receive, 3),
                     "half_open_s": round(half_open, 3), "audience_s": round(audience, 3)})
    save("scaling", rows)


def main():
    print(f"Python {platform.python_version()}, {platform.machine()}")
    paillier = Paillier()
    message_size(paillier)
    ascon_rounds()
    chip_estimate()
    compare_with_paillier(paillier)
    scaling()


if __name__ == "__main__":
    main()
