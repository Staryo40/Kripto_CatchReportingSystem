"""Catch reporting system: command line.

    python src/main.py            interactive
    python src/main.py example    follow three catches through every stage
    python src/main.py seed       write the simulated catches to data/catches.csv
    python src/main.py run        run the simulated month and check every total
"""
import argparse
import random
import sys
from decimal import Decimal, InvalidOperation
from itertools import zip_longest

from actor.server.server import MIN_COMPANIES
from crypto.masking import M, remove
from crypto.message import HEADER, MESSAGE_BYTES, read_header
from data.names import GREEK, period_text
from data.seed_data import (CATCHES, COMPANIES, SPECIES, ZONES, make_catches, random_weight,
                            read_catches, write_catches)
from system import build, load

WIDTH = 78
COLOR = sys.stdout.isatty()

# who, what, short name
STAGES = [
    ("BOAT", "record a catch", "record"), ("BOAT", "mask the numbers, seal the message", "mask"),
    ("SERVER", "check the seal, drop duplicates", "check"), ("SERVER", "sort into bins", "sort"),
    ("SERVER", "add up, remove the server masks", "half-open"),
    ("KKP and SCIENTISTS", "remove the audience masks", "unmask"),
    ("KKP and SCIENTISTS", "read the total", "read"),
]


def clear():
    if COLOR:
        print("\033[H\033[2J", end="", flush=True)


def title(text):
    line = f"== {text} ".ljust(WIDTH, "=")
    print("\n" + (f"\033[1;36m{line}\033[0m" if COLOR else line))


def progress(now):
    return " > ".join(f"[{i} {name.upper()}]" if i == now else f"{i} {name}"
                      for i, (_, _, name) in enumerate(STAGES, 1))


def stage(number, text=None):
    who, what, _ = STAGES[number - 1]
    title(f"STAGE {number} of {len(STAGES)} | " + (text or f"{who}: {what}"))
    print(progress(number) + "\n")


def month_stage(system):
    return 4 if any(b.period == system.period for b in system.server.bins) else 1


def pause(text):
    input(f"\n[Enter] next: {text} ")
    clear()


def no_pause(_):
    pass


def kg(grams):
    return f"{Decimal(grams) / 1000:,} kg"


def short(data):
    return data.hex()[:8] + ".."


def bin_name(system, b):
    n = system.names
    if b.count == 1:
        return f"company {n.companies[b.company]}, {n.species[b.species]}"
    if b.count == 2:
        return f"zone {n.zones[b.zone]}, {n.species[b.species]}"
    return f"trips in zone {n.zones[b.zone]}"


def amount(b, value):
    return f"{value} trip{'' if value == 1 else 's'}" if b.count == 3 else kg(value)


def catch_text(system, catch):
    n = system.names
    return f"{kg(catch.grams)} of {n.species[catch.species]} in zone {n.zones[catch.zone]}"


def readable_text(system, message):
    n, header = system.names, read_header(message)
    return (f"{n.companies[header.company]}, {n.zones[header.zone]}, "
            f"{n.species[header.species]}, {period_text(header.period)}")


def print_values(catch):
    print(f"weight = {catch.grams}  (the catch in grams, {kg(catch.grams)})")
    print(f"flag   = {catch.flag}  (trip flag, " + ("1 = first catch in this zone on this trip)"
          if catch.flag else "0 = not the first catch in this zone on this trip)"))


def wrapped(value):
    if value >= M:
        return "   (passed 2^64, so it wrapped around)"
    return "   (went below 0, so it wrapped around)" if value < 0 else ""


def show_recording(system, boat, catch, wait):
    n, server = system.names, system.server
    stage(1)
    print(f"Boat {boat.name} of company {n.companies[boat.company]} caught "
          f"{catch_text(system, catch)}.")
    print(f"Trip flag: {catch.flag} " + ("(first catch in this zone on this trip)" if catch.flag
                                         else "(not the first catch in this zone on this trip)"))

    wait("stage 2, the boat makes the masks")
    stage(2, "BOAT: make the masks (part 1 of 3)")
    print("Message ID = Ascon(identity key, month, counter)")
    print(f"           = Ascon({short(boat.identity_key)}, {period_text(catch.period)}, "
          f"{boat.counters[catch.period] - 1})")
    print(f"           = {catch.mid.hex()}")
    print("\nMask = Ascon(key, message ID)\n")
    print(f"  {'mask':<6}{'key':<26}{'message ID':<14}{'result':>20}")
    server_key = short(server.server_keys[catch.period])
    keys = [("server key", server_key)] * 3 + [("KKP key", short(boat.kkp_key))]
    keys += [("scientist key", short(boat.scientist_key))] * 2
    names = ("s1", "s2", "s3", "r1", "r2", "r3")
    for name, (which, key), mask in zip(names, keys, catch.server_masks + catch.audience_masks):
        print(f"  {name:<6}{which:<15}{key:<11}{short(catch.mid):<14}{mask:>20}")
    print("\nMasks with the same key are different parts of one Ascon output.")

    wait("stage 2, the boat hides the numbers")
    stage(2, "BOAT: hide the numbers (part 2 of 3)")
    print_values(catch)
    print("\nHidden number = value + server mask + audience mask  (mod 2^64)")
    rows = ((1, "weight", catch.grams, "the weight in grams, for KKP"),
            (2, "weight", catch.grams, "the weight in grams, for the scientists"),
            (3, "flag", catch.flag, "the trip flag, for the scientists"))
    for i, label, value, purpose in rows:
        s, r, c = catch.server_masks[i - 1], catch.audience_masks[i - 1], catch.numbers[i - 1]
        print(f"\nc{i} hides {purpose}")
        print(f"  c{i} = {label} + s{i} + r{i}")
        print(f"     = {value} + {s} + {r}")
        print(f"     = {c}{wrapped(value + s + r)}")

    wait("stage 2, the boat seals the message")
    stage(2, "BOAT: seal the message (part 3 of 3)")
    sealed, tag = catch.message[HEADER.size:-16], catch.message[-16:].hex()
    print("c1, c2 and c3 get encrypted with Ascon, which produces two things:")
    print("  sealed = c1, c2, c3 in encrypted form")
    print("  tag    = a checksum; it stops matching if anything in the message is changed")
    print("\nSeal key    = Ascon(server key)")
    print(f"            = Ascon({short(server.server_keys[catch.period])}) "
          f"= {short(server.seal_keys[catch.period])}")
    print("sealed, tag = Ascon(seal key, message ID, readable fields, c1 c2 c3)\n")
    for i, c in enumerate(catch.numbers, 1):
        print(f"  c{i} = {c:<20}  ->  sealed c{i} = {sealed[8 * i - 8:8 * i].hex()}")
    print(f"  checksum of the message    ->  tag = {tag}")
    print(f"\nThe boat sends {MESSAGE_BYTES} bytes:")
    print(f"  message ID  16 bytes  {catch.mid.hex()}")
    print(f"  readable     7 bytes  {readable_text(system, catch.message)}")
    print(f"  sealed      24 bytes  {sealed.hex()}")
    print(f"  tag         16 bytes  {tag}")

    wait("stage 3, the server checks the message")
    stage(3)
    print("The server makes the same seal key, so it can check the tag and decrypt c1, c2, c3.")
    print("The tag matches: nothing was changed on the way. The message ID is new.")
    print(f"The server reads: {readable_text(system, catch.message)}")
    print("\nCan it read the hidden numbers? It can remove only its own masks s1, s2, s3:")
    rows = ((1, "weight", "the weight in grams, for KKP"),
            (2, "weight", "the weight in grams, for the scientists"),
            (3, "flag", "the trip flag, for the scientists"))
    for i, label, purpose in rows:
        c, s = server.entries[catch.mid][1][i - 1], catch.server_masks[i - 1]
        print(f"\nc{i} hides {purpose}")
        print(f"  c{i} - s{i} = {c} - {s}")
        print(f"          = {remove(c, [s])}{wrapped(c - s)}")
        print(f"          = {label} + r{i}, still hidden by the audience mask r{i}")
    print("\nNo. These are the real values, which the server never sees:")
    print_values(catch)

    wait("stage 4, the server sorts it into bins")
    stage(4)
    print("Running sum = all c in the bin added up  (mod 2^64)")
    print("c1 goes to the company bin, c2 to the zone bin, c3 to the trip bin.\n")
    print(f"{'the message goes into':<32} {'entries':>7}  {'running sum, still masked':>26}")
    for b in sorted(b for b, ids in server.bins.items() if catch.mid in ids):
        print(f"  {bin_name(system, b):<30} {len(server.bins[b]):>7}  "
              f"{server.masked_sum(b):>26}")

    wait("everyone at once")
    stage(4, "EVERYONE AT ONCE: this catch")
    readable = readable_text(system, catch.message)
    for who, sees in ((f"Boat {boat.name}", f"{catch_text(system, catch)}, trip flag {catch.flag}"),
                      ("Listener", f"{readable}, and sealed bytes"),
                      ("Server", f"{readable}"),
                      ("", f"c1 = {catch.numbers[0]} (unreadable)"),
                      ("KKP", "nothing until the month ends"),
                      ("Scientists", "nothing until the month ends")):
        print(f"  {who:<11} {sees}")
    print("\nStages 5 to 7 start when the month ends.")


def example_bin(system, results):
    made = {c.mid: (name, c) for name, boat in system.boats.items() for c in boat.catches}
    readable = [r for r in results if r.bin.count == 1 and r.total is not None]
    if not readable:
        return None, []
    few = [r for r in readable if len(r.half.ids) <= 4]
    result = max(few, key=lambda r: len(r.half.ids)) if few else readable[0]
    return result, [made[mid] for mid in result.half.ids]


def print_example(system, result, catches):
    count = len(catches)
    weights = " + ".join(str(c.grams) for _, c in catches) if 1 < count <= 4 else "the sum"
    print(f"Example bin: {bin_name(system, result.bin)} "
          f"({count} catch{'' if count == 1 else 'es'})")
    print("Real total weight: " + (f"{weights} = " if count > 1 else "")
          + f"{result.truth} grams ({kg(result.truth)})")


def print_rows(rows):
    for row in rows[:5]:
        print(row)
    if len(rows) > 5:
        print(f"  ... and {len(rows) - 5} more")


def show_opening(system, results, wait, intro=""):
    opened = [r for r in results if r.half]
    example, catches = example_bin(system, results)
    server = system.server

    if example:
        stage(5, "SERVER: add up, remove the server masks (part 1 of 2)")
        if intro:
            print(intro)
        print_example(system, example, catches)
        print("The server does not know these weights. It only has the hidden numbers c1.")
        print("\nH = sum of c1 - sum of s1  (mod 2^64)\n")
        print(f"  {'message':<12}{'c1 (hidden weight)':>22}{'s1 (server mask)':>24}")
        print_rows([f"  {short(c.mid):<12}{c.numbers[0]:>22}{c.server_masks[0]:>24}"
                    for _, c in catches])
        c_sum = server.masked_sum(example.bin)
        s_sum = sum(c.server_masks[0] for _, c in catches) % M
        print(f"  {'sum':<12}{c_sum:>22}{s_sum:>24}   (mod 2^64)")
        print(f"\nH = {c_sum} - {s_sum}  (mod 2^64)")
        print(f"  = {example.half.h}{wrapped(c_sum - s_sum)}")
        print("  = total weight + sum of r1, still hidden by the KKP masks r1")
        wait("stage 5, the same for every bin")
    stage(5, "SERVER: add up, remove the server masks (part 2 of 2)")
    print("H = sum of c - sum of s  (mod 2^64)\n")
    print(f"{'bin':<27} {'sum of c':>21}  {'H':>25}")
    for r in results:
        h = r.half.h if r.half else "withheld"
        print(f"{bin_name(system, r.bin):<27} {server.masked_sum(r.bin):>21}  {h:>25}")
    if len(opened) < len(results):
        print(f"\nWithheld: fewer than {MIN_COMPANIES} companies in the bin.")
    print("\nThe server sends H and the list of message IDs. H is still unreadable.")

    wait("stage 6, KKP and the scientists remove their masks")
    if example:
        stage(6, "KKP and SCIENTISTS: remove the audience masks (part 1 of 2)")
        print_example(system, example, catches)
        print("KKP does not know this yet. It has H from the server and its own masks r1.")
        print("\nr1 = Ascon(KKP key of the boat, message ID)")
        print("Total = H - sum of r1  (mod 2^64)\n")
        print(f"  {'message':<12}{'from boat':<12}{'r1 (KKP mask)':>22}")
        print_rows([f"  {short(c.mid):<12}{name:<12}{c.audience_masks[0]:>22}"
                    for name, c in catches])
        r_sum = example.masks % M
        print(f"  {'sum':<24}{r_sum:>22}   (mod 2^64)")
        print(f"\nTotal = {example.half.h} - {r_sum}  (mod 2^64)")
        print(f"      = {example.total} grams = {kg(example.total)}{wrapped(example.half.h - r_sum)}")
        wait("stage 6, the same for every bin")
    stage(6, "KKP and SCIENTISTS: remove the audience masks (part 2 of 2)")
    print("Total = H - sum of r  (mod 2^64). Weights are in grams.\n")
    print(f"{'bin':<26}{'H':>21}{'sum of r':>21}{'total':>11}")
    for r in opened:
        masks, total = (r.masks % M, r.total) if r.total is not None else ("unknown ID", "-")
        print(f"{bin_name(system, r.bin):<26}{r.half.h:>21}{masks:>21}{total:>11}")
    print("\nKKP opens the company bins; the scientists open the zone and trip bins.")

    wait("stage 7, everyone reads their totals")
    stage(7)
    show_totals(system, results)


def show_totals(system, results):
    def lines(counts):
        out = []
        for r in (r for r in results if r.bin.count in counts):
            name = bin_name(system, r.bin).removeprefix("company ")
            value = amount(r.bin, r.total) if r.total is not None else r.note.split(":")[0]
            out.append(f"{name:<22} {value:>13}")
        return out or ["nothing"]

    def row(left, right):
        print(f"{left:<37} | {right}")

    print("Totals from stage 6, with grams turned into kg (1000 grams = 1 kg).\n")
    row("KKP: weight per company", "SCIENTISTS: weight and trips per zone")
    print("-" * 38 + "+" + "-" * 37)
    for left, right in zip_longest(lines((1,)), lines((2, 3)), fillvalue=""):
        row(left, right)
    print(f"\nServer: saw {sum(r.half is not None for r in results)} half-opened numbers H and no total.")
    print("Boats:  each still knows only its own catches.")
    opened = [r for r in results if r.total is not None]
    right = sum(r.total == r.truth for r in opened)
    print(f"Check:  {right} of {len(opened)} opened totals equal the true sum.")


class Back(Exception):
    pass


def ask(prompt):
    answer = input(prompt).strip()
    if not answer:
        raise Back
    return answer


def choose(at, label, options):
    clear()
    stage(*at)
    print(label)
    for i, option in enumerate(options, 1):
        print(f"  {i}. {option}")
    names = [str(o).split()[0].lower() for o in options]
    while True:
        answer = ask("> ").lower()
        if answer.isdecimal() and 1 <= int(answer) <= len(options):
            clear()
            return int(answer) - 1
        if answer in names:
            clear()
            return names.index(answer)
        print("Choose a number from the list, or press Enter to go back.")


def ask_weight(at):
    stage(*at)
    while True:
        answer = ask("Weight in kg (for example 2.5)\n> ").replace(",", ".")
        try:
            grams = Decimal(answer) * 1000
            if 0 < grams <= 10**9 and grams == grams.to_integral_value():
                clear()
                return int(grams)
        except InvalidOperation:
            pass
        print("Type a weight above 0, at most 1000000 kg, with at most 3 decimals.")


def choose_boat(system, at):
    boats = list(system.names.boats.items())
    return boats[choose(at, "Which boat?", [f"{b} ({c})" for b, c in boats])][0]


def record_catch(system):
    n = system.names
    at = (1, "BOAT: record a catch")
    if choose(at, "How?", ["Manual (choose everything yourself)",
                           "Random (boat, zone, species and weight)"]) == 0:
        boat = system.boats[choose_boat(system, at)]
        at = (1, f"BOAT {boat.name}: record a catch")
        zone = n.zones[choose(at, "Which zone?", n.zones)]
        species = n.species[choose(at, "Which species?", n.species)]
        grams = ask_weight(at)
    else:
        boat = random.choice(list(system.boats.values()))
        zone, species = random.choice(n.zones), random.choice(n.species)
        grams = random_weight(random)
    catch = system.record(boat.name, zone, species, grams)
    show_recording(system, boat, catch, pause)


def view_boat(system):
    boat = system.boats[choose_boat(system, (month_stage(system), "what a BOAT sees"))]
    n = system.names
    stage(month_stage(system), f"what BOAT {boat.name} of {n.companies[boat.company]} sees")
    print("Keys it holds:")
    for period, key in boat.server_keys.items():
        print(f"  server key {period_text(period)}  {short(key)}")
    for label, key in (("KKP key", boat.kkp_key), ("scientist key", boat.scientist_key),
                       ("identity key", boat.identity_key), ("delivery key", boat.delivery_key)):
        print(f"  {label:<18}  {short(key)}")
    print("\nIts own catches, the only ones it can read:")
    for c in boat.catches:
        print(f"  {period_text(c.period)}  {n.zones[c.zone]:<10} {n.species[c.species]:<10} "
              f"{kg(c.grams):>14}  flag {c.flag}  ID {short(c.mid)}")
    if not boat.catches:
        print("  none")


def view_server(system):
    n, server = system.names, system.server
    stage(month_stage(system), "what the SERVER sees")
    print("Keys it holds:")
    for period, key in server.server_keys.items():
        print(f"  server key {period_text(period)}  {short(key)}")
    print(f"  {len(server.delivery_keys)} delivery keys, for devices 1 to "
          f"{len(server.delivery_keys)} (it does not know their boats)")
    entries = list(server.entries.values())
    print(f"\nMessages received: {len(entries)}" + (", the last 10:" if len(entries) > 10 else ""))
    for header, numbers in entries[-10:]:
        print(f"  {short(header.mid)} {n.companies[header.company]:<8} {n.zones[header.zone]:<8} "
              f"{n.species[header.species]:<9} c1 = {numbers[0]}")
    running = [b for b in server.bins if b not in server.opened and b.period not in server.closed]
    if running:
        print("\nRunning sums, still masked:")
        for b in sorted(running):
            print(f"  {bin_name(system, b):<30} {server.masked_sum(b)}")


def view_audience(system, audience, label, key_label, counts):
    stage(month_stage(system), f"what {label} see{'s' if label == 'KKP' else ''}")
    print("Keys held, per boat:")
    for boat, device in list(audience.devices.items())[:10]:
        print(f"  {boat:<6} identity {short(device.identity_key)}  "
              f"{key_label} {short(device.mask_key)}")
    if len(audience.devices) > 10:
        print(f"  ... and {len(audience.devices) - 10} more boats")
    results = [r for r in system.results if r.bin.count in counts]
    print("\nTotals it has read:")
    for r in results:
        value = r.note if r.total is None else amount(r.bin, r.total)
        print(f"  {period_text(r.bin.period)}  {bin_name(system, r.bin):<30} {value}")
    if not results:
        print("  none yet; end the month first")


def view(system):
    who = choose((month_stage(system), "what each party sees"), "Through whose eyes?", ["Boat", "Server", "KKP", "Scientists"])
    if who == 0:
        view_boat(system)
    elif who == 1:
        view_server(system)
    elif who == 2:
        view_audience(system, system.kkp, "KKP", "KKP key", (1,))
    else:
        view_audience(system, system.scientists, "the SCIENTISTS", "scientist key", (2, 3))


def end_month(system):
    clear()
    period = system.period
    system.next_month()
    results = system.close_and_open(period)
    ended = f"{period_text(period)} has ended and the 14 days of waiting have passed."
    if results:
        show_opening(system, results, pause, ended + "\n")
    else:
        stage(1, "the month has ended")
        print(ended)
        print("Nobody reported a catch, so there is nothing to open.")
    print(f"\nEvery boat received a new server key. It is now {period_text(system.period)}.")


def where_are_we(system):
    count = sum(len(ids) for b, ids in system.server.bins.items()
                if b.count == 1 and b.period == system.period)
    if not count:
        return "No catches this month yet. Record one to go through stages 1-4."
    return (f"{count} catch{'' if count == 1 else 'es'} in the bins. Record more, or end the "
            "month for stages 5-7.")


def new_trip(system):
    at = (month_stage(system), "start a new trip")
    boat = choose_boat(system, at)
    system.boats[boat].start_trip()
    stage(*at)
    print(f"{boat} starts a new trip. Its next catch in any zone carries trip flag 1.")


def add_name(system):
    n = system.names
    at = (month_stage(system), "add a company, boat or zone")
    kind = choose(at, "Add what?", ["Company", "Boat", "Zone"])
    stage(*at)
    if kind == 0:
        letters = {c[0] for c in n.companies}
        free = [g for g in GREEK if g[0] not in letters]
        if not free:
            print("\nEvery first letter is taken.")
            return
        name = n.add_company(ask(f"Greek letter ({', '.join(free)})\n> "))
        print(f"\nAdded company {name}. It has no boats yet.")
    elif kind == 1:
        company = n.companies[choose(at, "Of which company?", n.companies)]
        stage(*at)
        suggestion = n.next_boat(company)
        name = input(f"Boat name [{suggestion}]\n> ").strip() or suggestion
        boat = system.add_boat(company, name)
        print(f"\nAdded boat {boat.name} of {company}. It received its five keys.")
    else:
        print(f"\nAdded zone {n.add_zone(ask('Color' + chr(10) + '> '))}.")


def interactive(_):
    system = build(["Alpha", "Beta", "Gamma"],
                   {"A1": "Alpha", "A2": "Alpha", "B1": "Beta", "G1": "Gamma"}, ZONES, SPECIES)
    actions = [("Record a catch (stages 1-4)", record_catch), ("See what each party sees", view),
               ("Start a new trip", new_trip), ("End the month and open the totals (stages 5-7)", end_month),
               ("Add a company, boat or zone", add_name)]
    message = "Nothing is saved. In any list, press Enter on an empty line to go back."
    while True:
        clear()
        stage(month_stage(system), f"MENU, {period_text(system.period)}")
        print(where_are_we(system) + "\n")
        for i, (label, _action) in enumerate(actions, 1):
            print(f"  {i}. {label}")
        print("  0. Exit")
        print(f"\n{message}")
        message = ""
        try:
            answer = input("> ").strip()
            if answer == "0":
                return
            if not answer.isdecimal() or not 1 <= int(answer) <= len(actions):
                message = f"Choose a number from 0 to {len(actions)}."
                continue
            actions[int(answer) - 1][1](system)
            pause("menu")
        except Back:
            pass
        except ValueError as error:
            message = f"Not possible: {error}."
        except (EOFError, KeyboardInterrupt):
            print()
            return


def example(_):
    system = build(["Alpha", "Beta"], {"A1": "Alpha", "A2": "Alpha", "B1": "Beta"},
                   ["Yellow"], ["Tuna"])
    for name, grams in (("A1", 2500), ("A2", 4000), ("B1", 3000)):
        catch = system.record(name, "Yellow", "Tuna", grams)
        show_recording(system, system.boats[name], catch, no_pause)
    show_opening(system, system.close_and_open(system.period), no_pause)
    print("\nZone totals need 3 companies; this example has 2. Company totals always open.")


def seed(_):
    rows = make_catches()
    write_catches(rows)
    print(f"Wrote {len(rows)} invented catches to {CATCHES}")


def run(_):
    if not CATCHES.exists():
        seed(_)
    rows = read_catches()
    system = build(COMPANIES, {r["boat"]: r["company"] for r in rows}, ZONES, SPECIES,
                   rows[0]["period"])
    load(system, rows)
    results = system.close_and_open(system.period)
    show_opening(system, results, no_pause)
    print(f"\n{len(rows)} catches from {len(system.boats)} boats.")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = {"example": example, "seed": seed, "run": run}
    parser.add_argument("command", nargs="?", choices=commands, help="leave out for the menu")
    args = parser.parse_args()
    commands.get(args.command, interactive)(args)


if __name__ == "__main__":
    main()
