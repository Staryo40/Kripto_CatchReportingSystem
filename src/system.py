"""Plays the port and the network, and keeps the true weights to check the totals."""
from calendar import monthrange
from datetime import date, timedelta
from typing import NamedTuple, Optional

from actor.audience.audience import UnknownID
from actor.audience.kkp import KKP
from actor.audience.scientists import Scientists
from actor.boat.device import Boat
from actor.server.server import WAITING_DAYS, Server, Withheld
from crypto.keys import new_key
from data.names import Names, period_code


class Result(NamedTuple):
    half: Optional[object]  # None when withheld
    bin: object
    masks: int
    total: Optional[int]
    truth: int
    note: str = ""


class System:
    def __init__(self, period="2026-12"):
        self.names = Names()
        self.server, self.kkp, self.scientists = Server(), KKP(), Scientists()
        self.boats = {}
        self.truth = []  # (counted period, company, zone, species, grams, flag)
        self.results = []
        self.period = period_code(period)
        self.server.start_period(self.period)

    def add_boat(self, company, name):
        name = self.names.add_boat(company, name)
        kkp_key, scientist_key, identity_key, delivery_key = (new_key() for _ in range(4))
        self.kkp.register(name, identity_key, kkp_key)
        self.scientists.register(name, identity_key, scientist_key)
        number = self.server.register(delivery_key)
        boat = Boat(name, self.names.companies.index(company), kkp_key, scientist_key,
                    identity_key, delivery_key, number)
        boat.receive_server_key(self.period, self.server.locked_key(number, self.period))
        boat.start_period(self.period)
        self.boats[name] = boat
        return boat

    def record(self, boat, zone, species, grams, send=True):
        catch = self.boats[boat].record(self.names.zones.index(zone),
                                        self.names.species.index(species), grams)
        if send:
            self.send(boat)
        return catch

    def send(self, name):
        boat = self.boats[name]
        for catch in list(boat.outbox.values()):
            new = catch.mid not in self.server.entries
            boat.confirm(self.server.receive(catch.message))
            if new:
                self.truth.append((self.server.counting_period(catch.period), boat.company,
                                   catch.zone, catch.species, catch.grams, catch.flag))

    def true_total(self, b):
        return sum(flag if b.count == 3 else grams
                   for period, company, zone, species, grams, flag in self.truth
                   if period == b.period and b.company in (None, company)
                   and b.zone in (None, zone) and b.species in (None, species))

    def next_month(self):
        self.period += 1
        self.server.start_period(self.period)
        for boat in self.boats.values():
            if self.server.delivery_keys[boat.number] is not None:
                boat.receive_server_key(self.period,
                                        self.server.locked_key(boat.number, self.period))
            boat.start_period(self.period)

    def close_and_open(self, period):
        year, month = period // 12, period % 12 + 1
        last_day = date(year, month, monthrange(year, month)[1])
        self.server.close_period(period, last_day + timedelta(WAITING_DAYS))
        results = []
        for b in sorted(b for b in self.server.bins if b.period == period):
            audience = self.kkp if b.count == 1 else self.scientists
            truth = self.true_total(b)
            try:
                half = self.server.half_open(b)
            except Withheld as reason:
                results.append(Result(None, b, 0, None, truth, f"withheld: {reason}"))
                continue
            try:
                masks = sum(audience.masks(half))
                results.append(Result(half, b, masks, audience.open(half), truth))
            except UnknownID as reason:
                results.append(Result(half, b, 0, None, truth, f"unreadable: {reason}"))
        self.results += results
        return results


def build(companies, boats, zones, species, period="2026-12"):
    system = System(period)
    for name in companies:
        system.names.add_company(name)
    for name in zones:
        system.names.add_zone(name)
    for name in species:
        system.names.add_species(name)
    for name, company in boats.items():
        system.add_boat(company, name)
    return system


def load(system, rows):
    trips = {}
    for row in rows:
        boat = row["boat"]
        if trips.get(boat) != row["trip"]:
            system.boats[boat].start_trip()
            trips[boat] = row["trip"]
        system.record(boat, row["zone"], row["species"], row["weight_g"])
