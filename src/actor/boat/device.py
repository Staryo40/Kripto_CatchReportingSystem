from dataclasses import dataclass, field

from crypto import masking
from crypto.keys import seal_key, unlock_server_key
from crypto.masking import MAX_ENTRIES, hide
from crypto.message import Header, seal_message


@dataclass
class Catch:
    period: int
    zone: int
    species: int
    grams: int
    flag: int
    mid: bytes = b""
    server_masks: tuple = ()  # s1, s2, s3
    audience_masks: tuple = ()  # r1, r2, r3
    numbers: tuple = ()  # c1, c2, c3
    message: bytes = field(default=b"", repr=False)


class Boat:
    def __init__(self, name, company, kkp_key, scientist_key, identity_key,
                 delivery_key, number):
        self.name, self.company = name, company
        self.kkp_key, self.scientist_key, self.identity_key = kkp_key, scientist_key, identity_key
        self.delivery_key, self.number = delivery_key, number
        self.server_keys = {}
        self.seal_keys = {}
        self.counters = {}  # permanent memory on a real device
        self.period = None
        self.zones_this_trip = set()
        self.catches = []
        self.waiting = []  # no server key yet
        self.outbox = {}  # not confirmed yet

    def receive_server_key(self, period, locked):
        self.server_keys[period] = unlock_server_key(self.delivery_key, self.number,
                                                     period, locked)
        self.seal_keys[period] = seal_key(self.server_keys[period])
        ready = [c for c in self.waiting if c.period == period]
        self.waiting = [c for c in self.waiting if c.period != period]
        for catch in ready:
            self._mask_and_seal(catch)

    def start_period(self, period):
        self.period = period
        self._delete_old_keys()

    def start_trip(self):
        self.zones_this_trip.clear()

    def record(self, zone, species, grams):
        if not 0 < grams < 2**40:
            raise ValueError("the weight must be above zero and realistic")
        if sum(c.period == self.period for c in self.catches) >= MAX_ENTRIES:
            raise ValueError(f"a boat can report {MAX_ENTRIES} entries per period")
        # the flags add up to the number of trips
        flag = 0 if zone in self.zones_this_trip else 1
        self.zones_this_trip.add(zone)
        catch = Catch(self.period, zone, species, grams, flag)
        self.catches.append(catch)
        if self.period in self.server_keys:
            self._mask_and_seal(catch)
        else:
            self.waiting.append(catch)
        return catch

    def _mask_and_seal(self, catch):
        counter = self.counters.get(catch.period, 0)
        self.counters[catch.period] = counter + 1  # stored first: never reused
        server_key = self.server_keys[catch.period]
        mid = masking.message_id(self.identity_key, catch.period, counter)
        s = masking.server_masks(server_key, mid)
        r = (masking.kkp_mask(self.kkp_key, mid),
             *masking.scientist_masks(self.scientist_key, mid))
        values = (catch.grams, catch.grams, catch.flag)
        catch.mid, catch.server_masks, catch.audience_masks = mid, s, r
        catch.numbers = tuple(map(hide, values, s, r))
        header = Header(mid, self.company, catch.zone, catch.species, catch.period)
        catch.message = seal_message(self.seal_keys[catch.period], header, catch.numbers)
        self.outbox[mid] = catch

    def confirm(self, mid):
        self.outbox.pop(mid, None)
        self._delete_old_keys()

    def _delete_old_keys(self):
        # a captured device must not open old entries
        needed = {c.period for c in self.outbox.values()}
        self.server_keys = {p: key for p, key in self.server_keys.items()
                            if p >= self.period or p in needed}
        self.seal_keys = {p: self.seal_keys[p] for p in self.server_keys}
