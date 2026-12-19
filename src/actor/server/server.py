from calendar import monthrange
from datetime import date, timedelta
from typing import NamedTuple, Optional

from crypto.keys import lock_server_key, new_key, seal_key
from crypto.masking import remove, server_masks
from crypto.message import open_message, read_header

WAITING_DAYS = 14
MIN_COMPANIES = 3


class Bin(NamedTuple):
    count: int  # 1 weight for KKP, 2 weight and 3 trips for scientists
    period: int
    company: Optional[int] = None
    zone: Optional[int] = None
    species: Optional[int] = None


class HalfOpened(NamedTuple):
    bin: Bin
    h: int
    ids: list


class RejectedMessage(Exception):
    pass


class NotReleased(Exception):
    pass


class Withheld(NotReleased):
    pass


class Server:
    def __init__(self):
        self.server_keys = {}
        self.seal_keys = {}
        self.delivery_keys = {}
        self.entries = {}  # message ID -> (header, (c1, c2, c3))
        self.bins = {}  # Bin -> list of message IDs
        self.closed, self.opened = set(), set()

    def register(self, delivery_key):
        number = len(self.delivery_keys) + 1
        self.delivery_keys[number] = delivery_key
        return number

    def report_stolen(self, number):
        self.delivery_keys[number] = None

    def start_period(self, period):
        if period not in self.server_keys:
            self.server_keys[period] = new_key()
            self.seal_keys[period] = seal_key(self.server_keys[period])

    def locked_key(self, number, period):
        delivery_key = self.delivery_keys[number]
        if delivery_key is None:
            raise PermissionError("this device was reported stolen")
        return lock_server_key(delivery_key, number, period, self.server_keys[period])

    def receive(self, message):
        try:
            period = read_header(message).period
            header, numbers = open_message(self.seal_keys[period], message)
        except (KeyError, ValueError) as error:
            raise RejectedMessage(str(error)) from error
        if header.mid not in self.entries:
            self.entries[header.mid] = (header, numbers)
            counted = self.counting_period(header.period)
            for b in (Bin(1, counted, company=header.company, species=header.species),
                      Bin(2, counted, zone=header.zone, species=header.species),
                      Bin(3, counted, zone=header.zone)):
                self.bins.setdefault(b, []).append(header.mid)
        return header.mid

    def counting_period(self, period):
        while period in self.closed:
            period += 1
        return period

    def close_period(self, period, today):
        year, month = period // 12, period % 12 + 1
        ready = date(year, month, monthrange(year, month)[1]) + timedelta(WAITING_DAYS)
        if today < ready:
            raise NotReleased(f"the period can be closed from {ready}")
        self.closed.add(period)

    def masked_sum(self, b):
        return remove(sum(self.entries[mid][1][b.count - 1] for mid in self.bins[b]), [])

    def half_open(self, b):
        """Remove the server masks from a whole bin, once."""
        if b.period not in self.closed:
            raise NotReleased("the period is not closed")
        if b in self.opened:
            raise NotReleased("the bin was already opened")
        ids = self.bins[b]
        if b.count != 1:
            companies = {self.entries[mid][0].company for mid in ids}
            if len(companies) < MIN_COMPANIES:
                raise Withheld(f"fewer than {MIN_COMPANIES} companies")
        masks = [server_masks(self.server_keys[self.entries[mid][0].period], mid)[b.count - 1]
                 for mid in ids]
        self.opened.add(b)
        return HalfOpened(b, remove(self.masked_sum(b), masks), list(ids))
