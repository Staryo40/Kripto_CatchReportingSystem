from typing import NamedTuple

from crypto.masking import MAX_ENTRIES, message_id, remove

LOOK_BACK = 6  # periods, for late entries


class Device(NamedTuple):
    identity_key: bytes
    mask_key: bytes


class UnknownID(Exception):
    pass


class Audience:
    def __init__(self):
        self.devices = {}
        self.found = {}  # message ID -> boat name
        self.searched = {}  # (boat, period) -> IDs computed so far

    def register(self, boat, identity_key, mask_key):
        self.devices[boat] = Device(identity_key, mask_key)

    def find_boats(self, ids, period):
        missing = {mid for mid in ids if mid not in self.found}
        for p in range(period, period - LOOK_BACK - 1, -1):
            for counter in range(MAX_ENTRIES):
                if not missing:
                    return
                for boat, device in self.devices.items():
                    if self.searched.get((boat, p), 0) > counter:
                        continue
                    mid = message_id(device.identity_key, p, counter)
                    self.found[mid] = boat
                    self.searched[boat, p] = counter + 1
                    missing.discard(mid)
        if missing:
            raise UnknownID(f"{len(missing)} entries belong to no registered boat")

    def mask(self, b, mask_key, mid):
        raise NotImplementedError

    def masks(self, half):
        self.find_boats(half.ids, half.bin.period)
        return [self.mask(half.bin, self.devices[self.found[mid]].mask_key, mid)
                for mid in half.ids]

    def open(self, half):
        return remove(half.h, self.masks(half))
