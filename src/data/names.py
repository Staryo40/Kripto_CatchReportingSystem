import re

GREEK = ("Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron "
         "Pi Rho Sigma Tau Upsilon Phi Chi Psi Omega").split()


class Names:
    def __init__(self):
        self.companies, self.zones, self.species = [], [], []
        self.boats = {}  # boat name -> company name

    def add_company(self, name):
        name = name.strip().capitalize()
        if name not in GREEK:
            raise ValueError("a company is named after a Greek letter, such as Delta")
        for other in self.companies:
            if other[0] == name[0]:
                raise ValueError(f"{other} already uses the letter {name[0]}, "
                                 "so boat names would be ambiguous")
        self.companies.append(name)
        return name

    def add_zone(self, name):
        return self._add(self.zones, name, "zone", 255)

    def add_species(self, name):
        return self._add(self.species, name, "species", 65535)

    def _add(self, known, name, kind, limit):
        name = name.strip().capitalize()
        if not name.isalpha():
            raise ValueError(f"a {kind} name has letters only")
        if name in known:
            raise ValueError(f"{name} already exists")
        if len(known) >= limit:
            raise ValueError(f"no more than {limit} {kind} names")
        known.append(name)
        return name

    def next_boat(self, company):
        used = [int(b[1:]) for b, c in self.boats.items() if c == company]
        return f"{company[0]}{max(used, default=0) + 1}"

    def add_boat(self, company, name):
        name = name.strip().upper()
        if not re.fullmatch(company[0] + r"[1-9][0-9]{0,5}", name):
            raise ValueError(f"a boat of {company} is named {company[0]} and a number, "
                             f"such as {self.next_boat(company)}")
        if name in self.boats:
            raise ValueError(f"{name} already exists")
        self.boats[name] = company
        return name


def period_code(text):
    """'2026-12' -> months since year 0"""
    year, month = map(int, text.split("-"))
    return year * 12 + month - 1


def period_text(code):
    return f"{code // 12}-{code % 12 + 1:02d}"
