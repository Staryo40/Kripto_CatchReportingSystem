import csv
import random
from pathlib import Path

CATCHES = Path(__file__).resolve().parents[2] / "data" / "catches.csv"
FIELDS = ["period", "company", "boat", "trip", "zone", "species", "weight_g"]

COMPANIES = ["Alpha", "Beta", "Gamma", "Delta", "Epsilon"]
ZONES = ["Yellow", "White", "Violet"]
SPECIES = ["Tuna", "Skipjack", "Squid"]


def random_weight(rng):
    # grams, 2 to 500 kg
    return rng.randint(20, 5000) * 100


def make_catches(boats_per_company=3, trips=4, catches_per_trip=5, period="2026-12", seed=2026):
    rng = random.Random(seed)
    rows = []
    for trip in range(1, trips + 1):
        for company in COMPANIES:
            for number in range(1, boats_per_company + 1):
                zones = rng.sample(ZONES, rng.randint(1, 2))
                for _ in range(catches_per_trip):
                    rows.append({
                        "period": period, "company": company, "boat": f"{company[0]}{number}",
                        "trip": trip, "zone": rng.choice(zones),
                        "species": rng.choices(SPECIES, weights=[5, 3, 1])[0],
                        "weight_g": random_weight(rng),
                    })
    return rows


def write_catches(rows, path=CATCHES):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as file:
        writer = csv.DictWriter(file, FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def read_catches(path=CATCHES):
    with open(path, newline="") as file:
        return [{**row, "trip": int(row["trip"]), "weight_g": int(row["weight_g"])}
                for row in csv.DictReader(file)]
