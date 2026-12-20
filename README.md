# Catch Reporting System: Fisheries Quota Monitoring with Lightweight Homomorphic Encryption

<p align="center">
    <a href="https://www.python.org/">
        <img src="https://img.shields.io/badge/Python-3.13%2B-3776AB?style=flat&logo=python&logoColor=white" alt="Python"/>
    </a>
    <a href="https://csrc.nist.gov/pubs/sp/800/232/final">
        <img src="https://img.shields.io/badge/Ascon-NIST_SP_800--232-1F4E79?style=flat" alt="Ascon"/>
    </a>
    <a href="https://docs.pytest.org/">
        <img src="https://img.shields.io/badge/pytest-Testing-0A9EDC?style=flat&logo=pytest&logoColor=white" alt="pytest"/>
    </a>
</p>

<p align="center">
    <img src="public/App.gif" alt="Two catches followed from the boat to the total that KKP reads" width="700"/>
</p>

Fishing boats have to report every catch so that quotas can be monitored, but a catch report also tells competitors where the good catches are. In this system, boats report every catch, the Ministry of Marine Affairs and Fisheries (KKP) and the scientists who advise on quotas read only totals, and the server in between adds up weights it cannot read.

Each weight is hidden by two masks made with Ascon, the lightweight cryptography standard of NIST. One can only be removed by the server, the other only by the party that receives the total. Adding the hidden weights also adds the weights inside them, which makes the scheme additively homomorphic without any public-key operation on the boat.

This is the implementation for the IF4020 Cryptography paper *Cryptography-Based Catch Reporting System for Fisheries Quota Monitoring Using Lightweight Homomorphic Encryption* (Institut Teknologi Bandung, 2026). It is a research prototype: the fleet and its catches are invented, and the code is written for clarity, not hardened for real use.

---

## Table of Contents

- [Features](#features)
- [Program Structure](#program-structure)
- [Technology and Frameworks](#technology-and-frameworks)
- [Program Requirements](#program-requirements)
- [Running the Program](#running-the-program)
- [How the Encryption Works](#how-the-encryption-works)
- [Design Decisions](#design-decisions)
- [Test Results](#test-results)
- [Security Analysis](#security-analysis)
- [Performance](#performance)
- [Creator](#creator)
- [License](#license)

---

## Features

- Follow a catch through all seven stages, from the boat to the final total, with the real numbers at every stage
- See what each party sees: a boat, the server, KKP, or the scientists
- Read the total weight per company (KKP), and the total weight and number of trips per zone (scientists)
- Add companies, boats, and zones, start new trips, and end the month
- Run a simulated month of 300 catches from 15 boats and check every total against the true sum
- Measure the cost per catch and compare it with Paillier encryption

---

## Program Structure

The code is split by party, so each one holds only the keys it would have in reality.

1. `src/crypto`: Ascon, the masks, the keys, and the 63-byte message
2. `src/actor`: the boat device, the server, and the audiences (KKP and the scientists)
3. `src/data`: names, and the generator of the simulated fleet
4. `data`: the simulated catches, published benchmarks, and measured results
5. `tests`: automatic tests and the official Ascon test vectors

```bash
.
├── data
│   ├── benchmarks          # NIST measurements of Ascon on microcontrollers
│   ├── results             # output of experiment.py
│   └── catches.csv         # simulated month
├── public                  # images of this README
├── src
│   ├── actor
│   │   ├── audience        # KKP and the scientists: open totals
│   │   ├── boat            # record, mask, seal, send
│   │   └── server          # check, sort, half-open
│   ├── crypto              # ascon, masking, keys, message
│   ├── data                # names, simulated fleet
│   ├── experiment.py       # measurements
│   ├── main.py             # command line
│   └── system.py           # connects the actors
└── tests
    └── vectors             # official Ascon test vectors
```

---

## Technology and Frameworks

- **Python** – the whole system, using only the standard library
- **Ascon-CXOF128** – makes the masks and the message IDs (own implementation)
- **Ascon-AEAD128** – seals the messages and delivers the monthly server key (own implementation)
- **pytest** – automatic tests

---

## Program Requirements

- **Python 3.13 or newer** – runs the program (tested with 3.13 and 3.14)
- **pytest** – only needed for the tests

---

## Running the Program

Run every command from the root folder of this repository. The program itself needs no installation.

### Interactive Mode

```bash
python src/main.py
```

Record a few catches, then end the month to open the totals. Choose `0` in the menu to stop. Nothing is saved.

### Other Commands

| Command | What it does |
| --- | --- |
| `python src/main.py example` | Follows three catches through every stage |
| `python src/main.py run` | Runs the simulated month and checks every total |
| `python src/main.py seed` | Writes the simulated catches to `data/catches.csv` again |
| `python src/experiment.py` | Repeats the measurements and overwrites `data/results/` |

### Running Tests

1. Install pytest in a virtual environment
```bash
python -m venv venv
source venv/bin/activate
pip install pytest
```

2. Run the tests
```bash
python -m pytest
```

---

## How the Encryption Works

<p align="center">
    <img src="public/WholeLoop.png" alt="The seven stages, from recording a catch on the boat to reading the total" width="700"/>
</p>

For every catch, the boat hides the weight $w$ with a server mask $s$ and an audience mask $r$:

$$c = w + s + r \pmod{2^{64}}$$

Both masks come from Ascon-CXOF128, using a secret key and the ID of the message. Whoever has the key can make the same mask again. Every message has a new ID, so a mask is never used twice.

When the month ends, the server adds up the hidden weights of one group, such as all catches of one company, and removes its own masks. The result $H$ is still hidden by the audience masks:

$$H = \sum c - \sum s \pmod{2^{64}}$$

The server sends $H$ and the message IDs to the audience, which makes its own masks again and reads the total:

$$T = H - \sum r \pmod{2^{64}} = \sum w$$

A small example with invented masks:

| | Weight | Server mask | KKP mask | Sent |
| --- | ---: | ---: | ---: | ---: |
| Catch 1 | 25 | 30 | 41 | 96 |
| Catch 2 | 40 | 12 | 17 | 69 |
| **Sum** | **65** | **42** | **58** | **165** |

The server computes 165 − 42 = 123, and KKP computes 123 − 58 = 65. The server never learns the total, and KKP never receives 25 or 40.

The weight is hidden twice, once for KKP and once for the scientists, so neither can open totals meant for the other. Trips are counted the same way: the first catch in a zone on each trip carries a hidden 1, and later ones a hidden 0.

---

## Design Decisions

- **Additive masking instead of public-key homomorphic encryption**: the messages stay small and the boat needs only a cheap device. In return, the boats hold secret keys.
- **A new server key every month**: a leaked key is useful for one month only, and a stolen device stops receiving keys once it is reported.
- **No device ID in the message**: the server cannot tell which boat sent a message. KKP and the scientists can, because they recompute the message IDs.
- **14 days of waiting before a month is closed**: boats at sea report late. Anything later counts in the next month.
- **At least 3 companies per zone total**: with only two, a company could subtract its own catch and find the other's.

---

## Test Results

| Test | Result |
| --- | --- |
| Official test vectors, Ascon-AEAD128 | 1,089 of 1,089 correct |
| Official test vectors, Ascon-CXOF128 | 1,089 of 1,089 correct |
| Simulated month, 300 catches from 15 boats | 26 of 26 opened totals correct, 1 withheld (fewer than 3 companies) |

The tests also cover repeated messages, late messages, and boats that have not received the new key yet.

---

## Security Analysis

Some attacks succeed. `tests/test_limits.py` carries them out, so the limits of the design are tested as well.

| Attack on a single catch | Result |
| --- | --- |
| An outsider changes a message | Rejected |
| The server tries to read a weight | Fails, the audience mask remains |
| The server and KKP cooperate | **The weight is read** |
| KKP has a captured device and intercepts the message | **The weight is read** |
| An outsider has a captured device and changes a message | **Accepted, the weight is changed** |

Other known limits:

- The server sees the company, zone, species, and month of every message.
- A total made of one catch reveals that catch.
- An audience cannot detect that the server left out a message.
- The system cannot tell whether a fisher typed the true weight.

---

## Performance

One catch compared with a 2048-bit Paillier key, both in plain Python on an AMD Ryzen 7 8845HS:

| | This system | Paillier-2048 |
| --- | ---: | ---: |
| Message size | 63 bytes | 1,575 bytes |
| Time on the boat | 0.909 ms | 208.9 ms |

Estimated Ascon time per catch on small chips, based on [NIST's measurements](data/benchmarks/SOURCE.md) of Ascon v1.2. Sending the message is not included.

| Chip | Core | RAM | Time |
| --- | --- | ---: | ---: |
| ATmega328P | 8-bit AVR, 16 MHz | 2 KB | 25.2 ms |
| ATmega4809 | 8-bit AVR, 16 MHz | 6 KB | 19.4 ms |
| SAMD21G18A | Cortex-M0+, 48 MHz | 32 KB | 2.2 ms |
| nRF52840 | Cortex-M4, 64 MHz | 256 KB | 0.56 ms |
| AT91SAM3X8E | Cortex-M3, 84 MHz | 96 KB | 0.47 ms |

---

## Creator

| **Name**   | Aryo Wisanggeni |
|------------|--------|
| **NIM** | 13523100 |
| **Github** | [![GitHub](https://img.shields.io/badge/GitHub-@Staryo40-181717?style=flat&logo=github)](https://github.com/Staryo40) |

---

## License

This project is released under the [MIT License](LICENSE). The Ascon test vectors in `tests/vectors` come from [ascon-c](https://github.com/ascon/ascon-c) and are released under CC0 1.0.
