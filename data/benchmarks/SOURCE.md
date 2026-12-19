`nist_ascon.csv` is an extract of the measurements NIST made for its lightweight cryptography
project, downloaded 19 December 2026 from
https://github.com/usnistgov/Lightweight-Cryptography-Benchmarking (folder `benchmarks`).
The chips' clock speed and memory come from NIST IR 8454, Table 8.

- `h(x)`: time to hash x bytes. `enc(32:32)`: time to encrypt 32 bytes with 32 bytes of associated data.
- Per chip there are two rows: the fastest code NIST measured and the smallest in flash.
- NIST measured Ascon v1.2 (Ascon-Hash or Ascon-Xof, and Ascon-128a). The final standard, SP 800-232,
  uses the same permutation and number of rounds; byte order and starting values changed.
