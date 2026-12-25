# Hospital Security Demo

A small Python command-line project that shows four attacks against a fictional
hospital system, and how a layered design (Defence in Depth) stops them.

> **For education only.** The vulnerable mode is insecure on purpose. All data is
> fake. Run it only on your own computer.

## Attacks

| Command name | Attack | Target | STRIDE |
|---|---|---|---|
| `sqli` | SQL injection | Login | Spoofing, Tampering, Information disclosure |
| `shell` | Shell injection | Device ping tool | Elevation of privilege, Information disclosure |
| `path` | Path traversal | Patient record reader | Information disclosure |
| `brute` | Brute force | Login | Spoofing |

## Defence layers

| Layer | What it does |
|---|---|
| 1. Validation | Accepts only the expected input format |
| 2. Authentication | scrypt password hashing, lockout after 5 failures |
| 3. Authorization | Role permissions and record ownership |
| 4. Safe execution | Parameterized SQL, no shell, path containment |
| 5. Audit log | Records every request (always on, does not block) |

Layers 1 to 4 can be switched off one by one to see what each contributes.

## Setup

Requires Python 3.10 or later. The demos and tests use only the standard library;
`matplotlib` is needed only for the chart.

```
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

On Linux or macOS, use `python3 -m venv .venv` and `source .venv/bin/activate`.

## Usage

The database is recreated with fake data on every demo and benchmark run.

```
python main.py demo sqli --mode vulnerable
python main.py demo sqli --mode secure
python main.py demo sqli --mode secure --disable validation
python main.py benchmark --chart
python main.py log
```

Replace `sqli` with `shell`, `path` or `brute` for the other attacks.

Run the tests:

```
python -m unittest discover tests -t .
```

## Benchmark

The benchmark runs 16 attack cases and 10 legitimate requests against 10 layer
configurations. Results are saved in `results/`.

![Attacks stopped by each configuration](results/benchmark.png)

## Project structure

```
main.py          command-line interface
services.py      hospital services, vulnerable and secure paths
database.py      SQLite tables and fake data
benchmark.py     layer comparison and chart
attacks/         attack payloads and success checks
security/        the five defence layers
data/            fake patient records and a fake secret
tests/           automated tests
results/         benchmark output
```

## Limitations

- The 16 attack cases were written for this project. Stopping all of them does not
  prove that the system is secure.
- Strict validation rejects the legitimate username `o'brien`.
- Account lockout can be abused to lock out real users, and does not stop password
  spraying (one password tried on many accounts).
- Failed login counts are kept in memory and are lost when the program stops.
- The database keeps a plaintext password column, used only by the vulnerable mode.
  A real system must store only the hash.
