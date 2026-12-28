# Password Breach Checker

Has this password already been stolen? Check it against known data
breaches — without ever sending the password itself anywhere.

## The problem

People reuse passwords. When a site is breached, those passwords end up
in lists attackers try everywhere else. The usual advice — "use a
strong, unique password" — is hard to follow without a way to check
whether a password is already compromised and a way to make a better
one.

This tool does both, plus a strength meter that explains *why* a
password is weak instead of just saying so.

## How the breach check protects you

It uses the Have I Been Pwned **k-anonymity** API:

1. Your password is hashed with SHA-1 on this computer.
2. Only the **first 5 characters** of the hash are sent to the API.
3. The API returns every breached hash starting with those 5
   characters (hundreds of them).
4. The match is done **locally**.

The full password — and even its full hash — never leaves this machine.
You can verify this in `checker.py`: `breach_count()` sends only the
prefix in the URL.

## Features

- **Breach check** — how many known breaches contain this password
- **Strength meter** — length, character variety, common-password list,
  repeated/sequential patterns, entropy estimate in bits
- **Password generator** — cryptographically random (`secrets` module),
  guaranteed mix of character classes
- **Passphrase generator** — diceware-style, e.g. `river-candle-tiger-pearl`
- **Works offline** for the strength meter and generator; only the
  breach check needs internet, and a network failure is reported
  plainly instead of crashing

## Install

No dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/CyberObiX/password-breach-checker.git
cd password-breach-checker
```

## Run

**Command line:**

```bash
python cli.py check        # strength + breach check (password hidden as you type)
python cli.py strength     # strength meter only — works offline
python cli.py generate     # random 16-character password
python cli.py generate --length 20 --no-symbols
python cli.py passphrase   # 4-word passphrase
```

**Web UI:**

```bash
python app.py
# open http://127.0.0.1:8002
```

## Example

```bash
$ python cli.py check
Password:

Length: 8 characters
Entropy: ~37.6 bits
Character types: lowercase
Strength: Very weak (10/100)
  ! This is one of the most commonly used passwords in the world —
    attackers try it first.
  ! Mix character types: lowercase, UPPERCASE, digits and symbols.
  ! Low entropy — longer and more varied is stronger.

Checking known breaches (Have I Been Pwned, k-anonymity)…
  !! FOUND in 12,345 known data breaches.
     Change this password everywhere you use it — now.
```

(The breach count above is illustrative; the real number for `password`
is far higher.)

## Project structure

```
password-breach-checker/
├── checker.py             # breach check, strength meter, generators
├── cli.py                 # command-line interface
├── app.py                 # web UI (stdlib http.server)
└── tests/
    └── test_checker.py
```

## Tests

```bash
python -m unittest discover -s tests -v
```

The breach-check tests mock the network, so they run fully offline.

## Screenshots

<!-- Add screenshots of the web UI here. -->

## Notes and limits

- The common-password list is a small built-in set of the worst
  offenders. The full public lists contain millions of entries; this
  tool flags the passwords attackers try first.
- The passphrase wordlist is short (~120 words) and intended for
  demonstration. A production version would use a larger list such as
  the EFF's 7,776-word list.
- Never type a real password into a password checker you do not trust —
  including this one, if you did not read the code first. The code is
  short on purpose so you can check it.

## License

MIT — see [LICENSE](LICENSE).
