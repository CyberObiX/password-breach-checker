"""Command-line interface for the Password Breach Checker.

Usage:
    python cli.py check          # prompt for a password (hidden input)
    python cli.py strength       # strength meter only, works offline
    python cli.py generate       # random 16-char password
    python cli.py generate --length 20 --no-symbols
    python cli.py passphrase     # 4-word passphrase
    python cli.py passphrase --words 5

The password you type is never printed, logged or stored. The breach
check sends only the first 5 characters of the password's SHA-1 hash.
"""

from __future__ import annotations

import argparse
import getpass

from checker import breach_count, generate_passphrase, generate_password, strength


def _print_strength(report) -> None:
    print(f"\nLength: {report.password_length} characters")
    print(f"Entropy: ~{report.entropy_bits} bits")
    print(f"Character types: {', '.join(report.classes) or 'none'}")
    print(f"Strength: {report.verdict} ({report.score}/100)")
    for warning in report.warnings:
        print(f"  ! {warning}")


def _check(password: str) -> int:
    report = strength(password)
    _print_strength(report)
    print("\nChecking known breaches (Have I Been Pwned, k-anonymity)…")
    breach = breach_count(password)
    if not breach.checked:
        print(f"  ? {breach.error}")
        print("  Strength result above still stands; try the breach "
              "check again when you are online.")
    elif breach.count and breach.count > 0:
        print(f"  !! FOUND in {breach.count:,} known data breaches.")
        print("     Change this password everywhere you use it — now.")
    else:
        print("  OK — not found in any known breach.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check a password against known breaches, "
                    "measure its strength, or generate a strong one.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("check", help="Strength + breach check for a password")
    sub.add_parser("strength", help="Strength meter only (offline)")

    gen = sub.add_parser("generate", help="Generate a random password")
    gen.add_argument("--length", type=int, default=16)
    gen.add_argument("--no-symbols", action="store_true")

    phrase = sub.add_parser("passphrase", help="Generate a passphrase")
    phrase.add_argument("--words", type=int, default=4)
    phrase.add_argument("--separator", default="-")

    args = parser.parse_args(argv)

    if args.command == "generate":
        print(generate_password(length=args.length,
                                use_symbols=not args.no_symbols))
        return 0
    if args.command == "passphrase":
        print(generate_passphrase(words=args.words,
                                  separator=args.separator))
        return 0

    password = getpass.getpass("Password: ")
    if not password:
        print("No password entered.")
        return 1
    if args.command == "strength":
        _print_strength(strength(password))
        return 0
    return _check(password)


if __name__ == "__main__":
    raise SystemExit(main())
