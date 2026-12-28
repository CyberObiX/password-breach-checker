"""Password Breach Checker — core engine.

Three things, all local except the breach lookup:

1. Breach check via the Have I Been Pwned k-anonymity API: only the
   first 5 characters of the password's SHA-1 hash ever leave this
   computer. The API returns every hash suffix with that prefix and the
   match is done locally, so the full password — and even its full hash —
   is never sent anywhere.
2. Strength meter: length, character variety, common-password list,
   repeated/sequential patterns and an entropy estimate.
3. Secure generator: cryptographically random passwords and passphrases
   (``secrets`` module, never ``random``).

If the breach database cannot be reached, the strength meter and the
generator still work offline and the breach result says so plainly.
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import string
import urllib.error
import urllib.request
from dataclasses import dataclass, field

HIBP_RANGE_URL = "https://api.haveibeenpwned.com/range/{}"
HIBP_TIMEOUT_SECONDS = 10

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class StrengthReport:
    password_length: int
    score: int  # 0-100
    verdict: str  # Very weak / Weak / Fair / Strong / Very strong
    entropy_bits: float
    classes: list[str]
    warnings: list[str] = field(default_factory=list)


@dataclass
class BreachReport:
    checked: bool
    count: int | None  # times the password appeared in breaches
    error: str | None = None


# ---------------------------------------------------------------------------
# Common passwords (a small built-in list of the most reused passwords;
# the full public lists contain millions — this covers the worst offenders)
# ---------------------------------------------------------------------------

COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345",
    "1234", "111111", "1234567", "dragon", "123123", "baseball",
    "abc123", "football", "monkey", "letmein", "696969", "shadow",
    "master", "666666", "qwertyuiop", "123321", "mustang", "1234567890",
    "michael", "654321", "superman", "1qaz2wsx", "7777777", "fuckyou",
    "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1",
    "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster",
    "soccer", "harley", "batman", "andrew", "tigger", "sunshine",
    "iloveyou", "fuckme", "charlie", "thomas", "hockey", "ranger",
    "daniel", "starwars", "klaster", "george", "asshole", "computer",
    "michelle", "jessica", "pepper", "1111", "zxcvbn", "555555",
    "11111111", "131313", "freedom", "pass", "fuck", "maggie",
    "159753", "aaaaaa", "ginger", "princess", "joshua", "cheese",
    "amanda", "summer", "love", "ashley", "6969", "nicole", "chelsea",
    "biteme", "matthew", "access", "yankees", "987654321", "dallas",
    "austin", "thunder", "taylor", "matrix", "william", "corvette",
    "hello", "martin", "heather", "secret", "fucker", "merlin",
    "diamond", "1234qwer", "gfhjkm", "hammer", "silver", "222222",
    "88888888", "anthony", "justin", "test", "bailey", "q1w2e3r4t5",
    "patrick", "internet", "scooter", "orange", "11111", "golfer",
    "cookie", "richard", "samantha", "bigdog", "guitar", "jackson",
    "whatever", "mickey", "chicken", "sparky", "snoopy", "maverick",
    "phoenix", "camaro", "seattle", "bulldog", "compaq", "purple",
    "andrea", "wizard", "chocolate", "miller", "melissa", "steven",
}

# Words for passphrases. A short, memorable wordlist — a real deployment
# would use a larger list (e.g. EFF's 7,776-word list).
PASSPHRASE_WORDS = (
    "apple", "river", "candle", "meadow", "bridge", "copper", "falcon",
    "garden", "harbor", "island", "jungle", "lantern", "marble",
    "noble", "orchard", "pepper", "quartz", "rocket", "silver",
    "tiger", "umbrella", "velvet", "walnut", "yellow", "zephyr",
    "anchor", "breeze", "comet", "delta", "ember", "frost", "glacier",
    "horizon", "ivory", "jasper", "koala", "lemon", "mango", "night",
    "ocean", "pilot", "raven", "saddle", "thunder", "violet", "willow",
    "yonder", "cedar", "dawn", "eagle", "fern", "grove", "hazel",
    "iris", "juniper", "kite", "lilac", "maple", "nova", "onyx",
    "pearl", "quill", "ridge", "sable", "timber", "opal", "pine",
    "rain", "sage", "tulip", "elm", "ash", "birch", "coral", "dusk",
    "flint", "granite", "heather", "jade", "kelp", "lark", "mist",
    "north", "olive", "plum", "reed", "stone", "teak", "urban",
    "vine", "wolf", "yarn", "zinc", "amber", "basalt", "clover",
)


# ---------------------------------------------------------------------------
# Breach check (Have I Been Pwned k-anonymity)
# ---------------------------------------------------------------------------


def sha1_prefix_suffix(password: str) -> tuple[str, str]:
    """Split the SHA-1 hash of a password into the 5-char prefix that is
    safe to send and the remaining suffix that stays local."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def breach_count(password: str,
                 opener=None) -> BreachReport:
    """Return how many times ``password`` appears in known breaches.

    Only the first 5 characters of the SHA-1 hash are sent to the API.
    ``opener`` is an injectable urlopen (used by the tests); when omitted
    the real network is used. Network failure returns checked=False.
    """
    prefix, suffix = sha1_prefix_suffix(password)
    open_url = opener or urllib.request.urlopen
    try:
        request = urllib.request.Request(
            HIBP_RANGE_URL.format(prefix),
            headers={"User-Agent": "password-breach-checker"},
        )
        with open_url(request, timeout=HIBP_TIMEOUT_SECONDS) as response:
            body = response.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        return BreachReport(checked=False, count=None,
                            error=f"Could not reach the breach database: "
                                  f"{exc.reason}")
    except Exception as exc:  # network, TLS, timeout — all the same to us
        return BreachReport(checked=False, count=None,
                            error=f"Could not reach the breach database: {exc}")

    for line in body.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix.strip().upper() == suffix:
            try:
                return BreachReport(checked=True, count=int(count.strip()))
            except ValueError:
                pass
    return BreachReport(checked=True, count=0)


# ---------------------------------------------------------------------------
# Strength meter
# ---------------------------------------------------------------------------


def estimate_entropy(password: str) -> float:
    """Rough entropy in bits: length x log2(size of the character pool)."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33  # printable punctuation/symbols
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def strength(password: str) -> StrengthReport:
    """Score a password 0-100 and explain the verdict."""
    warnings: list[str] = []
    classes: list[str] = []
    if re.search(r"[a-z]", password):
        classes.append("lowercase")
    if re.search(r"[A-Z]", password):
        classes.append("uppercase")
    if re.search(r"\d", password):
        classes.append("digits")
    if re.search(r"[^a-zA-Z0-9]", password):
        classes.append("symbols")

    score = 0
    length = len(password)

    if length >= 16:
        score += 35
    elif length >= 12:
        score += 25
    elif length >= 8:
        score += 15
    elif length >= 6:
        score += 5
    else:
        warnings.append("Very short — aim for at least 12 characters.")

    score += min(25, (len(classes) - 1) * 10) if classes else 0
    if len(classes) < 3:
        warnings.append("Mix character types: lowercase, UPPERCASE, "
                        "digits and symbols.")

    entropy = estimate_entropy(password)
    if entropy >= 80:
        score += 30
    elif entropy >= 60:
        score += 20
    elif entropy >= 40:
        score += 10
    else:
        warnings.append("Low entropy — longer and more varied is stronger.")

    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        score = min(score, 10)
        warnings.append("This is one of the most commonly used passwords "
                        "in the world — attackers try it first.")
    elif any(common in lowered for common in
             ("password", "qwerty", "123456", "admin", "letmein")):
        score = min(score, 25)
        warnings.append("Contains a very common password fragment.")

    if re.search(r"(.)\1{2,}", password):
        score -= 10
        warnings.append("Contains a character repeated 3+ times in a row.")
    if re.search(
            r"(?:012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)",
            lowered):
        score -= 10
        warnings.append("Contains a simple sequence (123, abc, ...).")

    score = max(0, min(100, score))
    if score >= 80:
        verdict = "Very strong"
    elif score >= 60:
        verdict = "Strong"
    elif score >= 40:
        verdict = "Fair"
    elif score >= 20:
        verdict = "Weak"
    else:
        verdict = "Very weak"

    return StrengthReport(
        password_length=length,
        score=score,
        verdict=verdict,
        entropy_bits=round(entropy, 1),
        classes=classes,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------


def generate_password(length: int = 16, use_symbols: bool = True) -> str:
    """Cryptographically random password (``secrets``, never ``random``)."""
    if length < 8:
        raise ValueError("Password length must be at least 8.")
    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{};:,.<>?"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        # Guarantee at least one of each requested class.
        has_lower = any(c.islower() for c in candidate)
        has_upper = any(c.isupper() for c in candidate)
        has_digit = any(c.isdigit() for c in candidate)
        has_symbol = (not use_symbols
                      or any(c in "!@#$%^&*()-_=+[]{};:,.<>?"
                             for c in candidate))
        if has_lower and has_upper and has_digit and has_symbol:
            return candidate


def generate_passphrase(words: int = 4, separator: str = "-") -> str:
    """Diceware-style passphrase from the built-in wordlist."""
    if words < 3:
        raise ValueError("Use at least 3 words for a passphrase.")
    return separator.join(secrets.choice(PASSPHRASE_WORDS)
                          for _ in range(words))
