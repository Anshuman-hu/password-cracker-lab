"""
strength_estimator.py
----------------------
Estimates password strength via Shannon entropy and projects
theoretical brute-force cracking time across a few illustrative
adversary hardware profiles.

This module performs no actual cracking - it is purely a calculator
that helps explain WHY short/low-entropy passwords are weak.
"""

import math
from dataclasses import dataclass


# Illustrative, order-of-magnitude guesses per second for different
# attacker hardware classes, for TEACHING purposes only. Real figures
# vary enormously by hash algorithm (bcrypt vs. unsalted MD5), hardware
# generation, and implementation - do not treat these as authoritative.
HARDWARE_PROFILES = {
    "Online attack (rate-limited, ~10/sec)": 10,
    "Offline, single CPU (~1e7/sec, fast hash)": 1e7,
    "Offline, single high-end GPU (~1e10/sec, fast hash)": 1e10,
    "Offline, GPU cluster (~1e12/sec, fast hash)": 1e12,
}


@dataclass
class StrengthReport:
    length: int
    charset_size: int
    entropy_bits: float
    keyspace: float
    crack_time_estimates: dict  # profile name -> human-readable time


def _charset_size(password: str) -> int:
    """
    Estimate the size of the character set the password draws from,
    based on which character classes are present. This is a common
    simplification for entropy estimation (not a true measure of
    randomness - a password could reuse the same small charset non-
    randomly and still get an inflated score here).
    """
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(not c.isalnum() for c in password):
        size += 32  # approx. printable symbol count
    return max(size, 1)


def shannon_entropy_bits(password: str) -> float:
    """
    Classic 'charset-based' entropy estimate:
        bits = length * log2(charset_size)
    This is the standard teaching formula (sometimes loosely called
    'Shannon entropy' in intro security courses), distinct from the
    true information-theoretic Shannon entropy of the password's
    actual character distribution. We also compute the latter for
    comparison.
    """
    charset = _charset_size(password)
    return len(password) * math.log2(charset)


def true_shannon_entropy_bits(password: str) -> float:
    """
    Actual Shannon entropy based on observed character frequency
    distribution within this specific password string, times length.
    Included to show students the difference between 'theoretical
    keyspace entropy' and 'empirical string entropy'.
    """
    if not password:
        return 0.0
    freq = {}
    for c in password:
        freq[c] = freq.get(c, 0) + 1
    n = len(password)
    per_char_entropy = -sum((count / n) * math.log2(count / n) for count in freq.values())
    return per_char_entropy * n


def human_readable_time(seconds: float) -> str:
    if seconds < 1:
        return "< 1 second"
    units = [
        ("centuries", 100 * 365 * 24 * 3600),
        ("years", 365 * 24 * 3600),
        ("days", 24 * 3600),
        ("hours", 3600),
        ("minutes", 60),
        ("seconds", 1),
    ]
    for name, unit_seconds in units:
        if seconds >= unit_seconds:
            value = seconds / unit_seconds
            if value > 1e6:
                return f"~{value:.2e} {name}"
            return f"~{value:,.1f} {name}"
    return "< 1 second"


def analyze(password: str) -> StrengthReport:
    charset = _charset_size(password)
    entropy = shannon_entropy_bits(password)
    keyspace = 2 ** entropy  # equivalent to charset_size ** length

    estimates = {}
    for profile_name, guesses_per_sec in HARDWARE_PROFILES.items():
        # Average case: attacker finds it after searching half the keyspace
        avg_seconds = (keyspace / 2) / guesses_per_sec
        estimates[profile_name] = human_readable_time(avg_seconds)

    return StrengthReport(
        length=len(password),
        charset_size=charset,
        entropy_bits=entropy,
        keyspace=keyspace,
        crack_time_estimates=estimates,
    )


if __name__ == "__main__":
    for sample in ["password", "P@ssw0rd!", "correct horse battery staple", "Tr0ub4dor&3xK9!"]:
        report = analyze(sample)
        print(f"\nPassword: {sample!r}")
        print(f"  Length: {report.length}, charset size: {report.charset_size}")
        print(f"  Entropy: {report.entropy_bits:.1f} bits")
        for profile, t in report.crack_time_estimates.items():
            print(f"  {profile}: {t}")
