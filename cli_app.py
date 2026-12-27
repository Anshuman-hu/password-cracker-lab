"""
cli_app.py
----------
Pure-stdlib command-line interface for the Password Cracker &
Cracking-Time Lab. No third-party packages required - just
`python3 cli_app.py`.

Two modes, chosen from a menu:
  1. Hash Cracker        - dictionary attack against a user-supplied test hash
  2. Strength Estimator  - entropy + theoretical brute-force time
"""

import os
import sys

from hash_cracker import crack, SUPPORTED_ALGORITHMS
from strength_estimator import analyze, true_shannon_entropy_bits

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlist.txt")

BANNER = """
==================================================
  Password Cracker & Cracking-Time Lab (CLI)
  Educational use only - offline, test hashes/
  passwords you supply yourself. Never target
  real accounts or live systems.
==================================================
"""


def run_hash_cracker():
    print("\n--- Hash Cracker (Dictionary Attack) ---")
    print("Paste a hash of a password YOU made up for this test.")
    print("Example (generate your own):")
    print("  python3 -c \"import hashlib; print(hashlib.sha256(b'your_test_password').hexdigest())\"\n")

    algo_list = sorted(SUPPORTED_ALGORITHMS)
    for i, algo in enumerate(algo_list, 1):
        print(f"  {i}. {algo}")
    choice = input(f"Choose algorithm [1-{len(algo_list)}]: ").strip()
    try:
        algorithm = algo_list[int(choice) - 1]
    except (ValueError, IndexError):
        print("Invalid choice.")
        return

    target_hash = input("Target hash (hex): ").strip()
    if not target_hash:
        print("No hash entered.")
        return

    use_mutations = input("Apply rule-based mutations? (y/N): ").strip().lower() == "y"

    last_print = {"attempts": 0}

    def on_progress(attempts, elapsed):
        # Print a live-updating line without flooding the terminal
        if attempts - last_print["attempts"] >= 2000 or elapsed > 0:
            rate = attempts / elapsed if elapsed > 0 else 0
            sys.stdout.write(f"\r  {attempts:,} attempts | {elapsed:.2f}s | {rate:,.0f}/sec   ")
            sys.stdout.flush()
            last_print["attempts"] = attempts

    print("\nRunning...")
    result = crack(
        target_hash,
        algorithm,
        WORDLIST_PATH,
        use_mutations=use_mutations,
        progress_callback=on_progress,
    )
    print()  # newline after the \r progress line

    if result.found:
        print(f"\n✅ CRACKED in {result.elapsed_seconds:.4f}s")
        print(f"   Plaintext : {result.plaintext}")
        print(f"   Attempts  : {result.attempts:,}")
        print(f"   Rate      : {result.attempts_per_second:,.0f} attempts/sec")
        print(f"   Rule used : {result.rule_used}")
        print(
            "\n   Lesson: this password (or a simple variant of it) was in a\n"
            "   small public wordlist, so it fell almost instantly - length\n"
            "   alone doesn't help if the password is predictable."
        )
    else:
        print(f"\n❌ Not found after {result.attempts:,} attempts ({result.elapsed_seconds:.4f}s).")


def run_strength_estimator():
    print("\n--- Strength & Cracking-Time Estimator ---")
    password = input("Candidate password: ")
    if not password:
        print("No password entered.")
        return

    report = analyze(password)
    true_entropy = true_shannon_entropy_bits(password)

    print(f"\n  Length              : {report.length}")
    print(f"  Charset size (est.) : {report.charset_size}")
    print(f"  Keyspace entropy    : {report.entropy_bits:.1f} bits")
    print(f"  Empirical entropy   : {true_entropy:.1f} bits (char-frequency based)")

    print("\n  Theoretical brute-force time by attacker hardware")
    print("  (assumes an UNSALTED, FAST hash like MD5/SHA-256):")
    for profile, est in report.crack_time_estimates.items():
        print(f"    - {profile}: {est}")

    if report.entropy_bits < 28:
        verdict = "⚠️  VERY WEAK - crackable in seconds to minutes."
    elif report.entropy_bits < 36:
        verdict = "⚠️  WEAK - vulnerable to offline GPU attacks."
    elif report.entropy_bits < 60:
        verdict = "MODERATE - safe-ish online, weaker offline."
    else:
        verdict = "✅ STRONG - resistant even to GPU clusters."
    print(f"\n  Verdict: {verdict}")


def main():
    print(BANNER)
    while True:
        print("Choose a mode:")
        print("  1. Hash Cracker")
        print("  2. Strength & Cracking-Time Estimator")
        print("  3. Quit")
        choice = input("> ").strip()

        if choice == "1":
            run_hash_cracker()
        elif choice == "2":
            run_strength_estimator()
        elif choice == "3":
            print("Bye.")
            break
        else:
            print("Invalid choice, try again.")
        print()


if __name__ == "__main__":
    main()
