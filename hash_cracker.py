"""
hash_cracker.py
----------------
Offline dictionary-attack demo against a user-supplied test hash.

Educational purpose only: shows how quickly a WEAK password falls to a
dictionary attack when it (or a simple variant of it) appears in a
wordlist. This module never touches the network and never targets
live accounts or systems - it only compares candidate strings from a
local wordlist against a hash the user pastes in themselves.

Supported algorithms: MD5, SHA-256 (both are fast, unsalted digests -
intentionally chosen so the demo clearly shows WHY they are unsuitable
for password storage).
"""

import hashlib
import time
from dataclasses import dataclass, field
from typing import Callable, Optional


SUPPORTED_ALGORITHMS = {"md5", "sha256"}


@dataclass
class CrackResult:
    found: bool
    plaintext: Optional[str] = None
    attempts: int = 0
    elapsed_seconds: float = 0.0
    rule_used: Optional[str] = None  # which mutation rule produced the hit

    @property
    def attempts_per_second(self) -> float:
        if self.elapsed_seconds <= 0:
            return 0.0
        return self.attempts / self.elapsed_seconds


def _hash_candidate(candidate: str, algorithm: str) -> str:
    algorithm = algorithm.lower()
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    h = hashlib.new(algorithm)
    h.update(candidate.encode("utf-8"))
    return h.hexdigest()


def load_wordlist(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return [line.strip() for line in f if line.strip()]


def mutate(word: str) -> list[tuple[str, str]]:
    """
    Stretch-goal rule-based mutations.
    Returns a list of (mutated_candidate, rule_name) tuples, including
    the original word with rule name 'none'.
    """
    candidates = [(word, "none")]
    candidates.append((word.capitalize(), "capitalize_first"))
    for digits in ("1", "123", "01", "2024", "2025", "!"):
        candidates.append((word + digits, f"append_{digits}"))
        candidates.append((word.capitalize() + digits, f"capitalize_append_{digits}"))
    return candidates


def crack(
    target_hash: str,
    algorithm: str,
    wordlist_path: str,
    use_mutations: bool = False,
    progress_callback: Optional[Callable[[int, float], None]] = None,
) -> CrackResult:
    """
    Run a dictionary attack against target_hash.

    progress_callback(attempts_so_far, elapsed_seconds) is called
    periodically so a UI can show a live attempts/sec counter.
    """
    target_hash = target_hash.strip().lower()
    words = load_wordlist(wordlist_path)

    attempts = 0
    start = time.perf_counter()
    last_report = start

    for word in words:
        candidates = mutate(word) if use_mutations else [(word, "none")]
        for candidate, rule in candidates:
            attempts += 1
            if _hash_candidate(candidate, algorithm) == target_hash:
                elapsed = time.perf_counter() - start
                return CrackResult(
                    found=True,
                    plaintext=candidate,
                    attempts=attempts,
                    elapsed_seconds=elapsed,
                    rule_used=rule,
                )

            now = time.perf_counter()
            if progress_callback and (now - last_report) > 0.1:
                progress_callback(attempts, now - start)
                last_report = now

    elapsed = time.perf_counter() - start
    return CrackResult(found=False, attempts=attempts, elapsed_seconds=elapsed)


if __name__ == "__main__":
    # Simple CLI demo / smoke test
    test_password = "password1"
    test_hash = hashlib.sha256(test_password.encode()).hexdigest()
    print(f"Target hash (sha256 of a known weak password): {test_hash}")

    result = crack(test_hash, "sha256", "wordlist.txt", use_mutations=True)
    if result.found:
        print(
            f"Cracked: '{result.plaintext}' (rule: {result.rule_used}) "
            f"in {result.attempts} attempts, {result.elapsed_seconds:.4f}s "
            f"({result.attempts_per_second:.0f} attempts/sec)"
        )
    else:
        print(f"Not found after {result.attempts} attempts.")
