"""
app.py
------
Streamlit UI for the Password Cracker & Cracking-Time Lab.

Run locally with:
    streamlit run app.py

Two modes, selectable from the sidebar:
  1. Hash Cracker        - dictionary attack against a user-supplied test hash
  2. Strength Estimator  - entropy + theoretical brute-force time
"""

import os
import time

import streamlit as st

from hash_cracker import crack, SUPPORTED_ALGORITHMS
from strength_estimator import analyze, true_shannon_entropy_bits

WORDLIST_PATH = os.path.join(os.path.dirname(__file__), "wordlist.txt")

st.set_page_config(page_title="Password Cracker & Cracking-Time Lab", layout="centered")
st.title("🔐 Password Cracker & Cracking-Time Lab")
st.caption(
    "Educational tool: offline dictionary attacks and entropy-based "
    "cracking-time estimates. Use only against test hashes you create "
    "yourself - never against real accounts or data."
)

mode = st.sidebar.radio("Mode", ["Hash Cracker", "Strength & Cracking-Time Estimator"])

# ---------------------------------------------------------------------------
# Mode 1: Hash Cracker
# ---------------------------------------------------------------------------
if mode == "Hash Cracker":
    st.header("Hash Cracker (Dictionary Attack)")
    st.write(
        "Paste a hash of a password **you made up for this test** (not a real "
        "account password). The tool will try every word in a small local "
        "wordlist - optionally with simple mutations - and tell you whether "
        "and how fast it finds a match."
    )

    with st.expander("ℹ️ How to generate a test hash yourself"):
        st.code(
            "import hashlib\n"
            "hashlib.sha256('your_test_password'.encode()).hexdigest()",
            language="python",
        )

    algorithm = st.selectbox("Hash algorithm", sorted(SUPPORTED_ALGORITHMS))
    target_hash = st.text_input("Target hash (hex)")
    use_mutations = st.checkbox(
        "Apply rule-based mutations (capitalization, appended digits/symbols)",
        value=False,
    )

    if st.button("Run dictionary attack", type="primary"):
        if not target_hash.strip():
            st.warning("Enter a hash first.")
        else:
            progress_bar = st.progress(0)
            status = st.empty()

            def on_progress(attempts, elapsed):
                rate = attempts / elapsed if elapsed > 0 else 0
                status.text(f"{attempts} attempts | {elapsed:.2f}s | {rate:,.0f} attempts/sec")

            start = time.perf_counter()
            result = crack(
                target_hash,
                algorithm,
                WORDLIST_PATH,
                use_mutations=use_mutations,
                progress_callback=on_progress,
            )
            progress_bar.progress(100)

            if result.found:
                st.success(f"✅ Cracked in {result.elapsed_seconds:.4f} seconds!")
                st.metric("Plaintext found", result.plaintext)
                col1, col2, col3 = st.columns(3)
                col1.metric("Attempts", f"{result.attempts:,}")
                col2.metric("Attempts/sec", f"{result.attempts_per_second:,.0f}")
                col3.metric("Rule used", result.rule_used)
                st.info(
                    "This password was recovered almost instantly because it "
                    "(or a simple variant) appears in a small public wordlist. "
                    "This is why dictionary words and common passwords are "
                    "unsafe, regardless of length."
                )
            else:
                st.error(
                    f"❌ Not found after {result.attempts:,} attempts "
                    f"({result.elapsed_seconds:.4f}s). The password/hash does "
                    "not match anything in this wordlist (with the selected "
                    "mutation rules)."
                )

# ---------------------------------------------------------------------------
# Mode 2: Strength & Cracking-Time Estimator
# ---------------------------------------------------------------------------
else:
    st.header("Strength & Cracking-Time Estimator")
    st.write(
        "Type a candidate password below. Nothing is sent anywhere - entropy "
        "and time estimates are computed locally in this session."
    )

    password = st.text_input("Candidate password", type="password")

    if password:
        report = analyze(password)
        true_entropy = true_shannon_entropy_bits(password)

        col1, col2, col3 = st.columns(3)
        col1.metric("Length", report.length)
        col2.metric("Charset size (est.)", report.charset_size)
        col3.metric("Keyspace entropy", f"{report.entropy_bits:.1f} bits")

        st.caption(
            f"For comparison, the empirical (character-frequency) Shannon "
            f"entropy of this exact string is {true_entropy:.1f} bits - "
            "usually lower, since real passwords reuse characters and rarely "
            "use their full theoretical charset randomly."
        )

        st.subheader("Theoretical brute-force time by attacker hardware")
        st.write(
            "These are rough, average-case estimates (expected to search "
            "half the keyspace) assuming an **unsalted, fast hash** like "
            "MD5/SHA-256. A properly salted, slow hash (bcrypt/argon2) would "
            "push these numbers up by many orders of magnitude."
        )
        for profile, est in report.crack_time_estimates.items():
            st.write(f"- **{profile}**: {est}")

        if report.entropy_bits < 28:
            st.error("⚠️ Very weak - crackable in seconds to minutes on modest hardware.")
        elif report.entropy_bits < 36:
            st.warning("⚠️ Weak - vulnerable to offline GPU attacks.")
        elif report.entropy_bits < 60:
            st.info("Moderate - reasonably safe against online attacks, weaker offline.")
        else:
            st.success("Strong - resistant to brute-force even with large GPU clusters.")
    else:
        st.info("Enter a password above to see its analysis.")

st.sidebar.markdown("---")
st.sidebar.caption(
    "⚠️ Scope: all testing here must run against localhost, this local "
    "wordlist, and hashes you generate yourself. Never target real "
    "accounts, live systems, or other people's data."
)
