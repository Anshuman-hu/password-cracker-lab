# Password Cracker & Cracking-Time Lab

## Project Summary
An offline, educational tool that demonstrates two things about password
security:

1. **Dictionary attacks are fast against weak passwords.** The Hash Cracker
   mode takes a user-supplied test hash (MD5 or SHA-256) and runs it against
   a small local wordlist - optionally with simple rule-based mutations
   (capitalization, appended digits/symbols) - showing attempts, elapsed
   time, and attempts/second live.
2. **Entropy, not just "looking complicated," determines resistance to
   brute force.** The Strength & Cracking-Time Estimator mode computes the
   Shannon/keyspace entropy of a candidate password and projects
   theoretical brute-force time across several illustrative attacker
   hardware profiles (online rate-limited, single CPU, single GPU, GPU
   cluster).

This project is strictly a **teaching aid**. It never contacts the network,
never targets real accounts, and only operates on hashes/passwords the user
supplies for the purpose of the demo.

Three interchangeable interfaces share the same core logic
(`hash_cracker.py`, `strength_estimator.py`):

| Interface     | File          | Requires                      |
|---------------|---------------|--------------------------------|
| Command line  | `cli_app.py`  | Nothing - pure stdlib          |
| Desktop GUI   | `gui_app.py`  | `customtkinter`                |
| Web UI        | `app.py`      | `streamlit`                    |

## Project Structure
```
password-lab/
├── cli_app.py               # Plain-Python command-line interface
├── gui_app.py                # customtkinter desktop GUI
├── app.py                    # Streamlit web UI
├── hash_cracker.py           # Dictionary-attack engine (shared core)
├── strength_estimator.py     # Entropy + cracking-time calculator (shared core)
├── wordlist.txt               # Small local wordlist (common weak passwords)
├── requirements.txt           # Pinned dependencies (GUI/web only)
└── README.md
```

## Setup & Execution

### Option A - Command line (no installs needed)
```bash
python3 cli_app.py
```
Uses only the standard library. Follow the on-screen menu to pick Hash
Cracker or Strength Estimator.

### Option B - Desktop GUI
```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install customtkinter==6.0.0
python3 gui_app.py
```
Opens a window with two tabs (Hash Cracker / Strength Estimator). The
dictionary attack runs on a background thread so the UI stays responsive,
with progress reported back to the main thread through a thread-safe queue
(tkinter widgets must only ever be touched from the main thread).

### Option C - Web UI (Streamlit)
```bash
python3 -m venv venv
source venv/bin/activate
pip install streamlit==1.40.1
streamlit run app.py
```
Opens at `http://localhost:8501` by default.

### Using the Hash Cracker (any interface)
1. Generate a test hash yourself, e.g. in a Python shell:
   ```python
   import hashlib
   hashlib.sha256("password1".encode()).hexdigest()
   ```
2. Paste the resulting hash in, pick the **matching algorithm**, and run
   the attack.
3. Toggle mutations on/off to see how much they expand effective coverage.

### Using the Strength Estimator (any interface)
Type any candidate password. All computation happens locally; nothing is
logged, stored, or transmitted.

## Interface Overview
- **CLI (`cli_app.py`)**: numbered menu, live-updating attempts/sec line
  during a crack attempt, plain-text result/verdict output.
- **Desktop GUI (`gui_app.py`)**: tabbed window (Hash Cracker /
  Strength Estimator), algorithm dropdown, mutation checkbox, live
  progress label, and a scrollable result panel; a persistent scope/safety
  banner at the top.
- **Web UI (`app.py`)**: sidebar mode switch, live progress bar +
  attempts/sec readout, metric cards for entropy/attempts, and a
  per-hardware-profile table of estimated crack times with a color-coded
  strength verdict.

## Limitations & What I Learned
- **Wordlist size**: the bundled list (~75 common passwords) is
  intentionally tiny for a fast, self-contained demo. A real attacker
  would use lists with hundreds of millions of entries (e.g. RockYou),
  so this undersells real-world risk for anything not in the list.
- **Unsalted, fast hashes only**: MD5/SHA-256 are deliberately "bad"
  password hashes used here to make the attack fast and the lesson clear.
  Real systems should use slow, salted KDFs (bcrypt, scrypt, argon2),
  which would push every cracking-time estimate up by several orders of
  magnitude - the estimator's hardware profiles assume the fast-hash case
  and say so explicitly in the UI.
- **Entropy is an estimate, not a guarantee**: the keyspace-entropy
  formula (`length × log2(charset size)`) assumes the password was drawn
  uniformly at random from that charset. A long password built from
  dictionary words (e.g. "passwordpassword") scores well on this formula
  despite being weak in practice - this is why the tool also shows the
  *empirical* character-frequency entropy for contrast, and why the Hash
  Cracker and Strength Estimator are meant to be used together.
- **Hardware profile numbers are illustrative**, not benchmarked figures;
  real guess rates vary with algorithm, implementation, and hardware
  generation. They are rounded to orders of magnitude on purpose to keep
  the focus on relative comparisons rather than precise numbers.
- **What I learned**: building this made concrete how much of password
  security reduces to "is it in a dictionary/mutated-dictionary list"
  rather than raw length, and how drastically hash choice (fast vs. slow,
  salted vs. unsalted) changes real-world cracking time far more than most
  people's intuition about "complexity." Building the desktop GUI also
  surfaced a real concurrency bug: tkinter widgets and variables can only
  be touched from the main thread, so the first version (which called
  `.after()` directly from the cracking worker thread) crashed with
  "main thread is not in main loop." The fix was a thread-safe
  `queue.Queue` - the worker thread only enqueues progress/result events,
  and a small `self.after(50, poll)` loop on the main thread drains the
  queue and updates the UI.

## Safety & Scope
- All cracking/testing in this tool runs **exclusively offline**, against
  hashes the user supplies for the exercise.
- No hardcoded credentials, API keys, or personal paths are present in
  this repository.
- This tool must not be pointed at real accounts, live systems, or
  external networks.
