"""
gui_app.py
----------
customtkinter desktop GUI for the Password Cracker & Cracking-Time Lab.

Run locally with:
    python3 gui_app.py

Two tabs:
  1. Hash Cracker        - dictionary attack against a user-supplied test hash
  2. Strength Estimator  - entropy + theoretical brute-force time
"""

import os
import queue
import threading

import customtkinter as ctk

from hash_cracker import crack, SUPPORTED_ALGORITHMS
from strength_estimator import analyze, true_shannon_entropy_bits

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlist.txt")

ctk.set_appearance_mode("System")
ctk.set_default_color_theme("blue")


class CrackerTab(ctk.CTkFrame):
    def __init__(self, master):
        super().__init__(master, fg_color="transparent")

        intro = (
            "Paste a hash of a password YOU made up for this test.\n"
            "Generate one yourself, e.g.:\n"
            "  python3 -c \"import hashlib; print(hashlib.sha256(b'your_test_password').hexdigest())\""
        )
        ctk.CTkLabel(self, text=intro, justify="left", anchor="w", wraplength=560).pack(
            fill="x", padx=16, pady=(16, 8)
        )

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=4)
        ctk.CTkLabel(row, text="Algorithm:").pack(side="left")
        self.algorithm_var = ctk.StringVar(value=sorted(SUPPORTED_ALGORITHMS)[0])
        ctk.CTkOptionMenu(row, values=sorted(SUPPORTED_ALGORITHMS), variable=self.algorithm_var).pack(
            side="left", padx=8
        )
        self.mutate_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(row, text="Apply mutations", variable=self.mutate_var).pack(
            side="left", padx=16
        )

        self.hash_entry = ctk.CTkEntry(self, placeholder_text="Target hash (hex)", width=560)
        self.hash_entry.pack(fill="x", padx=16, pady=8)

        self.run_button = ctk.CTkButton(self, text="Run dictionary attack", command=self.on_run)
        self.run_button.pack(padx=16, pady=(4, 8), anchor="w")

        self.progress_label = ctk.CTkLabel(self, text="", anchor="w")
        self.progress_label.pack(fill="x", padx=16)

        self.result_box = ctk.CTkTextbox(self, width=560, height=180)
        self.result_box.pack(fill="both", expand=True, padx=16, pady=(8, 16))
        self.result_box.configure(state="disabled")

        # Worker threads never touch tkinter directly - they only push
        # events onto this queue. Only the main thread (via the periodic
        # _poll_queue, scheduled with self.after) reads it and updates
        # widgets. This avoids "main thread is not in main loop" errors.
        self._events = queue.Queue()

    def set_result_text(self, text):
        self.result_box.configure(state="normal")
        self.result_box.delete("1.0", "end")
        self.result_box.insert("1.0", text)
        self.result_box.configure(state="disabled")

    def on_run(self):
        target_hash = self.hash_entry.get().strip()
        if not target_hash:
            self.set_result_text("Enter a hash first.")
            return

        self.run_button.configure(state="disabled", text="Running...")
        self.set_result_text("")

        # Read all tkinter variables on the MAIN thread first - tkinter
        # widgets/variables must only ever be touched from the main thread.
        algorithm = self.algorithm_var.get()
        use_mutations = self.mutate_var.get()

        def on_progress(attempts, elapsed):
            # Worker thread: never touch widgets here - just enqueue data.
            rate = attempts / elapsed if elapsed > 0 else 0
            text = f"{attempts:,} attempts | {elapsed:.2f}s | {rate:,.0f} attempts/sec"
            self._events.put(("progress", text))

        def worker():
            result = crack(
                target_hash,
                algorithm,
                WORDLIST_PATH,
                use_mutations=use_mutations,
                progress_callback=on_progress,
            )
            self._events.put(("done", result))

        threading.Thread(target=worker, daemon=True).start()
        # Only the main thread calls self.after - start/continue polling.
        self.after(50, self._poll_queue)

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self._events.get_nowait()
                if kind == "progress":
                    self.progress_label.configure(text=payload)
                elif kind == "done":
                    self.show_result(payload)
                    return  # stop polling - job finished
        except queue.Empty:
            pass
        self.after(50, self._poll_queue)

    def show_result(self, result):
        self.run_button.configure(state="normal", text="Run dictionary attack")
        if result.found:
            text = (
                f"CRACKED in {result.elapsed_seconds:.4f} seconds!\n\n"
                f"Plaintext : {result.plaintext}\n"
                f"Attempts  : {result.attempts:,}\n"
                f"Rate      : {result.attempts_per_second:,.0f} attempts/sec\n"
                f"Rule used : {result.rule_used}\n\n"
                "Lesson: this password (or a simple variant) was in a small\n"
                "public wordlist, so it fell almost instantly - length alone\n"
                "doesn't help if the password is predictable."
            )
        else:
            text = (
                f"Not found after {result.attempts:,} attempts "
                f"({result.elapsed_seconds:.4f}s).\n\n"
                "The password/hash does not match anything in this wordlist\n"
                "with the selected mutation rules."
            )
        self.set_result_text(text)


class EstimatorTab(ctk.CTkFrame):
    def __init__(self, master):
        super().__init__(master, fg_color="transparent")

        ctk.CTkLabel(
            self,
            text="Type a candidate password. Nothing is sent anywhere -\n"
            "entropy and time estimates are computed locally.",
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=16, pady=(16, 8))

        self.password_entry = ctk.CTkEntry(
            self, placeholder_text="Candidate password", width=560, show="*"
        )
        self.password_entry.pack(fill="x", padx=16, pady=8)
        self.password_entry.bind("<KeyRelease>", lambda e: self.on_change())

        self.show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            self, text="Show password", variable=self.show_var, command=self.toggle_show
        ).pack(anchor="w", padx=16)

        self.result_box = ctk.CTkTextbox(self, width=560, height=260)
        self.result_box.pack(fill="both", expand=True, padx=16, pady=(8, 16))
        self.result_box.configure(state="disabled")

    def toggle_show(self):
        self.password_entry.configure(show="" if self.show_var.get() else "*")

    def on_change(self):
        password = self.password_entry.get()
        if not password:
            self.set_result_text("")
            return

        report = analyze(password)
        true_entropy = true_shannon_entropy_bits(password)

        lines = [
            f"Length              : {report.length}",
            f"Charset size (est.) : {report.charset_size}",
            f"Keyspace entropy    : {report.entropy_bits:.1f} bits",
            f"Empirical entropy   : {true_entropy:.1f} bits (char-frequency based)",
            "",
            "Theoretical brute-force time by attacker hardware",
            "(assumes an UNSALTED, FAST hash like MD5/SHA-256):",
        ]
        for profile, est in report.crack_time_estimates.items():
            lines.append(f"  - {profile}: {est}")

        if report.entropy_bits < 28:
            verdict = "VERY WEAK - crackable in seconds to minutes."
        elif report.entropy_bits < 36:
            verdict = "WEAK - vulnerable to offline GPU attacks."
        elif report.entropy_bits < 60:
            verdict = "MODERATE - safe-ish online, weaker offline."
        else:
            verdict = "STRONG - resistant even to GPU clusters."
        lines += ["", f"Verdict: {verdict}"]

        self.set_result_text("\n".join(lines))

    def set_result_text(self, text):
        self.result_box.configure(state="normal")
        self.result_box.delete("1.0", "end")
        self.result_box.insert("1.0", text)
        self.result_box.configure(state="disabled")


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Password Cracker & Cracking-Time Lab")
        self.geometry("620x560")
        self.minsize(560, 480)

        ctk.CTkLabel(
            self,
            text="Scope: offline only, against test hashes/passwords you "
            "supply. Never use against real accounts or live systems.",
            text_color=("gray30", "gray70"),
            wraplength=580,
        ).pack(fill="x", padx=16, pady=(12, 0))

        tabs = ctk.CTkTabview(self, width=600, height=500)
        tabs.pack(fill="both", expand=True, padx=10, pady=10)
        tabs.add("Hash Cracker")
        tabs.add("Strength Estimator")

        CrackerTab(tabs.tab("Hash Cracker")).pack(fill="both", expand=True)
        EstimatorTab(tabs.tab("Strength Estimator")).pack(fill="both", expand=True)


if __name__ == "__main__":
    app = App()
    app.mainloop()
