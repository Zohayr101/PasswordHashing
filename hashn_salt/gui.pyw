# securehash/gui.py
import tkinter as tk
from tkinter import ttk, messagebox
import threading, time

from .core import DEFAULTS, hash_password_verbose, verify_with_known_salt_and_params

class SecureHashApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Argon2id Demo — Plain Text → Salt → Raw Hash")
        self.geometry("1000x720")
        self.minsize(900, 600)
        self.resizable(True, True)
        self.state("zoomed")
        self.bind("<F11>", lambda e: self.attributes("-fullscreen", not self.attributes("-fullscreen")))
        self.bind("<Escape>", lambda e: self.attributes("-fullscreen", False))
        self._build_ui()

    def _build_ui(self):
        pad = {"padx": 8, "pady": 6}

        # Sections
        top = ttk.LabelFrame(self, text="Hash (no PHC)")
        top.pack(fill="x", **pad)
        details = ttk.LabelFrame(self, text="Intermediate Values (Salt & Raw Hash)")
        details.pack(fill="both", expand=True, **pad)
        ver = ttk.LabelFrame(self, text="Verify by Re-deriving (use fields below)")
        ver.pack(fill="x", **pad)

        for i in range(0, 8):
            top.columnconfigure(i, weight=1)
        for i in range(0, 8):
            ver.columnconfigure(i, weight=1)

        # ===== Hash inputs =====
        ttk.Label(top, text="Password:").grid(row=0, column=0, sticky="e", **pad)
        self.pw_var = tk.StringVar()
        self.pw_entry = ttk.Entry(top, textvariable=self.pw_var, show="•", width=40)
        self.pw_entry.grid(row=0, column=1, sticky="ew", **pad)

        self.show_var = tk.BooleanVar(False)
        ttk.Checkbutton(top, text="Show", variable=self.show_var, command=self._toggle_show)\
            .grid(row=0, column=2, sticky="w", **pad)

        # Params (split two rows)
        self.t_var = tk.IntVar(value=DEFAULTS["time_cost"])
        self.m_var = tk.IntVar(value=DEFAULTS["memory_cost"])
        self.p_var = tk.IntVar(value=DEFAULTS["parallelism"])
        self.hl_var = tk.IntVar(value=DEFAULTS["hash_len"])

        ttk.Label(top, text="time (t)").grid(row=1, column=0, sticky="e", **pad)
        ttk.Spinbox(top, from_=1, to=10, textvariable=self.t_var, width=8)\
            .grid(row=1, column=1, sticky="ew", **pad)

        ttk.Label(top, text="memory KiB (m)").grid(row=1, column=2, sticky="e", **pad)
        ttk.Spinbox(top, from_=8192, to=1048576, increment=4096, textvariable=self.m_var, width=12)\
            .grid(row=1, column=3, sticky="ew", **pad)

        ttk.Label(top, text="parallelism (p)").grid(row=2, column=0, sticky="e", **pad)
        ttk.Spinbox(top, from_=1, to=8, textvariable=self.p_var, width=8)\
            .grid(row=2, column=1, sticky="ew", **pad)

        ttk.Label(top, text="hash_len").grid(row=2, column=2, sticky="e", **pad)
        ttk.Spinbox(top, from_=16, to=64, textvariable=self.hl_var, width=8)\
            .grid(row=2, column=3, sticky="ew", **pad)

        self.hash_btn = ttk.Button(top, text="Hash", command=self._on_hash_clicked)
        self.hash_btn.grid(row=0, column=3, sticky="w", **pad)
        ttk.Button(top, text="Clear", command=self._clear_all).grid(row=0, column=4, sticky="w", **pad)

        # ===== Details area (salt/hash + timing) =====
        dpad = {"padx": 8, "pady": 2}
        grid = ttk.Frame(details)
        grid.pack(fill="both", expand=True, **pad)

        labels = [
            "Params (t,m,p,hash_len):", "Salt (hex):", "Salt (base64):",
            "Raw hash (hex):", "Raw hash (base64):", "Hash time (s):"
        ]
        self.detail_vars = [tk.StringVar(value="") for _ in labels]

        for i, text in enumerate(labels):
            ttk.Label(grid, text=text).grid(row=i, column=0, sticky="e", **dpad)
            ttk.Entry(grid, textvariable=self.detail_vars[i])\
                .grid(row=i, column=1, columnspan=6, sticky="ew", **dpad)
        for i in range(0, 7):
            grid.columnconfigure(i, weight=1)

        # ===== Verify area (paste from above to re-derive) =====
        ttk.Label(ver, text="Password:").grid(row=0, column=0, sticky="e", **pad)
        self.v_pw_var = tk.StringVar()
        self.v_pw_entry = ttk.Entry(ver, textvariable=self.v_pw_var, show="•")
        self.v_pw_entry.grid(row=0, column=1, sticky="ew", **pad)

        self.v_show = tk.BooleanVar(False)
        ttk.Checkbutton(ver, text="Show", variable=self.v_show, command=self._toggle_show_verify)\
            .grid(row=0, column=2, sticky="w", **pad)

        ttk.Label(ver, text="t").grid(row=1, column=0, sticky="e", **pad)
        self.v_t = tk.IntVar(value=DEFAULTS["time_cost"])
        ttk.Entry(ver, textvariable=self.v_t, width=8).grid(row=1, column=1, sticky="w", **pad)

        ttk.Label(ver, text="m (KiB)").grid(row=1, column=2, sticky="e", **pad)
        self.v_m = tk.IntVar(value=DEFAULTS["memory_cost"])
        ttk.Entry(ver, textvariable=self.v_m, width=12).grid(row=1, column=3, sticky="w", **pad)

        ttk.Label(ver, text="p").grid(row=1, column=4, sticky="e", **pad)
        self.v_p = tk.IntVar(value=DEFAULTS["parallelism"])
        ttk.Entry(ver, textvariable=self.v_p, width=8).grid(row=1, column=5, sticky="w", **pad)

        ttk.Label(ver, text="hash_len").grid(row=1, column=6, sticky="e", **pad)
        self.v_hl = tk.IntVar(value=DEFAULTS["hash_len"])
        ttk.Entry(ver, textvariable=self.v_hl, width=8).grid(row=1, column=7, sticky="w", **pad)

        ttk.Label(ver, text="Salt (hex):").grid(row=2, column=0, sticky="e", **pad)
        self.v_salt_hex = tk.StringVar()
        ttk.Entry(ver, textvariable=self.v_salt_hex).grid(row=2, column=1, columnspan=3, sticky="ew", **pad)

        ttk.Label(ver, text="Expected hash (hex):").grid(row=2, column=4, sticky="e", **pad)
        self.v_hash_hex = tk.StringVar()
        ttk.Entry(ver, textvariable=self.v_hash_hex).grid(row=2, column=5, columnspan=3, sticky="ew", **pad)

        self.verify_btn = ttk.Button(ver, text="Verify (re-derive & compare)", command=self._on_verify_clicked)
        self.verify_btn.grid(row=3, column=0, columnspan=2, sticky="w", **pad)

        self.status_var = tk.StringVar("")
        ttk.Label(ver, textvariable=self.status_var).grid(row=3, column=7, sticky="e", **pad)

    # ===== helpers =====
    def _toggle_show(self):
        self.pw_entry.configure(show="" if self.show_var.get() else "•")

    def _toggle_show_verify(self):
        self.v_pw_entry.configure(show="" if self.v_show.get() else "•")

    def _clear_all(self):
        self.pw_var.set("")
        for v in self.detail_vars:
            v.set("")
        self.v_pw_var.set("")
        self.v_t.set(DEFAULTS["time_cost"]); self.v_m.set(DEFAULTS["memory_cost"])
        self.v_p.set(DEFAULTS["parallelism"]); self.v_hl.set(DEFAULTS["hash_len"])
        self.v_salt_hex.set(""); self.v_hash_hex.set("")
        self.status_var.set("")

    def _set_busy(self, busy: bool, text: str = ""):
        state = "disabled" if busy else "normal"
        self.hash_btn.configure(state=state)
        self.verify_btn.configure(state=state)
        self.status_var.set(text)

    # ===== actions =====
    def _on_hash_clicked(self):
        pwd = self.pw_var.get()
        if not pwd:
            messagebox.showwarning("Missing password", "Enter a password to hash.")
            return
        t = self.t_var.get(); m = self.m_var.get(); p = self.p_var.get(); hl = self.hl_var.get()

        def work():
            try:
                t0 = time.perf_counter()
                info = hash_password_verbose(pwd, time_cost=t, memory_cost=m, parallelism=p, hash_len=hl)
                elapsed = time.perf_counter() - t0
                info_time = f"{elapsed:.3f}"
                def apply():
                    self.detail_vars[0].set(f"t={t}, m={m}, p={p}, hash_len={hl}")
                    self.detail_vars[1].set(info["salt"]["hex"])
                    self.detail_vars[2].set(info["salt"]["b64"])
                    self.detail_vars[3].set(info["hash"]["hex"])
                    self.detail_vars[4].set(info["hash"]["b64"])
                    self.detail_vars[5].set(info_time)
                    # Pre-fill verify fields for convenience:
                    self.v_t.set(t); self.v_m.set(m); self.v_p.set(p); self.v_hl.set(hl)
                    self.v_salt_hex.set(info["salt"]["hex"])
                    self.v_hash_hex.set(info["hash"]["hex"])
                    self._set_busy(False, "Hashed.")
                self.after(0, apply)
            except Exception as e:
                self.after(0, lambda: (self._set_busy(False, ""), messagebox.showerror("Hash error", str(e))))

        self._set_busy(True, "Hashing…")
        threading.Thread(target=work, daemon=True).start()

    def _on_verify_clicked(self):
        pwd = self.v_pw_var.get()
        if not pwd:
            messagebox.showwarning("Missing password", "Enter password for verification.")
            return
        salt_hex = self.v_salt_hex.get().strip()
        expected_hex = self.v_hash_hex.get().strip()
        try:
            t = int(self.v_t.get()); m = int(self.v_m.get()); p = int(self.v_p.get()); hl = int(self.v_hl.get())
        except ValueError:
            messagebox.showerror("Params", "Params t/m/p/hash_len must be integers.")
            return
        if not salt_hex or not expected_hex:
            messagebox.showwarning("Missing data", "Provide Salt (hex) and Expected hash (hex).")
            return

        def work():
            try:
                ok = verify_with_known_salt_and_params(
                    pwd, salt_hex=salt_hex, time_cost=t, memory_cost=m, parallelism=p, hash_len=hl, expected_hash_hex=expected_hex
                )
                self.after(0, lambda: self.status_var.set("OK (match)" if ok else "FAIL (no match)"))
                self.after(0, lambda: messagebox.showinfo("Verify", "OK — match." if ok else "FAIL — no match."))
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Verify error", str(e)))

        self._set_busy(True, "Verifying…")
        threading.Thread(target=work, daemon=True).start()

def main():
    app = SecureHashApp()
    app.mainloop()

if __name__ == "__main__":
    main()
