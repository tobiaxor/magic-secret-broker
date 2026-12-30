"""Secret broker CLI: .kdbx vault, names visible to the agent, values only after user approval."""

import argparse
import base64
import contextlib
import hashlib
import hmac
import ctypes
import json
import os
import re
import secrets
import shutil
import string
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
from ctypes import wintypes
from datetime import datetime
from pathlib import Path

HOME = Path.home()
# A redirected state dir would let a caller supply its own approvals and settings; only a test vault may use one.
STATE_DIR = Path(os.environ["SECRET_BROKER_STATE"] if "SECRET_BROKER_KDBX" in os.environ and "SECRET_BROKER_STATE" in os.environ
                 else HOME / ".claude" / "secret-broker")
CONFIG_FILE = STATE_DIR / "config.json"


def _load_config() -> dict:
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _setting(env: str, key: str, default):
    """Environment beats config.json; a vault set by environment (tests) never inherits config.json's backup task."""
    if env in os.environ:
        return os.environ[env]
    if key == "backup_task" and "SECRET_BROKER_KDBX" in os.environ:
        return ""
    return CONFIG.get(key, default)


def _ui_language() -> str:
    try:
        return "pl" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x15 else "en"
    except (AttributeError, OSError):
        return "en"


CONFIG = _load_config()
KDBX_PATH = Path(os.path.expanduser(_setting("SECRET_BROKER_KDBX", "vault", str(HOME / "Documents" / "secret-broker.kdbx"))))
KEYFILE = _setting("SECRET_BROKER_KEYFILE", "keyfile", None) or None
# Windows scheduled task run after each vault write (e.g. an off-site backup); empty disables it.
BACKUP_TASK = _setting("SECRET_BROKER_BACKUP_TASK", "backup_task", "")
try:
    # How long a copy of a Bitwarden vault on disk may answer reads after its last sync; 0 keeps no copy at all.
    OFFLINE_DAYS = max(0.0, float(_setting("SECRET_BROKER_OFFLINE_DAYS", "offline_days", 14)))
except (TypeError, ValueError):
    OFFLINE_DAYS = 14.0
LANG = (_setting("SECRET_BROKER_LANG", "lang", "") or _ui_language()).lower()[:2]


def tr(text: str, **kw) -> str:
    if LANG == "pl":
        from i18n_pl import PL
        text = PL.get(text, text)
    return text.format(**kw) if kw else text

APPROVALS_FILE = STATE_DIR / "approvals.json"
DAY_APPROVALS_FILE = STATE_DIR / "approvals_day.json"
DAY_APPROVAL_S = 24 * 3600
ALLOW_ALL_FILE = STATE_DIR / "allow_all.json"
ALLOW_ALL_S = 5 * 60
AUDIT_FILE = STATE_DIR / "audit.jsonl"
NO_FILE_STATE = STATE_DIR / "no_file.json"
SETTINGS_FILE = STATE_DIR / "settings.json"
PROGRAMS_FILE = STATE_DIR / "programs.json"
VAULTS_FILE = STATE_DIR / "vaults.json"
BINDINGS_FILE = STATE_DIR / "bindings.json"
SEALED_FILES = (APPROVALS_FILE, DAY_APPROVALS_FILE, SETTINGS_FILE, PROGRAMS_FILE, VAULTS_FILE, BINDINGS_FILE, ALLOW_ALL_FILE)
MODES = {"prompt": tr("Ask in a window"), "notify": tr("Notify only")}
TRAY_MUTEX = r"Local\secret-broker-tray"
NO_FILE_TAG = "no-file"
ALWAYS_LABEL = tr("Always in this project: the agent gets this secret without asking")
KEYRING_SERVICE = "secret-broker"
DIALOG_TIMEOUT_S = 180
ARM_MS = 800

STANDARD_FIELDS = {"password": "password", "username": "username", "url": "url", "notes": "notes"}

# Set only inside the tray. With a Hello-protected password the tray is the one process that opens the vault and asks
# for approval; a command then runs there with the caller's cwd, stdin and stdout details in REMOTE.
VAULT_PROVIDER = None
DIALOG_PARENT = None
REMOTE: dict | None = None
FORWARDED = ("list", "get", "set", "ask", "delete", "forget", "approvals", "mode", "cache", "vault", "migrate")
# Tray only: the key (kept inside the vault) that signs approvals and settings while the password is Hello-protected.
STATE_KEY: bytes | None = None
_LAST_MAC: dict[str, str] = {}
_REPORTED: dict[str, str] = {}
# Tray only, Tk thread only: the window on screen, and the windowless attempt running while it waits for the user.
WINDOW = None
ATTEMPT = None


class NeedsWindow(BaseException):
    """A windowless attempt reached a question for the user. Not an Exception: no handler on the way may swallow it."""


class Attempt:
    def __init__(self):
        self.thread = threading.get_ident()
        # Locks of the command that owns the window: it runs on this same thread, but its half-done work is not ours.
        self.foreign = {key for key in list(_held) if key[0] == self.thread}
        self.rows: list[dict] = []


@contextlib.contextmanager
def without_windows():
    """Whatever would ask the user raises NeedsWindow instead; the command is then run again from the start, when it may ask."""
    global ATTEMPT
    attempt = ATTEMPT = Attempt()
    finished = False
    try:
        yield
        finished = True
    finally:
        ATTEMPT = None
        for row in attempt.rows:
            # The second run logs the program's admission and the decision on a read (a row without an action) again.
            if finished or row.get("action") not in (None, "program"):
                _write_audit(row)


EXIT_DENIED = 1
EXIT_NOT_FOUND = 2
EXIT_LOCKED = 3
EXIT_FORBIDDEN = 4


THEMES = {
    "approve": {"accent": "#2563eb", "hover": "#1d4ed8", "tint": "#eff6ff", "soft": "#bfdbfe", "icon": ""},
    "unlock": {"accent": "#334155", "hover": "#1e293b", "tint": "#f1f5f9", "soft": "#cbd5e1", "icon": ""},
    "forget": {"accent": "#ea580c", "hover": "#c2410c", "tint": "#fff7ed", "soft": "#fed7aa", "icon": ""},
    "store": {"accent": "#059669", "hover": "#047857", "tint": "#ecfdf5", "soft": "#a7f3d0", "icon": ""},
    "ask": {"accent": "#7c3aed", "hover": "#6d28d9", "tint": "#f5f3ff", "soft": "#ddd6fe", "icon": ""},
    "program": {"accent": "#b91c1c", "hover": "#991b1b", "tint": "#fef2f2", "soft": "#fecaca", "icon": ""},
    "delete": {"accent": "#b91c1c", "hover": "#991b1b", "tint": "#fef2f2", "soft": "#fecaca", "icon": ""},
}
BG = "#ffffff"
FOOTER_BG = "#f8fafc"
FG = "#0f172a"
MUTED = "#64748b"
BORDER = "#cbd5e1"
DANGER = "#b91c1c"
FONT = "Segoe UI"
MONO = "Consolas"


class _Dialog:
    def __init__(self, theme: str, window_title: str, heading: str, subheading: str, project: str | None):
        if ATTEMPT is not None:
            raise NeedsWindow
        import tkinter as tk

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except (AttributeError, OSError):
            pass
        self.tk = tk
        self.theme = theme
        self.opened = time.monotonic()
        self.t = THEMES[theme]
        self.root = root = tk.Toplevel(DIALOG_PARENT) if DIALOG_PARENT is not None else tk.Tk()
        root.withdraw()
        # Tk scales fonts with DPI but not pixel paddings.
        self.scale = max(1.0, float(root.tk.call("tk", "scaling")) / (96 / 72))
        root.title(window_title)
        root.configure(bg=BG)
        root.resizable(False, False)
        root.attributes("-topmost", True)
        root.after(DIALOG_TIMEOUT_S * 1000, lambda: root.winfo_exists() and root.destroy())

        a = self.t["accent"]
        head = tk.Frame(root, bg=a, padx=self.px(20), pady=self.px(16))
        head.pack(fill="x")
        tk.Label(head, text=self.t["icon"], font=("Segoe MDL2 Assets", 22), bg=a, fg="white").pack(side="left", padx=(0, self.px(16)))
        txt = tk.Frame(head, bg=a)
        txt.pack(side="left", fill="x")
        tk.Label(txt, text=heading, font=(FONT, 14, "bold"), bg=a, fg="white").pack(anchor="w")
        if subheading:
            tk.Label(txt, text=subheading, font=(FONT, 9), bg=a, fg=self.t["soft"]).pack(anchor="w")

        self.body = tk.Frame(root, bg=BG, padx=self.px(22), pady=self.px(18))
        self.body.pack(fill="both", expand=True)
        if project:
            self.section(tr("PROJECT"))
            tk.Label(self.body, text=Path(project).name or project, font=(FONT, 15, "bold"), bg=BG, fg=FG).pack(anchor="w")
            tk.Label(self.body, text=project, font=(FONT, 8), bg=BG, fg=MUTED).pack(anchor="w", pady=(0, self.px(14)))

        tk.Frame(root, bg=BORDER, height=1).pack(fill="x")
        self.footer = tk.Frame(root, bg=FOOTER_BG, padx=self.px(22), pady=self.px(14))
        self.footer.pack(fill="x")

    def px(self, n: int) -> int:
        return round(n * self.scale)

    def section(self, label: str) -> None:
        self.tk.Label(self.body, text=label, font=(FONT, 8, "bold"), bg=BG, fg=MUTED).pack(anchor="w", pady=(0, self.px(2)))

    def note(self, text: str, fg: str = FG) -> None:
        box = self.tk.Frame(self.body, bg=self.t["tint"], padx=self.px(12), pady=self.px(9))
        box.pack(fill="x", pady=(0, self.px(4)))
        self.tk.Label(box, text=text, font=(FONT, 10), bg=self.t["tint"], fg=fg, justify="left",
                      wraplength=self.px(440)).pack(anchor="w")

    def allow_all_button(self, command):
        row = self.tk.Frame(self.root, bg=FOOTER_BG, padx=self.px(22))
        row.pack(fill="x")
        self.tk.Frame(self.root, bg=FOOTER_BG, height=self.px(14)).pack(fill="x")
        return self.button(tr("Allow every read for 5 minutes"), command, parent=row)

    def button(self, text: str, command, primary: bool = False, side: str = "right", parent=None):
        a = self.t["accent"]
        bg, fg, hover = (a, "white", self.t["hover"]) if primary else (BG, FG, self.t["tint"])
        b = self.tk.Button(
            parent or self.footer, text=text, command=command, font=(FONT, 10, "bold" if primary else "normal"),
            bg=bg, fg=fg, activebackground=hover, activeforeground=fg,
            disabledforeground=self.t["soft"] if primary else MUTED,
            relief="flat", bd=0, cursor="hand2", padx=self.px(16), pady=self.px(7),
            highlightthickness=1, highlightbackground=a if primary else BORDER, highlightcolor=FG,
        )
        b.bind("<Enter>", lambda _e: b["state"] != "disabled" and b.configure(bg=hover))
        b.bind("<Leave>", lambda _e: b.configure(bg=bg))
        b.pack(side=side, padx=(self.px(10), 0) if side == "right" else (0, self.px(10)))
        return b

    def comment_box(self, on_submit, label: str = ""):
        """Enter inside the box refuses with the comment, never approves."""
        label = label or tr("COMMENT FOR THE AGENT IF YOU REFUSE (optional)")
        tk = self.tk
        tk.Frame(self.body, bg=BG, height=self.px(10)).pack()
        self.section(label)
        var = tk.StringVar()
        e = tk.Entry(self.body, textvariable=var, width=40, font=(FONT, 10), relief="flat", bg=FOOTER_BG, fg=FG, insertbackground=FG,
                     highlightthickness=1, highlightbackground=BORDER, highlightcolor=self.t["accent"])
        e.pack(fill="x", ipady=self.px(4))
        e.bind("<Return>", lambda _e: (on_submit(), "break")[1])
        # A Tk variable cannot be read once the window is destroyed, so mirror the text as it is typed.
        text = {"v": ""}
        var.trace_add("write", lambda *_: text.update(v=var.get()))
        return types.SimpleNamespace(get=lambda: text["v"])

    def check(self, text: str, default: bool, locked: bool = False, pady=None):
        tk = self.tk
        var = tk.BooleanVar(value=default)
        state = {"v": default}
        var.trace_add("write", lambda *_: state.update(v=var.get()))
        tk.Checkbutton(self.body, text=text, variable=var, font=(FONT, 9), bg=BG, fg=FG, activebackground=BG, selectcolor=BG, bd=0,
                       highlightthickness=0, state="disabled" if locked else "normal",
                       ).pack(anchor="w", pady=pady if pady is not None else (self.px(6), 0))
        return lambda: state["v"]

    def arm_after_delay(self, *buttons) -> None:
        """The window steals focus, so a stray keypress from whatever the user was typing must not confirm."""
        for b in buttons:
            b.configure(state="disabled")
        self.root.after(ARM_MS, lambda: [b.configure(state="normal") for b in buttons])

    @property
    def settled(self) -> bool:
        """Past the arming delay: other work may now hold up this window's events without a stray keypress confirming it."""
        return time.monotonic() - self.opened > ARM_MS / 1000 + 0.2

    def abandon(self) -> bool:
        """Nobody waits for the answer any more: closing counts as a refusal. A window with typed text stays."""
        # Already closed but still on the stack, when something nested on top of it keeps the event loop.
        if self.theme not in ("approve", "program") or not self.root.winfo_exists():
            return False
        self.root.destroy()
        return True

    def run(self, focus) -> None:
        global WINDOW
        root = self.root
        root.update_idletasks()
        w, h = root.winfo_reqwidth(), root.winfo_reqheight()
        root.geometry(f"+{(root.winfo_screenwidth() - w) // 2}+{(root.winfo_screenheight() - h) // 3}")
        root.deiconify()
        root.lift()
        root.focus_force()
        focus.focus_set()
        self.opened = time.monotonic()
        before, WINDOW = WINDOW, self
        try:
            if DIALOG_PARENT is not None:
                root.wait_window()
            else:
                root.mainloop()
        finally:
            WINDOW = before


def dialog_approve(secret: str, field: str, project: str, reason: str, no_file: bool = False, offline: str = "") -> tuple[str, str]:
    result = {"choice": "deny"}
    d = _Dialog("approve", tr("Secret broker — secret request"), tr("The agent asks for a secret"), "secret-broker get", project)
    tk = d.tk

    d.section(tr("SECRET"))
    row = tk.Frame(d.body, bg=BG)
    row.pack(anchor="w", pady=(0, d.px(14)))
    tk.Label(row, text=secret, font=(MONO, 13, "bold"), bg=BG, fg=FG).pack(side="left")
    tk.Label(row, text=" " + tr("field: {field}", field=field) + " ", font=(FONT, 9), bg=d.t["tint"], fg=d.t["accent"]).pack(side="left", padx=(d.px(10), 0))
    d.section(tr("REASON"))
    d.note(reason or tr("(the agent gave no reason)"), fg=FG if reason else MUTED)
    if no_file:
        warn = THEMES["forget"]
        tk.Label(d.body, text="  " + tr("{tag}: the agent may not write this value to files (except a git-ignored file in a temporary worktree)", tag=NO_FILE_TAG) + "  ",
                 font=(FONT, 9), bg=warn["tint"], fg=warn["hover"], wraplength=d.px(440), justify="left").pack(anchor="w", pady=(d.px(4), 0))
    if offline:
        warn = THEMES["forget"]
        tk.Label(d.body, text="  " + tr("Server unreachable: the value comes from the local copy made {age} ago", age=offline) + "  ",
                 font=(FONT, 9), bg=warn["tint"], fg=warn["hover"], wraplength=d.px(440), justify="left").pack(anchor="w", pady=(d.px(4), 0))

    def pick(choice: str):
        result["choice"] = choice
        d.root.destroy()

    comment = d.comment_box(lambda: pick("deny"))
    deny = d.button(tr("Deny"), lambda: pick("deny"), side="left")
    once = d.button(tr("Once"), lambda: pick("once"), primary=True)
    day = d.button(tr("For 24 hours"), lambda: pick("day"))
    always = d.button(tr("Always in this project"), lambda: pick("always"))
    d.root.bind("<Escape>", lambda _e: pick("deny"))
    d.root.protocol("WM_DELETE_WINDOW", lambda: pick("deny"))
    everything = d.allow_all_button(lambda: pick("all"))
    d.arm_after_delay(once, day, always, everything)
    d.run(deny)
    return result["choice"], comment.get().strip() if result["choice"] == "deny" else ""


def dialog_program(caller, command: str, secret: str, project: str, reason: str, rememberable: bool) -> str:
    """once / hour / day / always / all / deny / never; closing the window or the timeout denies this one request."""
    result = {"choice": "deny"}
    d = _Dialog("program", tr("Secret broker — unknown program"), tr("An unknown program wants into the vault"), f"secret-broker {command}", project)
    tk = d.tk
    d.section(tr("PROGRAM"))
    tk.Label(d.body, text=caller.name, font=(FONT, 15, "bold"), bg=BG, fg=DANGER).pack(anchor="w")
    for line in (caller.path, tr("Signed by: {org}", org=caller.publisher) if caller.publisher else tr("No valid signature")):
        tk.Label(d.body, text=line, font=(FONT, 9), bg=BG, fg=MUTED, wraplength=d.px(440), justify="left").pack(anchor="w")
    tk.Frame(d.body, bg=BG, height=d.px(10)).pack()
    d.section(tr("COMMAND"))
    d.note(caller.command[:400] or "?")
    d.section(tr("STARTED BY"))
    d.note(caller.trail)
    if secret:
        d.section(tr("SECRET"))
        tk.Label(d.body, text=secret, font=(MONO, 12, "bold"), bg=BG, fg=FG).pack(anchor="w", pady=(0, d.px(8)))
    if reason:
        d.section(tr("REASON"))
        d.note(reason)
    if rememberable:
        tk.Label(d.body, text=tr("A remembered consent covers only this program, and only: {scope}",
                                 scope=program_scope(command, secret)),
                 font=(FONT, 9), bg=BG, fg=MUTED, wraplength=d.px(440), justify="left").pack(anchor="w")
    else:
        tk.Label(d.body, text=tr("This program cannot be remembered: nothing fixed says what it runs."), font=(FONT, 9), bg=BG,
                 fg=MUTED).pack(anchor="w")

    def pick(choice: str):
        result["choice"] = choice
        d.root.destroy()

    deny = d.button(tr("Deny"), lambda: pick("deny"), side="left")
    if rememberable:
        d.button(tr("Always deny"), lambda: pick("never"), side="left")
    armed = [d.button(tr("Once"), lambda: pick("once"), primary=True)]
    if rememberable:
        armed += [d.button(tr("For an hour"), lambda: pick("hour")), d.button(tr("For 24 hours"), lambda: pick("day")),
                  d.button(tr("Always"), lambda: pick("always"))]
    if command in READS:
        armed.append(d.allow_all_button(lambda: pick("all")))
    d.root.bind("<Escape>", lambda _e: pick("deny"))
    d.root.protocol("WM_DELETE_WINDOW", lambda: pick("deny"))
    d.arm_after_delay(*armed)
    d.run(deny)
    return result["choice"]


def _masked(value: str) -> str:
    lines = value.count("\n") + 1
    size = tr("{n} lines", n=lines) if lines > 1 else tr("{n} characters", n=len(value))
    return f"{'•' * min(len(value), 16)}  ({size})"


def dialog_store(secret: str, changes: list[dict], project: str, reason: str, new_entry: bool, no_file_locked: bool = False,
                 no_file_default: bool = False, offer_always: bool = True) -> tuple[bool, str, dict]:
    """changes: [{"field", "value", "state": "new"|"overwrite", "sensitive": bool}]; returns (ok, comment, {"no_file", "always"})."""
    result = {"ok": False}
    d = _Dialog("store", tr("Secret broker — save a secret"), tr("The agent wants to save a secret"), "secret-broker set", project)
    tk = d.tk
    warn = THEMES["forget"]

    d.section(tr("ENTRY"))
    row = tk.Frame(d.body, bg=BG)
    row.pack(anchor="w", pady=(0, d.px(14)))
    tk.Label(row, text=secret, font=(MONO, 13, "bold"), bg=BG, fg=FG).pack(side="left")
    tk.Label(row, text=" " + (tr("new entry") if new_entry else tr("existing entry")) + " ", font=(FONT, 9, "bold"),
             bg=d.t["tint"], fg=d.t["accent"]).pack(side="left", padx=(d.px(10), 0))

    d.section(tr("FIELDS"))
    grid = tk.Frame(d.body, bg=FOOTER_BG, padx=d.px(10), pady=d.px(6))
    grid.pack(fill="x", pady=(0, d.px(14)))
    secret_labels = []
    for i, ch in enumerate(changes):
        tk.Label(grid, text=ch["field"], font=(FONT, 9, "bold"), bg=FOOTER_BG, fg=MUTED).grid(row=i, column=0, sticky="nw", pady=d.px(3))
        lbl = tk.Label(grid, text=_masked(ch["value"]) if ch["sensitive"] else ch["value"], font=(MONO, 10), bg=FOOTER_BG,
                       fg=FG, justify="left", anchor="w", wraplength=d.px(300))
        lbl.grid(row=i, column=1, sticky="w", padx=d.px(12), pady=d.px(3))
        if ch["sensitive"]:
            secret_labels.append((lbl, ch["value"]))
        if ch["state"] == "overwrite":
            tk.Label(grid, text=" " + tr("overwrites") + " ", font=(FONT, 8, "bold"), bg=warn["tint"], fg=warn["hover"]).grid(row=i, column=2, sticky="ne", pady=d.px(3))
    grid.columnconfigure(1, weight=1)

    if secret_labels:
        def toggle():
            show = toggle_btn["text"] == tr("Show values")
            for lbl, value in secret_labels:
                lbl.configure(text=value if show else _masked(value))
            toggle_btn.configure(text=tr("Hide values") if show else tr("Show values"))

        toggle_btn = tk.Button(d.body, text=tr("Show values"), command=toggle, font=(FONT, 9), bg=BG, fg=d.t["accent"],
                               activebackground=BG, activeforeground=d.t["hover"], relief="flat", bd=0, cursor="hand2")
        toggle_btn.pack(anchor="e", pady=(0, d.px(8)))

    d.section(tr("REASON"))
    d.note(reason or tr("(the agent gave no reason)"), fg=FG if reason else MUTED)
    no_file = d.check(tr("{tag}: the agent may not write this value to files", tag=NO_FILE_TAG), no_file_locked or no_file_default,
                      locked=no_file_locked, pady=(d.px(10), 0))
    always = d.check(ALWAYS_LABEL, new_entry) if offer_always else (lambda: False)

    def pick(ok: bool):
        result["ok"] = ok
        d.root.destroy()

    overwrite = any(ch["state"] == "overwrite" for ch in changes)
    comment = d.comment_box(lambda: pick(False))
    deny = d.button(tr("Deny"), lambda: pick(False), side="left")
    save = d.button(tr("Overwrite") if overwrite else tr("Save"), lambda: pick(True), primary=True)
    d.root.bind("<Escape>", lambda _e: pick(False))
    d.root.protocol("WM_DELETE_WINDOW", lambda: pick(False))
    d.arm_after_delay(save)
    d.run(deny)
    if not result["ok"]:
        return False, comment.get().strip(), {}
    return True, "", {"no_file": no_file(), "always": always()}


def dialog_ask(secret: str, fields: list[str], project: str, reason: str, username: str, url: str, attrs: list[tuple[str, str]],
               existing: bool, overwrite: list[str], no_file_locked: bool, no_file_default: bool, to_agent: bool,
               offer_always: bool = True) -> tuple[dict | None, str]:
    """The user types the value; the agent only named the entry."""
    result = {}
    d = _Dialog("ask", tr("Secret broker — new secret"), tr("The agent asks you to enter a secret"), "secret-broker ask", project)
    tk = d.tk
    warn = THEMES["forget"]

    d.section(tr("ENTRY"))
    row = tk.Frame(d.body, bg=BG)
    row.pack(anchor="w", pady=(0, d.px(14)))
    tk.Label(row, text=secret, font=(MONO, 13, "bold"), bg=BG, fg=FG).pack(side="left")
    tk.Label(row, text=" " + (tr("existing entry") if existing else tr("new entry")) + " ", font=(FONT, 9, "bold"),
             bg=d.t["tint"], fg=d.t["accent"]).pack(side="left", padx=(d.px(10), 0))
    d.section(tr("REASON"))
    d.note(reason or tr("(the agent gave no reason)"), fg=FG if reason else MUTED)
    tk.Frame(d.body, bg=BG, height=d.px(10)).pack()

    def entry(label, value="", show=""):
        d.section(label)
        var = tk.StringVar(value=value)
        e = tk.Entry(d.body, textvariable=var, show=show, width=40, font=(MONO if show else FONT, 12), relief="flat", bg=FOOTER_BG,
                     fg=FG, insertbackground=FG, highlightthickness=1, highlightbackground=BORDER, highlightcolor=d.t["accent"])
        e.pack(fill="x", ipady=d.px(5), pady=(0, d.px(4)))
        return var, e

    values = [(f, *entry(tr("VALUE  ·  field {f}", f=f) if len(fields) == 1 else tr("FIELD  ·  {f}", f=f), show="•")) for f in fields]
    value_entries = [e for _f, _v, e in values]
    tools = tk.Frame(d.body, bg=BG)
    tools.pack(fill="x", pady=(0, d.px(10)))
    shown = tk.BooleanVar(value=False)

    def show_values():
        for e in value_entries:
            e.configure(show="" if shown.get() else "•")

    tk.Checkbutton(tools, text=tr("Show"), variable=shown, font=(FONT, 9), bg=BG, fg=FG, activebackground=BG, selectcolor=BG, bd=0,
                   highlightthickness=0, command=show_values).pack(side="left")

    if len(fields) == 1:
        def generate():
            values[0][1].set(generate_password(32))
            shown.set(True)
            show_values()

        tk.Button(tools, text=tr("Generate password"), command=generate, font=(FONT, 9), bg=BG, fg=d.t["accent"], activebackground=BG,
                  activeforeground=d.t["hover"], relief="flat", bd=0, cursor="hand2").pack(side="right")
    if overwrite:
        tk.Label(tools, text=" " + tr("overwrites current {fields}", fields=', '.join(overwrite)) + " ", font=(FONT, 8, "bold"), bg=warn["tint"], fg=warn["hover"],
                 ).pack(side="right", padx=d.px(8))

    user_var, _ = entry(tr("USERNAME (optional)"), username)
    tk.Frame(d.body, bg=BG, height=d.px(6)).pack()
    url_var, _ = entry(tr("URL (optional)"), url)
    if attrs:
        tk.Label(d.body, text=tr("Attributes from the agent: ") + ", ".join(f"{k}={v}" for k, v in attrs), font=(FONT, 9), bg=BG, fg=MUTED,
                 wraplength=d.px(440), justify="left").pack(anchor="w", pady=(d.px(6), 0))

    no_file = d.check(tr("{tag}: the agent may not write this value to files", tag=NO_FILE_TAG), no_file_locked or no_file_default,
                      locked=no_file_locked, pady=(d.px(10), 0))
    always = d.check(ALWAYS_LABEL, not existing) if offer_always else (lambda: False)
    if to_agent:
        tk.Label(d.body, text="  " + tr("After saving, the agent receives this value (--print).") + "  ", font=(FONT, 9), bg=warn["tint"], fg=warn["hover"],
                 ).pack(anchor="w", pady=(d.px(8), 0))
    comment = d.comment_box(d.root.destroy, tr("COMMENT FOR THE AGENT IF YOU CANCEL (optional)"))
    error = tk.Label(d.body, text="", font=(FONT, 9, "bold"), bg=BG, fg=DANGER)
    error.pack(anchor="w")

    def ok():
        if any(not v.get() for _f, v, _e in values):
            error.configure(text=tr("Fill in all values or click Cancel.") if len(fields) > 1 else tr("Enter a value or click Cancel."))
            return
        result.update(values={f: v.get() for f, v, _e in values}, username=user_var.get().strip(), url=url_var.get().strip(), no_file=no_file(), always=always())
        d.root.destroy()

    cancel = d.button(tr("Cancel"), d.root.destroy, side="left")
    save = d.button(tr("Overwrite") if overwrite else tr("Save"), ok, primary=True)
    d.root.bind("<Return>", lambda _e: save["state"] != "disabled" and ok())
    d.arm_after_delay(save)
    d.root.bind("<Escape>", lambda _e: d.root.destroy())
    d.run(value_entries[0])
    return (result, "") if result else (None, comment.get().strip())


def dialog_new_vault(vault: str) -> dict:
    result = {"password": None, "remember": False}
    d = _Dialog("store", tr("Secret broker — new vault"), tr("Create a new vault"), vault, None)
    tk = d.tk

    def field(label):
        d.section(label)
        var = tk.StringVar()
        e = tk.Entry(d.body, textvariable=var, show="•", width=36, font=(FONT, 12), relief="flat", bg=FOOTER_BG, fg=FG,
                     insertbackground=FG, highlightthickness=1, highlightbackground=BORDER, highlightcolor=d.t["accent"])
        e.pack(fill="x", ipady=d.px(5), pady=(0, d.px(10)))
        return var, e

    pw1, first = field(tr("NEW MASTER PASSWORD"))
    pw2, _ = field(tr("REPEAT PASSWORD"))
    error = tk.Label(d.body, text="", font=(FONT, 9, "bold"), bg=BG, fg=DANGER)
    error.pack(anchor="w")
    remember = tk.BooleanVar(value=True)
    tk.Checkbutton(d.body, text=tr("Remember in Windows Credential Manager"), variable=remember, font=(FONT, 9),
                   bg=BG, fg=FG, activebackground=BG, selectcolor=BG, bd=0, highlightthickness=0).pack(anchor="w")
    tk.Label(d.body, text=tr("The password cannot be recovered. Keep a copy off this computer."), font=(FONT, 8), bg=BG,
             fg=MUTED).pack(anchor="w", pady=(d.px(8), 0))

    def ok():
        if len(pw1.get()) < 8:
            error.configure(text=tr("The password must have at least 8 characters."))
        elif pw1.get() != pw2.get():
            error.configure(text=tr("The passwords do not match."))
        else:
            result["password"] = pw1.get()
            result["remember"] = remember.get()
            d.root.destroy()

    d.button(tr("Create vault"), ok, primary=True)
    d.button(tr("Cancel"), d.root.destroy)
    d.root.bind("<Return>", lambda _e: ok())
    d.root.bind("<Escape>", lambda _e: d.root.destroy())
    d.run(first)
    return result


def dialog_password(vault: str, error: str, project: str | None = None) -> dict:
    result = {"password": None, "remember": False}
    d = _Dialog("unlock", tr("Secret broker — unlock the vault"), tr("Unlock the vault"), vault, project)
    tk = d.tk

    d.section(tr("MASTER PASSWORD"))
    pw = tk.StringVar()
    remember = tk.BooleanVar(value=True)
    entry = tk.Entry(d.body, textvariable=pw, show="•", width=36, font=(FONT, 12), relief="flat", bg=FOOTER_BG, fg=FG,
                     insertbackground=FG, highlightthickness=1, highlightbackground=BORDER, highlightcolor=d.t["accent"])
    entry.pack(fill="x", ipady=d.px(5), pady=(0, d.px(8)))
    if error:
        tk.Label(d.body, text=error, font=(FONT, 9, "bold"), bg=BG, fg=DANGER).pack(anchor="w", pady=(0, d.px(6)))
    tk.Checkbutton(d.body, text=tr("Remember in Windows Credential Manager"), variable=remember, font=(FONT, 9),
                   bg=BG, fg=FG, activebackground=BG, selectcolor=BG, bd=0, highlightthickness=0).pack(anchor="w")

    def ok():
        result["password"] = pw.get()
        result["remember"] = remember.get()
        d.root.destroy()

    unlock = d.button(tr("Unlock"), ok, primary=True)
    d.button(tr("Cancel"), d.root.destroy)
    d.root.bind("<Return>", lambda _e: unlock["state"] != "disabled" and ok())
    d.arm_after_delay(unlock)
    d.root.bind("<Escape>", lambda _e: d.root.destroy())
    d.run(entry)
    return result


def dialog_mode(scope: str, project: str | None, write: bool = False) -> bool:
    result = {"ok": False}
    if write:
        d = _Dialog("forget", tr("Secret broker — notify-only mode"), tr("Save without asking?"), "secret-broker mode notify --write", project)
        d.section(tr("WHAT HAPPENS"))
        d.note(tr("In {scope}, the agent will create and overwrite vault entries without a window; you only get a notification. "
                  "Overwritten values stay in the entry's history.", scope=scope))
    else:
        d = _Dialog("forget", tr("Secret broker — notify-only mode"), tr("Turn on notify-only mode?"), "secret-broker mode notify", project)
        d.section(tr("WHAT HAPPENS"))
        d.note(tr("In {scope}, secrets without a standing approval will be released to the agent without a window; "
                  "you only get a notification.", scope=scope))
    d.tk.Label(d.body, text=tr("This was requested from the command line, possibly by an agent."), font=(FONT, 9), bg=BG,
               fg=MUTED).pack(anchor="w", pady=(d.px(4), 0))

    def pick(ok: bool):
        result["ok"] = ok
        d.root.destroy()

    cancel = d.button(tr("Cancel"), lambda: pick(False), side="left")
    turn_on = d.button(tr("Turn on"), lambda: pick(True), primary=True)
    d.root.bind("<Escape>", lambda _e: pick(False))
    d.root.protocol("WM_DELETE_WINDOW", lambda: pick(False))
    d.arm_after_delay(turn_on)
    d.run(cancel)
    return result["ok"]


def dialog_vault(action: str, vault_id: str, description: str, project: str | None, detail: str = "") -> bool:
    """Confirms a change that widens access: adding a vault, binding one to a project, copying entries into one."""
    result = {"ok": False}
    heads = {"add": tr("Add a vault?"), "bind": tr("Use this vault in the project?"), "migrate": tr("Copy entries to another vault?"),
             "move": tr("Move the vault to another place?"),
             "access": tr("Use a Cloudflare Access token for this server?")}
    d = _Dialog("forget", tr("Secret broker — vaults"), heads.get(action, action), f"secret-broker vault {action}", project)
    d.section(tr("VAULT"))
    row = d.tk.Frame(d.body, bg=BG)
    row.pack(anchor="w", pady=(0, d.px(6)))
    d.tk.Label(row, text=vault_id, font=(MONO, 13, "bold"), bg=BG, fg=FG).pack(side="left")
    d.note(description)
    if action == "bind":
        d.section(tr("WHAT HAPPENS"))
        d.note(tr("The agent working in this project sees this vault's entry names (as {vault}:Group/Title) and can ask for "
                  "their values; every value still needs your approval.", vault=vault_id))
    if detail:
        d.section(tr("WHAT HAPPENS"))
        d.note(detail)
    d.tk.Label(d.body, text=tr("This was requested from the command line, possibly by an agent."), font=(FONT, 9), bg=BG,
               fg=MUTED).pack(anchor="w", pady=(d.px(4), 0))

    def pick(ok: bool):
        result["ok"] = ok
        d.root.destroy()

    cancel = d.button(tr("Cancel"), lambda: pick(False), side="left")
    yes = d.button(tr("Confirm"), lambda: pick(True), primary=True)
    d.root.bind("<Escape>", lambda _e: pick(False))
    d.root.protocol("WM_DELETE_WINDOW", lambda: pick(False))
    d.arm_after_delay(yes)
    d.run(cancel)
    return result["ok"]


def dialog_code(account: str, project: str | None) -> str | None:
    result = {"code": None}
    d = _Dialog("unlock", tr("Secret broker — two-step login"), tr("Enter the code from your authenticator app"), account, project)
    d.section(tr("CODE"))
    var = d.tk.StringVar()
    entry = d.tk.Entry(d.body, textvariable=var, width=12, font=(MONO, 16), relief="flat", bg=FOOTER_BG, fg=FG,
                       insertbackground=FG, highlightthickness=1, highlightbackground=BORDER, highlightcolor=d.t["accent"])
    entry.pack(anchor="w", ipady=d.px(5), pady=(0, d.px(8)))

    def ok():
        result["code"] = var.get().strip().replace(" ", "") or None
        d.root.destroy()

    d.button(tr("Log in"), ok, primary=True)
    d.button(tr("Cancel"), d.root.destroy)
    d.root.bind("<Return>", lambda _e: ok())
    d.root.bind("<Escape>", lambda _e: d.root.destroy())
    d.run(entry)
    return result["code"]


def dialog_forget(vault: str, project: str, reason: str) -> tuple[bool, str]:
    result = {"ok": False}
    d = _Dialog("forget", tr("Secret broker — forget the password"), tr("Forget the vault password?"), "secret-broker forget", project)

    d.section(tr("WHAT HAPPENS"))
    d.note(tr("The remembered master password and key will be removed from Windows Credential Manager. The broker will ask for the password the next time the vault is used."))
    d.tk.Label(d.body, text=vault, font=(FONT, 8), bg=BG, fg=MUTED).pack(anchor="w", pady=(0, d.px(10)))
    if reason:
        d.section(tr("REASON"))
        d.note(reason)

    def pick(ok: bool):
        result["ok"] = ok
        d.root.destroy()

    comment = d.comment_box(lambda: pick(False), tr("COMMENT FOR THE AGENT IF YOU CANCEL (optional)"))
    cancel = d.button(tr("Cancel"), lambda: pick(False), side="left")
    forget = d.button(tr("Forget password"), lambda: pick(True), primary=True)
    d.root.bind("<Escape>", lambda _e: pick(False))
    d.root.protocol("WM_DELETE_WINDOW", lambda: pick(False))
    d.arm_after_delay(forget)
    d.run(cancel)
    return result["ok"], "" if result["ok"] else comment.get().strip()


def dialog_delete(secret: str, fields: list[str], project: str, reason: str) -> tuple[bool, str]:
    result = {"ok": False}
    d = _Dialog("delete", tr("Secret broker — delete a secret"), tr("The agent wants to delete a secret"), "secret-broker delete", project)

    d.section(tr("ENTRY"))
    d.tk.Label(d.body, text=secret, font=(FONT, 11, "bold"), bg=BG, fg=FG).pack(anchor="w")
    d.tk.Label(d.body, text=", ".join(fields), font=(FONT, 8), bg=BG, fg=MUTED).pack(anchor="w", pady=(0, d.px(10)))
    d.section(tr("WHAT HAPPENS"))
    d.note(tr("The entry moves to the vault's Recycle Bin (restorable in the Secrets window) and its approvals are revoked in every project."))
    d.section(tr("REASON"))
    d.note(reason or tr("(the agent gave no reason)"))

    def pick(ok: bool):
        result["ok"] = ok
        d.root.destroy()

    comment = d.comment_box(lambda: pick(False), tr("COMMENT FOR THE AGENT IF YOU CANCEL (optional)"))
    cancel = d.button(tr("Cancel"), lambda: pick(False), side="left")
    delete = d.button(tr("Delete"), lambda: pick(True), primary=True)
    d.root.bind("<Escape>", lambda _e: pick(False))
    d.root.protocol("WM_DELETE_WINDOW", lambda: pick(False))
    d.arm_after_delay(delete)
    d.run(cancel)
    return result["ok"], "" if result["ok"] else comment.get().strip()


class Locked(Exception):
    pass


# Direct Credential Manager calls: the `keyring` package spends ~300 ms on backend discovery per process.
_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2


class _CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


_advapi = ctypes.WinDLL("advapi32", use_last_error=True)
_advapi.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CREDENTIAL))]
_advapi.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIAL), wintypes.DWORD]
_advapi.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
_advapi.CredFree.argtypes = [ctypes.c_void_p]


def hello_user() -> str:
    return f"{KDBX_PATH}#hello"


def protected() -> bool:
    """The remembered master password is encrypted with a Windows Hello key instead of lying readable in Credential Manager."""
    return _kr_get(hello_user()) is not None


def _target(user: str) -> str:
    return f"{KEYRING_SERVICE}:{user}"


def _kr_get(user: str) -> str | None:
    p = ctypes.POINTER(_CREDENTIAL)()
    if not _advapi.CredReadW(_target(user), _CRED_TYPE_GENERIC, 0, ctypes.byref(p)):
        return None
    try:
        c = p.contents
        return ctypes.string_at(c.CredentialBlob, c.CredentialBlobSize).decode("utf-16-le")
    finally:
        _advapi.CredFree(p)


def _kr_set(user: str, value: str) -> None:
    if user in (str(KDBX_PATH), f"{KDBX_PATH}#transformed_key") and protected():
        return
    blob = value.encode("utf-16-le")
    buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    cred = _CREDENTIAL(
        Type=_CRED_TYPE_GENERIC, TargetName=_target(user), CredentialBlobSize=len(blob),
        CredentialBlob=ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)),
        Persist=_CRED_PERSIST_LOCAL_MACHINE, UserName=KEYRING_SERVICE,
    )
    if not _advapi.CredWriteW(ctypes.byref(cred), 0):
        raise ctypes.WinError(ctypes.get_last_error())


def _kr_del(user: str) -> None:
    _advapi.CredDeleteW(_target(user), _CRED_TYPE_GENERIC, 0)


def open_vault(project: str | None = None, for_write: bool = False, interactive: bool = True, path: Path | None = None,
               keyfile=None, label: str | None = None):
    """Cached transformed key first (skips Argon2); it goes stale whenever KeePassXC re-saves with a new salt.

    for_write needs the real password: pykeepass saving a vault opened only by transformed_key writes an unopenable file.
    """
    from pykeepass import PyKeePass
    from pykeepass.exceptions import CredentialsError

    default = path is None or Path(path) == KDBX_PATH
    vault = KDBX_PATH if default else Path(path)
    keyfile = KEYFILE if default else keyfile
    if not vault.exists():
        raise Locked(tr("Vault file not found: {path}. Create it with: secret-broker init", path=vault))
    if default and VAULT_PROVIDER is not None and protected():
        return VAULT_PROVIDER(for_write)
    if default and protected():
        # Protection was turned on while this command waited in a window.
        raise Locked(tr("Windows Hello protection was just turned on; run the command again."))

    pw_user = str(vault)
    tk_user = f"{vault}#transformed_key"

    def remember_tkey(kp):
        _kr_set(tk_user, base64.b64encode(kp.transformed_key).decode())

    tkey = None if for_write else _kr_get(tk_user)
    if tkey:
        try:
            return PyKeePass(str(vault), transformed_key=base64.b64decode(tkey))
        except CredentialsError:
            _kr_del(tk_user)

    stored = _kr_get(pw_user)
    if stored is not None:
        try:
            kp = PyKeePass(str(vault), password=stored, keyfile=keyfile)
            remember_tkey(kp)
            return kp
        except CredentialsError:
            _kr_del(pw_user)

    if not interactive:
        raise Locked(tr("The vault is locked; run any secret-broker command to unlock it."))
    error = ""
    for _ in range(3):
        res = dialog_password(label or str(vault), error, project)
        pw = res.get("password")
        if pw is None:
            raise Locked(tr("The user did not unlock the vault."))
        try:
            kp = PyKeePass(str(vault), password=pw, keyfile=keyfile)
        except CredentialsError:
            error = tr("Wrong password, try again.")
            continue
        if res.get("remember"):
            _kr_set(pw_user, pw)
            remember_tkey(kp)
        return kp
    raise Locked(tr("Could not unlock the vault."))


def _swap(tmp: Path, target: Path) -> None:
    """KeePassXC's file watcher or AV briefly holding the vault makes rename-over fail with WinError 5."""
    for _ in range(10):
        try:
            os.replace(tmp, target)
            return
        except PermissionError:
            time.sleep(0.3)
    raise Locked(tr("Could not replace the vault file (locked by another program?). The new version is kept in {tmp}", tmp=tmp))


def keep_full_history(kp) -> None:
    """KeePass and KeePassXC trim an entry's history to these limits (10 versions, 6 MB by default) when they edit it."""
    from lxml.etree import SubElement

    meta = kp.tree.find("Meta")
    for tag in ("HistoryMaxItems", "HistoryMaxSize"):
        el = meta.find(tag)
        if el is None:
            el = SubElement(meta, tag)
        el.text = "-1"


def save_vault(kp):
    """Write to a temp file, prove it opens, keep a .bak, then swap; refresh the cached key (new salt)."""
    from pykeepass import PyKeePass

    target = Path(kp.filename)
    keep_full_history(kp)
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=target.name, suffix=".tmp")
    os.close(fd)
    tmp = Path(name)
    kp.save(str(tmp))
    fresh = PyKeePass(str(tmp), password=kp.password, keyfile=kp.keyfile)
    if target.exists():
        shutil.copy2(target, target.with_name(target.name + ".bak"))
    _swap(tmp, target)
    fresh.filename = str(target)
    if BACKUP_TASK:
        try:
            subprocess.Popen(["schtasks", "/run", "/tn", BACKUP_TASK], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except OSError:
            pass
    tk_user = f"{target}#transformed_key"
    if _kr_get(str(target)) is not None:
        _kr_set(tk_user, base64.b64encode(fresh.transformed_key).decode())
    else:
        _kr_del(tk_user)
    return fresh


RESERVED_FIELD_PREFIX = "secret-broker:"


def valid_field_name(key: str) -> bool:
    """Fields named secret-broker:* hold the broker's own marks (no-file, history) and are not the agent's to set."""
    return bool(key) and '"' not in key and all(c.isprintable() for c in key) and not key.lower().startswith(RESERVED_FIELD_PREFIX)


def ensure_group(kp, parts: list[str]):
    group = kp.root_group
    for part in parts:
        group = next((g for g in group.subgroups if g.name == part), None) or kp.add_group(group, part)
    return group


def set_field(entry, field: str, value: str, sensitive: bool) -> None:
    if field.lower() in STANDARD_FIELDS:
        setattr(entry, STANDARD_FIELDS[field.lower()], value)
    else:
        entry.set_custom_property(field, value, protect=sensitive)


def entry_name(entry) -> str:
    path = [p for p in (entry.path or []) if p]
    return "/".join(path) if path else (entry.title or "")


def _in_recycle_bin(entry, recycle) -> bool:
    g = entry.group
    while g is not None:
        if g == recycle:
            return True
        g = g.parentgroup
    return False


def in_trash(kp, entry) -> bool:
    recycle = kp.recyclebin_group
    return recycle is not None and _in_recycle_bin(entry, recycle)


def trash_entry(kp, entry) -> None:
    """Records the group as KDBX 4.1 PreviousParentGroup (as KeePassXC does) so a restore knows where it came from."""
    from lxml.etree import SubElement

    prev = entry._element.find("PreviousParentGroup")
    if prev is None:
        prev = SubElement(entry._element, "PreviousParentGroup")
    prev.text = base64.b64encode(entry.group.uuid.bytes).decode()
    kp.trash_entry(entry)


def restore_group(kp, entry):
    import uuid as uuidlib

    prev = entry._element.find("PreviousParentGroup")
    if prev is not None and prev.text:
        try:
            group = kp.find_groups(uuid=uuidlib.UUID(bytes=base64.b64decode(prev.text)), first=True)
        except ValueError:
            group = None
        recycle = kp.recyclebin_group
        if group is not None and group != recycle and not (recycle is not None and _in_recycle_bin(group, recycle)):
            return group
    return kp.root_group


def vault_entries(kp) -> dict:
    recycle = kp.recyclebin_group
    return {entry_name(e): e for e in kp.entries if recycle is None or not _in_recycle_bin(e, recycle)}


def entry_fields(entry) -> list[str]:
    fields = [k for k, attr in STANDARD_FIELDS.items() if getattr(entry, attr)]
    fields += sorted(entry.custom_properties.keys())
    return fields


def entry_value(entry, field: str) -> str | None:
    if field.lower() in STANDARD_FIELDS:
        return getattr(entry, STANDARD_FIELDS[field.lower()])
    return entry.custom_properties.get(field)


def is_no_file(entry) -> bool:
    return NO_FILE_TAG in (entry.tags or [])


def _hmac_key() -> bytes:
    key = _kr_get("#no-file-hmac")
    if key is None:
        key = secrets.token_hex(32)
        _kr_set("#no-file-hmac", key)
    return key.encode()


def _digest(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def load_no_file() -> dict:
    try:
        data = json.loads(NO_FILE_STATE.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        data = {}
    return {"names": data.get("names", []), "values": data.get("values", {})}


def save_no_file(data: dict) -> None:
    _write_json(NO_FILE_STATE, data)


def remember_no_file(names: list[str] | None = None, value: tuple[str, str] | None = None) -> None:
    """Values are stored as HMACs (key in Credential Manager) so the hook can spot them without holding them."""
    with state_lock():
        data = load_no_file()
        if names is not None:
            data["names"] = sorted(names)
        if value is not None:
            name, secret = value
            data["values"][_digest(_hmac_key(), secret)] = {"name": name, "len": len(secret)}
            data["names"] = sorted(set(data["names"]) | {name})
        save_no_file(data)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(cwd), *args], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def temp_dir() -> Path:
    """%TEMP% is set by the caller, so it cannot decide what counts as disposable."""
    buf = ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x001C, None, 0, buf) == 0:  # CSIDL_LOCAL_APPDATA
        return Path(buf.value) / "Temp"
    return HOME / "AppData" / "Local" / "Temp"


def disposable_path(path: str) -> bool:
    """Temp dir, or a git-ignored file inside a linked worktree (it disappears with the worktree)."""
    target = Path(path).resolve()
    if target.is_relative_to(temp_dir().resolve()):
        return True
    d = target.parent
    while not d.exists() and d != d.parent:
        d = d.parent
    try:
        return in_linked_worktree(d) and _git(d, "check-ignore", "-q", str(target)).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def in_linked_worktree(d: Path) -> bool:
    try:
        dirs = _git(d, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir")
        git_dir, common = (Path(x).resolve() for x in dirs.stdout.splitlines())
        return dirs.returncode == 0 and git_dir != common
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def _cwd() -> str:
    return REMOTE["cwd"] if REMOTE is not None else os.getcwd()


def _tty() -> bool:
    return REMOTE["tty"] if REMOTE is not None else sys.stdout.isatty()


def _stdout_file() -> str | None:
    if REMOTE is not None:
        return REMOTE["stdout_file"]
    try:
        fd = sys.stdout.fileno()
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
    except (OSError, ValueError, AttributeError):
        return None
    import msvcrt

    buf = ctypes.create_unicode_buffer(1024)
    n = ctypes.windll.kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(msvcrt.get_osfhandle(fd)), buf, 1024, 0)
    path = buf.value if n else ""
    return path[4:] if path.startswith("\\\\?\\") else (path or "?")


def project_root(path: str) -> str:
    """Worktrees of one repo share approvals, so resolve to the main checkout."""
    try:
        common = subprocess.run(
            ["git", "-C", path, "rev-parse", "--path-format=absolute", "--git-common-dir"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if common.returncode == 0 and common.stdout.strip():
            git_dir = Path(common.stdout.strip())
            if git_dir.name == ".git":
                return str(git_dir.parent.resolve())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return str(Path(path).resolve())


_held: dict[tuple[int, str], int] = {}


@contextlib.contextmanager
def file_lock(name: str, timeout: float):
    """Several agents can run the broker at once; one writer at a time per lock. Reentrant within a process."""
    # Keyed by thread: the tray writes state from both the Tk and the menu thread, and one must not ride on the other's lock.
    key = (threading.get_ident(), name)
    attempt = ATTEMPT if ATTEMPT is not None and ATTEMPT.thread == key[0] else None
    if attempt is not None and key in attempt.foreign:
        raise Locked(tr("Another secret-broker process is busy; try again."))
    if _held.get(key):
        _held[key] += 1
        try:
            yield
        finally:
            _held[key] -= 1
        return
    import msvcrt

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    f = open(STATE_DIR / f".{name}.lock", "a+b")
    deadline = time.time() + (timeout if attempt is None else min(timeout, 1))
    while True:
        try:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            break
        except OSError:
            if time.time() > deadline:
                f.close()
                if attempt is not None:
                    raise NeedsWindow
                raise Locked(tr("Another secret-broker process is busy; try again."))
            time.sleep(0.1)
    _held[key] = 1
    try:
        yield
    finally:
        _held.pop(key, None)
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        f.close()


def state_lock():
    return file_lock("state", 15)


def _write_json(path: Path, data) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, indent=2, ensure_ascii=False))
    os.replace(tmp, path)


def _mac(path: Path, data) -> str:
    text = path.name + "\0" + json.dumps(data, sort_keys=True, ensure_ascii=False)
    return hmac.new(STATE_KEY, text.encode("utf-8"), hashlib.sha256).hexdigest()


def _load_state(path: Path) -> dict:
    """With Hello protection a file changed outside the broker, or swapped for an older one, counts as empty."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    sealed = set(raw) == {"mac", "data"} and isinstance(raw["mac"], str) and isinstance(raw["data"], dict)
    data = raw["data"] if sealed else raw
    if not protected() or STATE_KEY is None:
        return data
    if not sealed or not hmac.compare_digest(raw["mac"].encode(), _mac(path, data).encode()) \
            or _LAST_MAC.setdefault(path.name, raw["mac"]) != raw["mac"]:
        stamp = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()
        if _REPORTED.get(path.name) != stamp:
            _REPORTED[path.name] = stamp
            audit(action="tampered", file=path.name, decision="ignored")
        return {}
    return data


def _save_state(path: Path, data: dict) -> None:
    if not protected():
        return _write_json(path, data)
    if STATE_KEY is None:
        if VAULT_PROVIDER is None:
            raise Locked(tr("Only the tray may change this while Windows Hello protects the vault."))
        VAULT_PROVIDER(False)
    mac = _mac(path, data)
    _write_json(path, {"mac": mac, "data": data})
    _LAST_MAC[path.name] = mac


def load_approvals() -> dict:
    return _load_state(APPROVALS_FILE)


def save_approvals(data: dict, path: Path = APPROVALS_FILE) -> None:
    _save_state(path, data)


def load_programs() -> dict:
    """{identity: deny} and {identity + scope: allow} answers for programs other than the trusted agents."""
    now = time.time()

    def live(v) -> bool:
        if not isinstance(v, dict) or v.get("decision") not in ("allow", "deny"):
            return False
        # Grants of older versions name no scope and covered the whole vault: ask again.
        if v["decision"] == "allow" and not v.get("scope"):
            return False
        until = v.get("until")
        return until is None or (isinstance(until, (int, float)) and now < until <= now + DAY_APPROVAL_S + 60)

    return {k: v for k, v in _load_state(PROGRAMS_FILE).items() if live(v)}


# What "every read for 5 minutes" covers: nothing that changes the vault, the consents or the settings.
READS = ("get", "list")


def allow_all_until() -> float | None:
    until = _load_state(ALLOW_ALL_FILE).get("until")
    now = time.time()
    return until if isinstance(until, (int, float)) and now < until <= now + ALLOW_ALL_S + 5 else None


def set_allow_all(on: bool) -> None:
    with state_lock():
        for left in range(9, -1, -1):
            try:
                return _save_state(ALLOW_ALL_FILE, {"until": time.time() + ALLOW_ALL_S} if on else {})
            except PermissionError:
                # Windows does not replace a file that another broker process is reading at this moment.
                if not left:
                    raise
                time.sleep(0.05)


PROGRAM_GRANTS = {"hour": 3600, "day": DAY_APPROVAL_S, "always": None}


def program_scope(command: str, secret: str = "") -> str:
    return f"{command} {secret}".rstrip()


def known_program(ident: str | None, scope: str) -> dict | None:
    """A refusal covers the program; a grant covers one command on one secret."""
    data = load_programs() if ident else {}
    known = data.get(ident)
    if known and known["decision"] == "deny":
        return known
    known = data.get(f"{ident} {scope}")
    return known if known and known["scope"] == scope else None


def remember_program(caller, ident: str, decision: str, scope: str = "", seconds: float | None = None) -> None:
    with state_lock():
        data = load_programs()
        data[f"{ident} {scope}".rstrip()] = {
            "decision": decision, "scope": scope, "name": caller.name, "path": caller.path, "publisher": caller.publisher,
            "command": caller.command, "added": datetime.now().isoformat(timespec="seconds"),
            **({"until": time.time() + seconds} if seconds else {})}
        _save_state(PROGRAMS_FILE, data)


def forget_program(ident: str) -> None:
    with state_lock():
        data = load_programs()
        if data.pop(ident, None) is not None:
            _save_state(PROGRAMS_FILE, data)


def admit(args) -> int | None:
    """None lets the command run; an exit code refuses it. Trusted agents pass, anything else needs the user's word."""
    import caller as callers

    who = REMOTE.get("caller") if REMOTE is not None else callers.Caller(os.getpid())
    if who is not None and who.agent:
        return None
    if who is None or not who.program:
        audit(action="program", command=args.cmd, decision="deny", program="?")
        return fail(tr("The calling program could not be identified."), EXIT_DENIED)
    ident = who.id
    secret = getattr(args, "name", "") or ""
    scope = program_scope(args.cmd, secret)
    known = known_program(ident, scope)
    everything = args.cmd in READS and allow_all_until()
    if (known["decision"] == "allow" if known else everything) and VAULT_PROVIDER is not None and protected() and STATE_KEY is None:
        VAULT_PROVIDER(False)
        known = known_program(ident, scope)
        everything = args.cmd in READS and allow_all_until()
    if known:
        choice = "remembered" if known["decision"] == "allow" else "deny"
    elif everything:
        choice = "allow-all"
    else:
        choice = dialog_program(who, args.cmd, secret, project_root(_cwd()), getattr(args, "reason", "") or "", ident is not None)
        if choice in PROGRAM_GRANTS:
            remember_program(who, ident, "allow", scope, PROGRAM_GRANTS[choice])
        elif choice == "never":
            remember_program(who, ident, "deny")
        elif choice == "all":
            set_allow_all(True)
    audit(action="program", command=args.cmd, requested=secret, decision=choice, program=who.name, path=who.path, trail=who.trail)
    if choice in ("deny", "never"):
        return fail(tr("The user does not let {program} use the vault.", program=who.name), EXIT_DENIED)
    return None


def load_day_approvals() -> dict:
    """{project: {name: expiry epoch seconds}}, expired grants dropped."""
    data = _load_state(DAY_APPROVALS_FILE)
    now = time.time()
    live = {p: {n: t for n, t in grants.items() if now < t <= now + DAY_APPROVAL_S + 60} for p, grants in data.items()}
    return {p: g for p, g in live.items() if g}


def grant_day(project: str, name: str) -> None:
    with state_lock():
        data = load_day_approvals()
        data.setdefault(project, {})[name] = time.time() + DAY_APPROVAL_S
        save_approvals(data, DAY_APPROVALS_FILE)


def grant_always(project: str, name: str) -> None:
    with state_lock():
        approvals = load_approvals()
        approvals[project] = sorted(set(approvals.get(project, [])) | {name})
        save_approvals(approvals)


def revoke(project: str, name: str) -> None:
    with state_lock():
        data = load_approvals()
        names = [n for n in data.get(project, []) if n != name]
        if names:
            data[project] = names
        else:
            data.pop(project, None)
        save_approvals(data)
        day = load_day_approvals()
        day.get(project, {}).pop(name, None)
        save_approvals({p: g for p, g in day.items() if g}, DAY_APPROVALS_FILE)


def drop_secret_state(name: str) -> None:
    """A deleted entry loses every approval and its no-file fingerprints."""
    for p in {*load_approvals(), *load_day_approvals()}:
        revoke(p, name)
    forget_no_file(name)
    with state_lock():
        settings = load_settings()
        if settings["popup_secrets"].pop(name, None) is not None:
            save_settings(settings)


def drop_vault_state(prefix: str) -> None:
    """A removed vault takes its approvals, no-file names and notification choices along: a later vault of the same id starts clean."""
    with state_lock():
        always = load_approvals()
        save_approvals({p: [n for n in names if not n.startswith(prefix)] for p, names in always.items()
                        if any(not n.startswith(prefix) for n in names)})
        day = load_day_approvals()
        save_approvals({p: {n: t for n, t in g.items() if not n.startswith(prefix)} for p, g in day.items()}, DAY_APPROVALS_FILE)
        nf = load_no_file()
        nf["names"] = [n for n in nf["names"] if not n.startswith(prefix)]
        nf["values"] = {k: v for k, v in nf["values"].items() if not str(v.get("name", "")).startswith(prefix)}
        save_no_file(nf)
        settings = load_settings()
        settings["popup_secrets"] = {k: v for k, v in settings["popup_secrets"].items() if not k.startswith(prefix)}
        save_settings(settings)


def forget_no_file(name: str) -> None:
    with state_lock():
        data = load_no_file()
        if name in data["names"] or any(v.get("name") == name for v in data["values"].values()):
            data["names"] = [n for n in data["names"] if n != name]
            data["values"] = {k: v for k, v in data["values"].items() if v.get("name") != name}
            save_no_file(data)


def rename_secret_state(old: str, new: str) -> None:
    """Approvals, no-file names and notification choices are keyed by entry name, so a rename carries them over."""
    if old == new:
        return
    with state_lock():
        drop_secret_state(new)
        always = load_approvals()
        for p, names in always.items():
            if old in names:
                always[p] = sorted((set(names) - {old}) | {new})
        save_approvals(always)
        day = load_day_approvals()
        for grants in day.values():
            if old in grants:
                grants[new] = grants.pop(old)
        save_approvals(day, DAY_APPROVALS_FILE)
        nf = load_no_file()
        if old in nf["names"]:
            nf["names"] = sorted((set(nf["names"]) - {old}) | {new})
        for v in nf["values"].values():
            if v.get("name") == old:
                v["name"] = new
        save_no_file(nf)
        settings = load_settings()
        if old in settings["popup_secrets"]:
            settings["popup_secrets"][new] = settings["popup_secrets"].pop(old)
            save_settings(settings)
        programs, changed = _load_state(PROGRAMS_FILE), False
        for k, v in list(programs.items()):
            scope = v.get("scope") if isinstance(v, dict) else None
            command, _, secret = (scope or "").partition(" ")
            if secret == old and k.endswith(" " + scope):
                v["scope"] = program_scope(command, new)
                programs[k[:-len(scope)] + v["scope"]] = programs.pop(k)
                changed = True
        if changed:
            _save_state(PROGRAMS_FILE, programs)


def has_always(project: str, name: str) -> bool:
    return name in load_approvals().get(project, [])


def approval(project: str, name: str) -> str | None:
    """Label of the active grant shown by list, or None."""
    if name in load_approvals().get(project, []):
        return tr("always")
    expiry = load_day_approvals().get(project, {}).get(name)
    return tr("24 hours, until {when}", when=f"{datetime.fromtimestamp(expiry):%d.%m %H:%M}") if expiry else None


def load_settings() -> dict:
    """Read mode (get) and write mode (set): a global default plus per-project overrides; popup filter for the tray."""
    data = _load_state(SETTINGS_FILE)
    out = {}
    for key in ("", "write_"):
        mode = data.get(f"{key}default_mode")
        out[f"{key}default_mode"] = mode if mode in MODES else "prompt"
        out[f"{key}projects"] = {k: v for k, v in (data.get(f"{key}projects") or {}).items() if v in MODES}
    out["popup"] = "selected" if data.get("popup") == "selected" else "all"
    out["popup_secrets"] = {k: v for k, v in (data.get("popup_secrets") or {}).items() if isinstance(v, bool)}
    hours = data.get("cache_hours")
    out["cache_hours"] = hours if isinstance(hours, (int, float)) and not isinstance(hours, bool) and 0 <= hours <= 24 else 0
    return out


def set_cache_hours(hours: float) -> None:
    with state_lock():
        data = load_settings()
        data["cache_hours"] = hours
        save_settings(data)


def save_settings(data: dict) -> None:
    save_approvals(data, SETTINGS_FILE)


def set_mode(mode: str | None, project: str | None, write: bool = False) -> dict:
    """project None sets the global default; mode None drops the project override."""
    key = "write_" if write else ""
    with state_lock():
        data = load_settings()
        if project is None:
            data[f"{key}default_mode"] = mode or "prompt"
        elif mode is None:
            data[f"{key}projects"].pop(project, None)
        else:
            data[f"{key}projects"][project] = mode
        save_settings(data)
    return data


def project_mode(project: str, write: bool = False) -> str:
    key = "write_" if write else ""
    data = load_settings()
    return data[f"{key}projects"].get(project, data[f"{key}default_mode"])


def popup_wanted(settings: dict, name: str) -> bool:
    own = settings["popup_secrets"].get(name)
    return own if own is not None else settings["popup"] == "all"


def set_popup(name: str | None, on: bool | None, default: str | None = None) -> None:
    """Tray only: there is deliberately no CLI for this, so an agent cannot silence its own notifications."""
    with state_lock():
        data = load_settings()
        if default:
            data["popup"] = default
            data["popup_secrets"] = {k: v for k, v in data["popup_secrets"].items() if v != (default == "all")}
        if name is not None:
            if on is None or on == (data["popup"] == "all"):
                data["popup_secrets"].pop(name, None)
            else:
                data["popup_secrets"][name] = on
        save_settings(data)


def tray_running() -> bool:
    try:
        h = ctypes.windll.kernel32.OpenMutexW(0x00100000, False, TRAY_MUTEX)
    except (AttributeError, OSError):
        return False
    if h:
        ctypes.windll.kernel32.CloseHandle(h)
    return bool(h)


def start_tray() -> None:
    """The tray icon shows the notification; every std handle goes to DEVNULL so $(secret-broker get) does not wait for it."""
    if tray_running():
        return
    exe = Path(sys.executable)
    exe = exe.with_name("pythonw.exe") if exe.with_name("pythonw.exe").exists() else exe
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    # The agent's environment (tokens, PYTHONPATH) must not leak into a long-lived process.
    keep = ("SYSTEMROOT", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH", "USERNAME", "TEMP", "TMP",
            "SECRET_BROKER_KDBX", "SECRET_BROKER_STATE", "SECRET_BROKER_KEYFILE", "SECRET_BROKER_BACKUP_TASK", "SECRET_BROKER_LANG")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    try:
        subprocess.Popen([str(exe), "-E", "-s", str(Path(__file__).resolve()), "tray"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True, creationflags=flags, cwd=str(HOME), env=env)
    except OSError:
        pass


def ensure_tray(wait_s: float = 3.0) -> bool:
    start_tray()
    deadline = time.time() + wait_s
    while not tray_running():
        if time.time() > deadline:
            return False
        time.sleep(0.1)
    return True


def audit(**event) -> None:
    event["ts"] = datetime.now().isoformat(timespec="seconds")
    attempt = ATTEMPT
    if attempt is not None and attempt.thread == threading.get_ident():
        attempt.rows.append(event)
    else:
        _write_audit(event)


def _write_audit(event: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with AUDIT_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def fail(msg: str, code: int) -> int:
    print(msg, file=sys.stderr)
    return code


def refuse(msg: str, comment: str) -> int:
    return fail(msg + " " + tr("User comment: {comment}", comment=comment) if comment else msg, EXIT_DENIED)


def _age(since: float) -> str:
    n = max(0, int(time.time() - since))
    if n < 90:
        return tr("{n} s", n=n)
    if n < 90 * 60:
        return tr("{n} min", n=n // 60)
    if n < 48 * 3600:
        return tr("{n} h", n=n // 3600)
    return tr("{n} days", n=n // 86400)


def cmd_list(args) -> int:
    import vaults
    project = project_root(_cwd())
    reg = vaults.registry()
    rows, shown, copies = [], {}, {}
    try:
        ids = [vaults.DEFAULT] + vaults.bound(project)
    except Locked as e:
        return fail(str(e), EXIT_LOCKED)
    for vid in ids:
        try:
            store = vaults.store_for(vid, reg[vid])
            entries = store.load(project)
        except Locked as e:
            if vid == vaults.DEFAULT:
                return fail(str(e), EXIT_LOCKED)
            print(tr("Vault {vault} skipped: {error}", vault=vid, error=e), file=sys.stderr)
            continue
        if store.offline_at:
            copies[vid] = datetime.fromtimestamp(store.offline_at).isoformat(timespec="seconds")
            print(tr("NOTE: the server of vault {vault} is unreachable; its entries come from the local copy made {age} ago.",
                     vault=vid, age=_age(store.offline_at)), file=sys.stderr)
        shown[vid] = vaults.describe(reg[vid])
        for n, e in sorted(entries.items()):
            key = n if vid == vaults.DEFAULT else f"{vid}:{n}"
            grant = approval(project, key)
            rows.append({"name": key, "fields": entry_fields(e), "approved_for_project": grant is not None, "approval": grant,
                         "no_file": is_no_file(e)})
    # Names from vaults that were not read this time keep their no-file mark.
    kept = {n for n in load_no_file()["names"] if (vaults.split(n)[0] or vaults.DEFAULT) not in shown}
    remember_no_file(names=sorted({r["name"] for r in rows if r["no_file"]} | kept))
    if args.json:
        print(json.dumps({"project": project, "vaults": shown, **({"offline_copies": copies} if copies else {}), "secrets": rows},
                         ensure_ascii=False, indent=1))
    else:
        for r in rows:
            mark = (f"  [{r['approval']}]" if r["approval"] else "") + (f"  [{NO_FILE_TAG}]" if r["no_file"] else "")
            print(f"{r['name']}  ({', '.join(r['fields'])}){mark}")
    return 0


def cmd_get(args) -> int:
    import vaults
    import vault_cache
    project = project_root(_cwd())
    target = vaults.resolve(args.name)
    name = target.key
    hit, entry = (False, None) if VAULT_PROVIDER is not None or target.vault != vaults.DEFAULT else vault_cache.cached_entry(name)
    copy_at = None
    if not hit:
        try:
            store = target.store()
            entry = store.load(project).get(target.name)
            copy_at = store.offline_at
        except Locked as e:
            return fail(str(e), EXIT_LOCKED)
    if entry is None:
        return fail(tr("No secret '{name}'. Use: secret-broker list", name=name), EXIT_NOT_FOUND)
    value = entry_value(entry, args.field)
    if value is None:
        return fail(tr("Secret '{name}' has no field '{field}'. Available: {fields}", name=name, field=args.field, fields=', '.join(entry_fields(entry))), EXIT_NOT_FOUND)

    no_file = is_no_file(entry)
    if no_file:
        target_file = _stdout_file()
        if target_file and not disposable_path(target_file):
            audit(project=project, secret=name, field=args.field, decision="blocked-file", target=target_file)
            return fail(tr("'{name}' is tagged {tag}: it may not be redirected to a file ({target}). Keep it in a variable or pass it straight to a process.", name=name, tag=NO_FILE_TAG, target=target_file), EXIT_FORBIDDEN)

    # Notify mode covers the vaults the project uses; a secret from any other vault always opens a window.
    in_project = target.vault == vaults.DEFAULT or target.vault in vaults.bound(project, interactive=False)
    source = {"source": "offline-copy"} if copy_at else {}
    if approval(project, name):
        audit(project=project, secret=name, field=args.field, decision="remembered", **source)
    elif in_project and project_mode(project) == "notify" and ensure_tray():
        audit(project=project, secret=name, field=args.field, decision="notified", reason=args.reason or "", **source)
    elif allow_all_until() and ensure_tray():
        audit(project=project, secret=name, field=args.field, decision="allow-all", reason=args.reason or "", **source)
    else:
        choice, comment = dialog_approve(name, args.field, project, args.reason or "", no_file, _age(copy_at) if copy_at else "")
        audit(project=project, secret=name, field=args.field, decision=choice, reason=args.reason or "", comment=comment, **source)
        if choice == "deny":
            return refuse(tr("The user denied access to the secret."), comment)
        if choice == "always":
            grant_always(project, name)
        elif choice == "day":
            grant_day(project, name)
        elif choice == "all":
            set_allow_all(True)
    if copy_at:
        print(tr("NOTE: the server is unreachable; '{name}' comes from the local copy made {age} ago and may be out of date.",
                 name=name, age=_age(copy_at)), file=sys.stderr)
    if no_file:
        remember_no_file(value=(name, value))
        print(tr("NOTE: '{name}' is tagged {tag}. Keep it only in a variable/process; do not write it to .env, configs, scripts or other files (exception: a git-ignored file in a temporary worktree).", name=name, tag=NO_FILE_TAG), file=sys.stderr)
    sys.stdout.write(value)
    if _tty():
        sys.stdout.write("\n")
    return 0


def generate_password(length: int) -> str:
    alphabet = string.ascii_letters + string.digits + "-_.!@#%^*+="
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def cmd_set(args) -> int:
    import vaults
    target = vaults.resolve(args.name)
    parts = [p for p in target.name.split("/") if p]
    if not parts:
        return fail(tr("Give an entry name, e.g. Hosting/Database."), EXIT_NOT_FOUND)
    if args.field.lower() == "title":
        return fail(tr("Field 'title' is the entry name; rename the entry in the Secrets window."), EXIT_NOT_FOUND)

    # pykeepass builds an XPath from the field name without escaping it.
    for key in [args.field, *[kv.partition("=")[0] for kv in args.attr or []]]:
        if not valid_field_name(key):
            return fail(tr("The field name {key} has characters that are not allowed.", key=repr(key)), EXIT_NOT_FOUND)

    changes = []
    if args.generate:
        changes.append({"field": args.field, "value": generate_password(args.generate), "sensitive": True})
    elif args.stdin:
        value = (REMOTE["stdin"] if REMOTE is not None else sys.stdin.buffer.read()).decode("utf-8")
        if "\n" not in value.rstrip("\r\n"):
            value = value.rstrip("\r\n")
        if not value:
            return fail(tr("Empty value on stdin."), EXIT_NOT_FOUND)
        changes.append({"field": args.field, "value": value, "sensitive": True})
    if args.username is not None:
        changes.append({"field": "username", "value": args.username, "sensitive": False})
    if args.url is not None:
        changes.append({"field": "url", "value": args.url, "sensitive": False})
    for kv in args.attr or []:
        key, sep, val = kv.partition("=")
        if not sep or not key:
            return fail(tr("--attr needs KEY=VALUE, got '{kv}'.", kv=kv), EXIT_NOT_FOUND)
        if key.lower() in {"password", "title", args.field.lower()}:
            return fail(tr("--attr {key} would store a secret in plain text; use --stdin or --generate.", key=key), EXIT_NOT_FOUND)
        changes.append({"field": key, "value": val, "sensitive": False})
    if not changes and not args.no_file:
        return fail(tr("Nothing to save: use --stdin, --generate, --username, --url, --attr or --no-file."), EXIT_NOT_FOUND)
    if args.generate and args.no_file:
        target = _stdout_file()
        if target and not disposable_path(target):
            return fail(tr("set --generate --no-file may not write to a file ({target}). Keep the value in a variable.", target=target), EXIT_FORBIDDEN)

    project = project_root(_cwd())
    try:
        with file_lock(vaults.lock_name(target.vault), DIALOG_TIMEOUT_S + 30):
            return _set_locked(args, target, project, changes)
    except Locked as e:
        return fail(str(e), EXIT_LOCKED)


def _set_locked(args, target, project, changes) -> int:
    name = target.key
    store = target.store()
    entry = store.load(project, for_write=True).get(target.name)
    locked = entry is not None and is_no_file(entry)
    for ch in changes:
        old = entry_value(entry, ch["field"]) if entry is not None else None
        ch["state"] = "same" if old == ch["value"] else ("overwrite" if old else "new")
    changes = [ch for ch in changes if ch["state"] != "same"]
    if not changes and (locked or not args.no_file):
        print(tr("No change: the entry already has these values."), file=sys.stderr)
        return 0

    fields = [f"{c['field']}:{c['state']}" for c in changes]
    import vaults
    in_project = target.vault == vaults.DEFAULT or target.vault in vaults.bound(project, interactive=False)
    if in_project and project_mode(project, write=True) == "notify" and ensure_tray():
        ok, comment, opts = True, "", {"no_file": bool(args.no_file), "always": False}
        audit(project=project, action="set", secret=name, fields=fields, decision="notified", reason=args.reason, **opts)
    else:
        ok, comment, opts = dialog_store(name, changes, project, args.reason, entry is None, locked, args.no_file,
                                         not has_always(project, name))
        audit(project=project, action="set", secret=name, fields=fields,
              decision="ok" if ok else "deny", reason=args.reason, comment=comment, **opts)
    if not ok:
        return refuse(tr("The user refused the save."), comment)
    tag = opts["no_file"] and not locked
    if not changes and not tag:
        print(tr("No change: no-file was not ticked."), file=sys.stderr)
        return 0
    if entry is None:
        # Grants left behind by an earlier entry of this name must not pass to a new secret.
        drop_secret_state(name)
    store.write(target.name, [(ch["field"], ch["value"], ch["sensitive"]) for ch in changes], tag)
    if opts["always"]:
        grant_always(project, name)
    if opts["no_file"]:
        secret = next((c["value"] for c in changes if c["sensitive"]), None) or (entry_value(entry, args.field) if entry else None)
        remember_no_file(names=sorted(set(load_no_file()["names"]) | {name}), value=(name, secret) if secret else None)
    extras = ([NO_FILE_TAG] if opts["no_file"] else []) + ([tr("always in this project")] if opts["always"] else [])
    print(tr("Saved {name}: {fields}", name=name, fields=', '.join(c['field'] for c in changes) or 'tags')
          + (f" [{', '.join(extras)}]" if extras else "") + ".", file=sys.stderr)
    if args.generate:
        sys.stdout.write(changes[0]["value"])
        if _tty():
            sys.stdout.write("\n")
    return 0


def cmd_ask(args) -> int:
    import vaults
    target = vaults.resolve(args.name)
    parts = [p for p in target.name.split("/") if p]
    if not parts:
        return fail(tr("Give an entry name, e.g. Hosting/Database."), EXIT_NOT_FOUND)
    fields = list(dict.fromkeys(args.field or ["password"]))
    for f in fields:
        if f.lower() in ("title", "username", "url"):
            return fail(tr("--field {f} cannot hold the secret value; username and URL are separate fields in the window.", f=f), EXIT_NOT_FOUND)
    if args.print and len(fields) > 1:
        return fail(tr("ask --print works with a single --field only."), EXIT_NOT_FOUND)
    attrs = []
    for kv in args.attr or []:
        key, sep, val = kv.partition("=")
        if not sep or not key:
            return fail(tr("--attr needs KEY=VALUE, got '{kv}'.", kv=kv), EXIT_NOT_FOUND)
        if key.lower() in {"password", "title"} | {f.lower() for f in fields}:
            return fail(tr("--attr {key} would store a secret in plain text; use --stdin or --generate.", key=key), EXIT_NOT_FOUND)
        attrs.append((key, val))
    if args.print:
        target = _stdout_file()
        if target and not disposable_path(target):
            return fail(tr("ask --print may not write to a file ({target}). Keep the value in a variable.", target=target), EXIT_FORBIDDEN)

    project = project_root(_cwd())
    try:
        with file_lock(vaults.lock_name(target.vault), DIALOG_TIMEOUT_S + 30):
            return _ask_locked(args, target, project, fields, attrs)
    except Locked as e:
        return fail(str(e), EXIT_LOCKED)


def _ask_locked(args, target, project, fields, attrs) -> int:
    name = target.key
    for key in [*fields, *[k for k, _v in attrs]]:
        if not valid_field_name(key):
            return fail(tr("The field name {key} has characters that are not allowed.", key=repr(key)), EXIT_NOT_FOUND)
    store = target.store()
    entry = store.load(project, for_write=True).get(target.name)
    locked = entry is not None and is_no_file(entry)
    res, comment = dialog_ask(name, fields, project, args.reason, args.username if args.username is not None else (entry and entry.username) or "",
                     args.url if args.url is not None else (entry and entry.url) or "", attrs, entry is not None,
                     [f for f in fields if entry is not None and entry_value(entry, f)], locked, args.no_file, args.print,
                     not has_always(project, name))
    audit(project=project, action="ask", secret=name, field=",".join(fields), decision="ok" if res else "cancel", reason=args.reason,
          print=args.print, comment=comment, **({"no_file": res["no_file"], "always": res["always"]} if res else {}))
    if not res:
        return refuse(tr("The user cancelled entering the secret."), comment)

    if entry is None:
        drop_secret_state(name)
    values = [(f, val, True) for f, val in res["values"].items()]
    for field, val in (("username", res["username"]), ("url", res["url"])):
        if val or (entry is not None and entry_value(entry, field)):
            values.append((field, val, False))
    values += [(key, val, False) for key, val in attrs]
    store.write(target.name, values, bool(res["no_file"] and not locked))
    if res["always"]:
        grant_always(project, name)
    get_hint = " ".join(f'secret-broker get "{name}"' + (f" --field {f}" if f != "password" else "") for f in fields[:1])
    flags = ", ".join(fields + ([NO_FILE_TAG] if res["no_file"] else []) + ([tr("always in this project")] if res["always"] else []))
    print((tr("Saved {name} ({flags}). The value is not shown; fetch it with: {hint}", name=name, flags=flags, hint=get_hint)
           if len(fields) == 1 else tr("Saved {name} ({flags}). Values are not shown; fetch each field separately, e.g.: {hint}", name=name, flags=flags, hint=get_hint)),
          file=sys.stderr)
    if res["no_file"]:
        remember_no_file(names=sorted(set(load_no_file()["names"]) | {name}), value=(name, res["values"][fields[0]]) if args.print else None)
    if args.print:
        sys.stdout.write(res["values"][fields[0]])
        if _tty():
            sys.stdout.write("\n")
    return 0


def cmd_init(_args) -> int:
    from pykeepass import create_database

    if KDBX_PATH.exists():
        print(tr("The vault already exists: {path}", path=KDBX_PATH))
        return 0
    res = dialog_new_vault(str(KDBX_PATH))
    if res["password"] is None:
        return fail(tr("Vault creation cancelled."), EXIT_DENIED)
    KDBX_PATH.parent.mkdir(parents=True, exist_ok=True)
    kp = create_database(str(KDBX_PATH), password=res["password"], keyfile=KEYFILE)
    if res["remember"]:
        _kr_set(str(KDBX_PATH), res["password"])
        _kr_set(f"{KDBX_PATH}#transformed_key", base64.b64encode(kp.transformed_key).decode())
    audit(action="init", vault=str(KDBX_PATH))
    print(tr("Created vault: {path}", path=KDBX_PATH))
    return 0


def cmd_approvals(args) -> int:
    data = load_approvals()
    day = load_day_approvals()
    if args.revoke:
        project = project_root(args.project or _cwd())
        revoke(project, args.revoke)
        audit(project=project, secret=args.revoke, action="revoke", decision="revoked")
        data, day = load_approvals(), load_day_approvals()
    day_view = {p: {n: datetime.fromtimestamp(t).isoformat(timespec="minutes") for n, t in g.items()} for p, g in day.items()}
    print(json.dumps({"always": data, "day": day_view}, indent=2, ensure_ascii=False))
    return 0


def cmd_mode(args) -> int:
    if args.mode:
        project = None if args.globally else project_root(args.project or _cwd())
        new = None if args.mode == "default" else args.mode
        before = load_settings()
        key = "write_" if args.write else ""
        if project is None:
            loosens = new == "notify" and before[f"{key}default_mode"] != "notify"
        else:
            after = new or before[f"{key}default_mode"]
            loosens = after == "notify" and project_mode(project, args.write) != "notify"
        if loosens and not dialog_mode(tr("all projects") if project is None else project, project, args.write):
            audit(project=project or "*", action="mode", mode=args.mode, write=args.write, decision="deny")
            return fail(tr("Notify-only mode was not turned on."), EXIT_DENIED)
        set_mode(new, project, args.write)
        audit(project=project or "*", action="mode", mode=args.mode, write=args.write, decision="ok")
        if loosens:
            ensure_tray()
    data = load_settings()
    here = project_root(args.project or _cwd())
    print(json.dumps({**data, "current_project": here, "current_mode": project_mode(here),
                      "current_write_mode": project_mode(here, True)}, indent=2, ensure_ascii=False))
    return 0


def cmd_cache(args) -> int:
    """Turning the cache on or lengthening it is a tray click only: an agent must not widen it by itself."""
    import vault_cache
    if args.action in ("off", "clear"):
        if args.action == "off":
            set_cache_hours(0)
        vault_cache.request({"op": "clear"})
        audit(project="*", action="cache", mode=args.action, decision="ok")
    status = vault_cache.request({"op": "status"}) or {"ok": False, "hours": load_settings()["cache_hours"], "loaded": False,
                                                      "tray": "not running"}
    print(json.dumps(status, indent=2, ensure_ascii=False))
    return 0


def cmd_open(_args) -> int:
    """Asks the tray to show the Secrets window; values stay on screen, nothing reaches stdout."""
    import vault_cache
    if not ensure_tray():
        return fail(tr("The tray did not start."), EXIT_LOCKED)
    deadline = time.time() + 5
    while time.time() < deadline:
        if (vault_cache.request({"op": "show"}) or {}).get("ok"):
            return 0
        time.sleep(0.2)
    return fail(tr("The tray did not answer."), EXIT_LOCKED)


def cmd_tray(_args) -> int:
    import tray
    return tray.main()


def cmd_forget(args) -> int:
    users = (str(KDBX_PATH), f"{KDBX_PATH}#transformed_key", hello_user())
    if all(_kr_get(u) is None for u in users):
        print(tr("Nothing is remembered."))
        return 0
    project = project_root(_cwd())
    ok, comment = dialog_forget(str(KDBX_PATH), project, args.reason)
    audit(project=project, action="forget", decision="ok" if ok else "deny", reason=args.reason, comment=comment)
    if not ok:
        return refuse(tr("The user cancelled removing the password."), comment)
    for u in users:
        _kr_del(u)
    print(tr("Removed the remembered password and key from Credential Manager."))
    return 0


def cmd_delete(args) -> int:
    """Always asks in a window: neither notify mode nor a standing approval covers destroying an entry."""
    import vaults
    target = vaults.resolve(args.name)
    name = target.key
    project = project_root(_cwd())
    try:
        with file_lock(vaults.lock_name(target.vault), DIALOG_TIMEOUT_S + 30):
            store = target.store()
            entry = store.load(project, for_write=True).get(target.name)
            if entry is None:
                return fail(tr("No secret '{name}'. Use: secret-broker list", name=name), EXIT_NOT_FOUND)
            ok, comment = dialog_delete(name, entry_fields(entry), project, args.reason)
            audit(project=project, action="delete", secret=name, decision="ok" if ok else "deny", reason=args.reason, comment=comment)
            if not ok:
                return refuse(tr("The user refused the deletion."), comment)
            store.trash(target.name)
    except Locked as e:
        return fail(str(e), EXIT_LOCKED)
    drop_secret_state(name)
    print(tr("Moved {name} to the Recycle Bin.", name=name), file=sys.stderr)
    return 0


def cmd_vault(args) -> int:
    """Adding a vault or binding one to a project widens access, so it opens a window; removing and unbinding do not."""
    import vaults
    project = project_root(args.project or _cwd())
    reg = vaults.registry()
    if args.action == "add":
        if not args.id or not vaults.ID_RE.match(args.id) or args.id == vaults.DEFAULT:
            return fail(tr("A vault id has 1-32 lowercase letters, digits, - or _, and is not 'default'."), EXIT_NOT_FOUND)
        if args.id in reg:
            return fail(tr("Vault {vault} already exists; remove it first.", vault=args.id), EXIT_NOT_FOUND)
        spec = _vault_spec(args)
        if not vaults._valid_spec(spec):
            return fail(tr("Give --kdbx PATH, or --server https://... --email --org --collection."), EXIT_NOT_FOUND)
        try:
            clash = sorted(n for n in vaults.store_for(vaults.DEFAULT, reg[vaults.DEFAULT]).load(project)
                           if n.startswith(args.id + ":"))
        except Locked as e:
            return fail(str(e), EXIT_LOCKED)
        if clash:
            return fail(tr("The default vault has entries named {names}; with a vault {vault} they could not be told apart. "
                           "Rename them or pick another id.", names=", ".join(clash[:5]), vault=args.id), EXIT_NOT_FOUND)
        if not dialog_vault("add", args.id, vaults.describe(spec), None):
            audit(action="vault-add", vault=args.id, decision="deny")
            return fail(tr("The vault was not added."), EXIT_DENIED)
        reg[args.id] = spec
        vaults.save_registry(reg)
        audit(action="vault-add", vault=args.id, decision="ok", where=vaults.describe(spec))
    elif args.action == "move":
        refused = _move_vault(args, reg, project)
        if refused is not None:
            return refused
    elif args.action == "remove":
        if args.id not in reg or args.id == vaults.DEFAULT:
            return fail(tr("No vault {vault}.", vault=args.id), EXIT_NOT_FOUND)
        gone = reg.pop(args.id)
        vaults.save_registry(reg)
        if gone["type"] == "bitwarden":
            vaults.drop_copy(gone)
        drop_vault_state(args.id + ":")
        with state_lock():
            data = vaults.bindings()
            for b in data.values():
                b["vaults"] = [v for v in b["vaults"] if v != args.id]
            vaults._save_bindings(data)
        audit(action="vault-remove", vault=args.id, decision="ok")
    elif args.action == "bind":
        if args.id not in reg or args.id == vaults.DEFAULT:
            return fail(tr("No vault {vault}.", vault=args.id), EXIT_NOT_FOUND)
        where = vaults.ALL_PROJECTS if args.all_projects else project
        already = vaults.bindings().get(where, {"vaults": []})["vaults"] if args.all_projects else vaults.bound(project, interactive=False)
        if args.id not in already:
            ok = dialog_vault("bind", args.id, vaults.describe(reg[args.id]), tr("every project") if args.all_projects else project)
            audit(project=where, action="vault-bind", vault=args.id, decision="ok" if ok else "deny")
            if not ok:
                return fail(tr("The vault was not bound to the project."), EXIT_DENIED)
            vaults.bind(where, args.id)
    elif args.action == "unbind":
        where = vaults.ALL_PROJECTS if args.all_projects else project
        vaults.bind(where, args.id, on=False)
        audit(project=where, action="vault-unbind", vault=args.id, decision="ok")
    elif args.action == "access":
        server = (args.server or "").rstrip("/")
        ids = sorted(k for k, v in reg.items() if v["type"] == "bitwarden" and v["server"] == server)
        if not ids:
            return fail(tr("No Bitwarden vault on {server}.", server=server or "?"), EXIT_NOT_FOUND)
        name = args.access or None
        if name and (":" in name.split("/")[0] or name not in vaults.store_for(vaults.DEFAULT, reg[vaults.DEFAULT]).load(project)):
            return fail(tr("Give the name of an entry in the default vault (client id as username, secret as password)."),
                        EXIT_NOT_FOUND)
        if name:
            detail = tr("The broker will send the client id and secret of {name} as Cloudflare Access headers with every "
                        "request to {server} (vaults: {ids}).", name=name, server=server, ids=", ".join(ids))
            if not dialog_vault("access", ", ".join(ids), server, None, detail):
                audit(action="vault-access", server=server, decision="deny")
                return fail(tr("Nothing was changed."), EXIT_DENIED)
        for k in ids:
            reg[k].pop("access", None)
            if name:
                reg[k]["access"] = name
        vaults.save_registry(reg)
        for key in [k for k in vaults._SESSIONS if k[0] == server]:
            vaults._SESSIONS.pop(key, None)
        audit(action="vault-access", server=server, entry=name or "", decision="ok")
    elif args.action == "logout":
        if args.id not in reg or reg[args.id]["type"] != "bitwarden":
            return fail(tr("No Bitwarden vault {vault}.", vault=args.id), EXIT_NOT_FOUND)
        vaults.forget_account(reg[args.id])
        audit(action="vault-logout", vault=args.id, decision="ok")
    reg = vaults.registry()
    here = vaults.bound(project, interactive=False)
    everywhere = vaults.bindings().get(vaults.ALL_PROJECTS, {"vaults": []})["vaults"]
    out = {"project": project, "vaults": {k: {**v, "where": vaults.describe(v), "in_project": k == vaults.DEFAULT or k in here,
                                              "all_projects": k == vaults.DEFAULT or k in everywhere,
                                              **({"offline_copy": vaults.copy_status(v, project)} if v["type"] == "bitwarden" else {})}
                                          for k, v in reg.items()}}
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def _vault_spec(args) -> dict:
    if args.kdbx:
        here = Path(_cwd())
        spec = {"type": "kdbx", "path": str((here / Path(args.kdbx).expanduser()).resolve()),
                "keyfile": str((here / Path(args.keyfile).expanduser()).resolve()) if args.keyfile else None}
    else:
        spec = {"type": "bitwarden", "server": (args.server or "").rstrip("/"), "email": args.email or "",
                "organization": args.org or "", "collection": args.collection or ""}
        if args.access:
            spec["access"] = args.access
    spec["label"] = args.label or args.id
    return spec


def _copy_entries(src, dst, entries: dict, project: str) -> list[str]:
    """Writes every entry and reads it back; returns the names whose fields, history or no-file mark did not arrive intact."""
    versions = {n: src.versions(n, e) if dst.keeps_history else [] for n, e in entries.items()}
    for n, e in sorted(entries.items()):
        dst.write(n, _all_values(e), is_no_file(e), versions[n])
    after = dst.load(project, for_write=True)
    values = lambda e: {f: v for f, v, _s in _all_values(e)}
    return [n for n, e in entries.items() if n not in after or values(after[n]) != values(e)
            or is_no_file(after[n]) != is_no_file(e)
            or [values(h) for h in getattr(after[n], "history", [])] != [{f: v for f, v, _s in vs} for _t, vs in versions[n]]]


def _move_vault(args, reg: dict, project: str) -> int | None:
    """Copies a vault to a new place and repoints its id there; names and approvals stay as they are."""
    import vaults
    if args.id not in reg or args.id == vaults.DEFAULT:
        return fail(tr("No vault {vault}.", vault=args.id), EXIT_NOT_FOUND)
    old = reg[args.id]
    spec = _vault_spec(args)
    spec["label"] = args.label or old.get("label") or args.id
    if spec["type"] == "bitwarden" and "access" not in spec and old.get("server") == spec["server"] and old.get("access"):
        spec["access"] = old["access"]
    if not vaults._valid_spec(spec):
        return fail(tr("Give --kdbx PATH, or --server https://... --email --org --collection."), EXIT_NOT_FOUND)
    if vaults.describe(spec) == vaults.describe(old):
        return fail(tr("The vault is already there."), EXIT_NOT_FOUND)
    try:
        with file_lock(vaults.lock_name(args.id), DIALOG_TIMEOUT_S + 30):
            src, dst = vaults.store_for(args.id, old), vaults.store_for(args.id, spec)
            entries = src.load(project)
            if src.offline_at:
                return fail(tr("The Bitwarden server is unreachable; the local copy is read-only."), EXIT_LOCKED)
            detail = tr("{count} entries move from {source} to this place, {what}. Entry names and approvals stay the "
                        "same; the old copy is left untouched.",
                        count=len(entries), source=vaults.describe(old), what=_what_moves(spec))
            if not dialog_vault("move", args.id, vaults.describe(spec), project, detail):
                audit(action="vault-move", vault=args.id, decision="deny")
                return fail(tr("The vault was not moved."), EXIT_DENIED)
            if spec["type"] == "kdbx" and not Path(spec["path"]).exists():
                from pykeepass import create_database
                res = dialog_new_vault(spec["path"])
                if res["password"] is None:
                    return fail(tr("Vault creation cancelled."), EXIT_DENIED)
                Path(spec["path"]).parent.mkdir(parents=True, exist_ok=True)
                kp = create_database(spec["path"], password=res["password"], keyfile=spec.get("keyfile"))
                if res["remember"]:
                    _kr_set(spec["path"], res["password"])
                    _kr_set(f"{spec['path']}#transformed_key", base64.b64encode(kp.transformed_key).decode())
            existing = dst.load(project, for_write=True, create_collection=True)
            differ = sorted(n for n in set(entries) & set(existing)
                            if {f: v for f, v, _s in _all_values(existing[n])} != {f: v for f, v, _s in _all_values(entries[n])})
            if differ:
                return fail(tr("The new place already holds different entries named {names}; nothing was moved.",
                               names=", ".join(differ[:5])), EXIT_NOT_FOUND)
            bad = _copy_entries(src, dst, {n: e for n, e in entries.items() if n not in existing}, project)
            if bad:
                audit(action="vault-move", vault=args.id, decision="failed", mismatched=len(bad))
                return fail(tr("Some entries did not arrive intact ({names}); the vault still points to the old place.",
                               names=", ".join(sorted(bad)[:5])), EXIT_NOT_FOUND)
            with state_lock():
                reg = vaults.registry()
                reg[args.id] = spec
                vaults.save_registry(reg)
            if old["type"] == "bitwarden":
                vaults.drop_copy(old)
            audit(action="vault-move", vault=args.id, decision="ok", where=vaults.describe(spec), source=vaults.describe(old),
                  copied=len(entries))
    except Locked as e:
        return fail(str(e), EXIT_LOCKED)
    print(tr("Moved {vault}: {count} entries. The old copy is still at {source}; delete it when you no longer need it.",
             vault=args.id, count=len(entries), source=vaults.describe(old)), file=sys.stderr)
    return None


def _what_moves(dst_spec: dict) -> str:
    if dst_spec["type"] == "kdbx":
        return tr("with their history of earlier values")
    return tr("with their current values only (not their history)")


def _all_values(entry) -> list[tuple[str, str, bool]]:
    out = [(f, getattr(entry, attr), f == "password") for f, attr in STANDARD_FIELDS.items() if getattr(entry, attr)]
    for k, v in (entry.custom_properties or {}).items():
        try:
            sensitive = bool(entry.is_custom_property_protected(k))
        except AttributeError:
            sensitive = True
        out.append((k, v if v is not None else "", sensitive))
    return out


def cmd_migrate(args) -> int:
    """Copies entries between vaults (the originals stay) and moves their approvals to the new names."""
    import vaults
    reg = vaults.registry()
    src_id, dst_id = args.source, args.to
    if src_id not in reg or dst_id not in reg or src_id == dst_id:
        return fail(tr("Give two different registered vaults."), EXIT_NOT_FOUND)
    prefix = "/".join(p for p in (args.prefix or "").split("/") if p)
    project = project_root(_cwd())
    try:
        with file_lock(vaults.lock_name(src_id), DIALOG_TIMEOUT_S + 30), file_lock(vaults.lock_name(dst_id), DIALOG_TIMEOUT_S + 30):
            src, dst = vaults.store_for(src_id, reg[src_id]), vaults.store_for(dst_id, reg[dst_id])
            entries = {n: e for n, e in src.load(project, for_write=args.move).items()
                       if not prefix or n == prefix or n.startswith(prefix + "/")}
            if src.offline_at:
                return fail(tr("The Bitwarden server is unreachable; the local copy is read-only."), EXIT_LOCKED)
            # Attachments are not copied, so such entries stay where they are rather than lose their files.
            with_files = sorted(n for n, e in entries.items() if getattr(e, "attachments", None))
            entries = {n: e for n, e in entries.items() if n not in with_files}
            existing = dst.load(project, for_write=True)
            todo = {n: e for n, e in entries.items() if n not in existing}
            skipped = sorted(set(entries) - set(todo))
            same = lambda a, b: ({f: v for f, v, _s in _all_values(a)} == {f: v for f, v, _s in _all_values(b)}
                                 and is_no_file(a) == is_no_file(b))
            already = [n for n in skipped if same(entries[n], existing[n])]
            key = lambda vid, n: n if vid == vaults.DEFAULT else f"{vid}:{n}"
            report = {"from": src_id, "to": dst_id, "prefix": prefix, "move": args.move, "copy": sorted(todo),
                      "skipped_existing": skipped, "skipped_attachments": with_files}
            if args.dry_run or not (todo or (args.move and already)):
                print(json.dumps(report, indent=2, ensure_ascii=False))
                return 0
            if args.move:
                detail = tr("{count} entries from {source} ({prefix}) move here, {what}. Each original goes to the "
                            "source's recycle bin once its copy is verified, and its approvals move to the new name "
                            "({vault}:Group/Title).",
                            count=len(todo) + len(already), source=src_id, prefix=prefix or tr("all"), vault=dst_id,
                            what=_what_moves(reg[dst_id]))
            else:
                detail = tr("{count} entries from {source} ({prefix}) will be copied, {what}. The originals stay where "
                            "they are; approvals move to the new names.",
                            count=len(todo), source=src_id, prefix=prefix or tr("all"), what=_what_moves(reg[dst_id]))
            if not dialog_vault("migrate", dst_id, vaults.describe(reg[dst_id]), project, detail):
                audit(action="migrate", vault=dst_id, source=src_id, prefix=prefix, decision="deny")
                return fail(tr("Nothing was copied."), EXIT_DENIED)
            bad = _copy_entries(src, dst, todo, project) if todo else []
            done = [n for n in todo if n not in bad] + (already if args.move else [])
            if args.move and done:
                src.trash_many(done) if hasattr(src, "trash_many") else [src.trash(n) for n in done]
            for n in done:
                rename_secret_state(key(src_id, n), key(dst_id, n))
            report.update(copied=len(todo) - len(bad), mismatched=sorted(bad))
            if args.move:
                report["moved"] = len(done)
            audit(action="migrate", vault=dst_id, source=src_id, prefix=prefix, decision="ok", copied=len(todo) - len(bad),
                  mismatched=len(bad), moved=len(done) if args.move else 0)
    except Locked as e:
        return fail(str(e), EXIT_LOCKED)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return EXIT_NOT_FOUND if report["mismatched"] else 0


WRITE_TO_FILE = re.compile(
    r"(?<![2>])>>?(?!\s*(?:&|/dev/null\b|\$null\b|nul\b))|\btee\b|Out-File|Set-Content|Add-Content|-OutFile\b|\bsed\s+-i"
    r"|\[IO\.File\]::Write|New-Item\b.*-Value|\bsetx\b|SetEnvironmentVariable", re.I)


def _contains_value(text: str, data: dict) -> str | None:
    if not data["values"] or not text:
        return None
    key = _hmac_key()
    variants = {text, text.replace("\r\n", "\n")}
    for length in {v["len"] for v in data["values"].values()}:
        for t in variants:
            for i in range(len(t) - length + 1):
                hit = data["values"].get(_digest(key, t[i:i + length]))
                if hit:
                    return hit["name"]
    return None


def cmd_guard_hook(_args) -> int:
    """Claude Code PreToolUse hook: exit 2 blocks the tool call and shows stderr to the agent."""
    try:
        event = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return 0
    data = load_no_file()
    if not data["names"]:
        return 0
    tool, inp = event.get("tool_name", ""), event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()
    rule = tr("Secrets tagged {tag} are not written to files (.env, configs, scripts); keep them in a variable or pass them straight to a process. Exception: a git-ignored file in a temporary worktree.", tag=NO_FILE_TAG)

    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        path = inp.get("file_path") or inp.get("notebook_path") or ""
        if path and disposable_path(path if os.path.isabs(path) else os.path.join(cwd, path)):
            return 0
        text = "\n".join([inp.get("content") or "", inp.get("new_string") or "", inp.get("new_source") or ""]
                         + [e.get("new_string") or "" for e in inp.get("edits") or []])
        name = _contains_value(text, data)
        if name:
            print(tr("Blocked: the write to {path} contains the value of '{name}'. {rule}", path=path, name=name, rule=rule), file=sys.stderr)
            return 2
        return 0

    if tool in ("Bash", "PowerShell") or tool.endswith("execute_command"):
        cmd = inp.get("command") or ""
        if not WRITE_TO_FILE.search(cmd):
            return 0
        name = _contains_value(cmd, data) or next((n for n in data["names"] if "secret-broker" in cmd and n in cmd), None)
        if name:
            print(tr("Blocked: the command writes to a file and touches '{name}'. {rule} Split fetching the secret and writing files into separate commands.", name=name, rule=rule), file=sys.stderr)
            return 2
    return 0


def _drop_own_console() -> None:
    """A caller without a console (a GUI agent, a scheduled task) makes Windows open an empty black one for python.exe.
    With Windows Terminal as the default terminal, hiding that window does nothing; detaching closes it."""
    k = ctypes.windll.kernel32
    if not k.GetConsoleWindow():
        return
    pids = (wintypes.DWORD * 8)()
    n = k.GetConsoleProcessList(pids, 8)
    # uv's venv python.exe is a launcher, so a console made just for us may also hold our parent.
    if not (0 < n <= 2 and set(pids[:n]) <= {os.getpid(), os.getppid()}):
        return
    on_console = [name for name in ("stdout", "stderr") if getattr(sys, name) is not None and getattr(sys, name).isatty()]
    k.FreeConsole()
    for name in on_console:
        setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))


def _forward(argv: list[str], cmd: str, with_stdin: bool) -> int:
    """The tray holds the vault: it runs the command, shows the windows and sends back what to print."""
    import vault_cache
    if not ensure_tray(10):
        return fail(tr("The tray did not start."), EXIT_LOCKED)
    req = {"op": "run", "argv": argv, "cwd": os.getcwd(), "tty": sys.stdout.isatty(), "stdout_file": _stdout_file(),
           "stdin": base64.b64encode(sys.stdin.buffer.read()).decode() if with_stdin else ""}
    deadline = time.time() + 10
    while True:
        resp = vault_cache.request(req)
        if resp is not None or time.time() > deadline:
            break
        time.sleep(0.2)
    if not resp or not resp.get("ok"):
        return fail(tr("The tray did not answer."), EXIT_LOCKED)
    sys.stderr.write(resp.get("err", ""))
    sys.stdout.write(resp.get("out", ""))
    return int(resp.get("code", EXIT_LOCKED))


def _needs_tray(args) -> bool:
    """Bitwarden sessions live only in the tray, so a command that touches a Bitwarden vault runs there."""
    import vaults
    reg = vaults.registry()
    remote = {k for k, v in reg.items() if v["type"] == "bitwarden"}
    if not remote:
        return False
    if args.cmd in ("get", "set", "ask", "delete"):
        return vaults.resolve(args.name).remote
    if args.cmd == "list":
        project = project_root(_cwd())
        return bool(remote & ({*vaults.bound(project, interactive=False)} | {*vaults.requested(project)}))
    if args.cmd == "migrate":
        return bool(remote & {args.source, args.to})
    if args.cmd == "vault" and args.action == "move":
        return bool(args.server) or args.id in remote
    return args.cmd == "vault" and args.action == "logout"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secret-broker", description=tr("Vault: {path}", path=KDBX_PATH))
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_list = sub.add_parser("list", help=tr("secret and field names (no values)"))
    p_list.add_argument("--json", action="store_true")
    p_get = sub.add_parser("get", help=tr("a secret's value (after approval in a window)"))
    p_get.add_argument("name")
    p_get.add_argument("--field", default="password")
    p_get.add_argument("--reason", default="")
    p_set = sub.add_parser("set", help=tr("save/update an entry (after approval in a window)"))
    p_set.add_argument("name", help=tr("Group/Title; missing groups are created"))
    p_set.add_argument("--field", default="password", help=tr("field for the --stdin/--generate value (default password)"))
    src = p_set.add_mutually_exclusive_group()
    src.add_argument("--stdin", action="store_true", help=tr("value from stdin (may span lines)"))
    src.add_argument("--generate", type=int, nargs="?", const=32, metavar=tr("LEN"), help=tr("generate a password and print it to stdout"))
    p_set.add_argument("--username", help=tr("username (plain text)"))
    p_set.add_argument("--url")
    p_set.add_argument("--attr", action="append", metavar=tr("KEY=VALUE"), help=tr("plain attribute, e.g. host=db.example.com"))
    p_set.add_argument("--no-file", action="store_true", help=tr("pre-tick {tag} in the window (the user can untick it)", tag=NO_FILE_TAG))
    p_set.add_argument("--reason", default="")
    p_ask = sub.add_parser("ask", help=tr("a window where the user types a new secret (the agent never sees it)"))
    p_ask.add_argument("name", help=tr("Group/Title; missing groups are created"))
    p_ask.add_argument("--field", action="append", help=tr("field for the typed value (default password); repeat to fill several fields in one window"))
    p_ask.add_argument("--username", help=tr("suggested username (the user can change it)"))
    p_ask.add_argument("--url", help=tr("suggested URL"))
    p_ask.add_argument("--attr", action="append", metavar=tr("KEY=VALUE"), help=tr("plain attribute, e.g. host=db.example.com"))
    p_ask.add_argument("--no-file", action="store_true", help=tr("pre-tick {tag} in the window (the user can untick it)", tag=NO_FILE_TAG))
    p_ask.add_argument("--print", action="store_true", help=tr("print the value to stdout after saving (the window says so)"))
    p_ask.add_argument("--reason", default="")
    sub.add_parser("init", help=tr("create a new vault (you type the password in a window)"))
    p_appr = sub.add_parser("approvals", help=tr("show/revoke 'always in project' and '24 hours' approvals"))
    p_appr.add_argument("--revoke", metavar="NAZWA")
    p_appr.add_argument("--project", metavar=tr("PATH"))
    p_forget = sub.add_parser("forget", help=tr("remove the remembered password from Credential Manager (confirmed in a window)"))
    p_forget.add_argument("--reason", default="")
    p_delete = sub.add_parser("delete", help=tr("move an entry to the vault's Recycle Bin (always confirmed in a window)"))
    p_delete.add_argument("name", help=tr("Group/Title"))
    p_delete.add_argument("--reason", default="")
    p_mode = sub.add_parser("mode", help=tr("mode for secrets without a standing approval: prompt (window) / notify (notification only)"))
    p_mode.add_argument("mode", nargs="?", choices=[*MODES, "default"], help=tr("default removes the project's override"))
    where = p_mode.add_mutually_exclusive_group()
    where.add_argument("--global", dest="globally", action="store_true", help=tr("set the default mode for all projects"))
    where.add_argument("--project", metavar=tr("PATH"))
    p_mode.add_argument("--write", action="store_true", help=tr("the mode for saving (set) instead of reading (get)"))
    p_cache = sub.add_parser("cache", help=tr("in-memory vault cache in the tray: status, off, clear (turn it on in the tray menu)"))
    p_cache.add_argument("action", nargs="?", choices=["status", "off", "clear"], default="status")
    sub.add_parser("open", help=tr("open the Secrets window (browse, edit, unlock the vault)"))
    sub.add_parser("tray", help=tr("tray icon: mode, history, approvals"))
    sub.add_parser("guard-hook", help=tr("Claude Code PreToolUse hook: blocks writing no-file secrets to files"))
    p_vault = sub.add_parser("vault", help=tr("list, add, move, remove, bind or unbind vaults (adding, moving and binding open a window)"))
    p_vault.add_argument("action", nargs="?", choices=["list", "add", "move", "remove", "bind", "unbind", "access", "logout"], default="list")
    p_vault.add_argument("id", nargs="?")
    p_vault.add_argument("--kdbx", metavar=tr("PATH"), help=tr("a .kdbx file"))
    p_vault.add_argument("--keyfile", metavar=tr("PATH"))
    p_vault.add_argument("--server", help=tr("Bitwarden/Vaultwarden server, https://..."))
    p_vault.add_argument("--email")
    p_vault.add_argument("--org", help=tr("organization name"))
    p_vault.add_argument("--collection", help=tr("collection name"))
    p_vault.add_argument("--label")
    p_vault.add_argument("--access", metavar=tr("ENTRY"),
                         help=tr("default-vault entry with a Cloudflare Access service token (client id as username, secret "
                                 "as password); with 'access' an empty value removes it"))
    p_vault.add_argument("--project", metavar=tr("PATH"))
    p_vault.add_argument("--all-projects", action="store_true",
                         help=tr("bind or unbind for every project (the vault then behaves like the default one)"))
    p_mig = sub.add_parser("migrate", help=tr("copy entries to another vault (confirmed in a window)"))
    p_mig.add_argument("--from", dest="source", default="default")
    p_mig.add_argument("--to", required=True)
    p_mig.add_argument("--prefix", help=tr("only entries in this group, e.g. Panpower"))
    p_mig.add_argument("--move", action="store_true",
                       help=tr("after a verified copy, put the originals in the source's recycle bin"))
    p_mig.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    _drop_own_console()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    argv = sys.argv[1:] if argv is None else argv
    args = build_parser().parse_args(argv)
    if args.cmd in FORWARDED and VAULT_PROVIDER is None and (protected() or _needs_tray(args)):
        return _forward(argv, args.cmd, args.cmd == "set" and args.stdin)
    return run(args)


def run(args) -> int:
    if args.cmd in FORWARDED:
        try:
            refused = admit(args)
            if refused is not None:
                return refused
            if VAULT_PROVIDER is not None and protected() and args.cmd != "forget":
                VAULT_PROVIDER(False)
        except Locked as e:
            return fail(str(e), EXIT_LOCKED)
    return {"list": cmd_list, "get": cmd_get, "set": cmd_set, "ask": cmd_ask, "init": cmd_init, "approvals": cmd_approvals, "forget": cmd_forget, "delete": cmd_delete,
            "mode": cmd_mode, "cache": cmd_cache, "open": cmd_open, "tray": cmd_tray, "guard-hook": cmd_guard_hook,
            "vault": cmd_vault, "migrate": cmd_migrate}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
