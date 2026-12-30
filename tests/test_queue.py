"""Commands of several clients while an approval window is open: real Tk windows (kept off the screen), a throwaway vault, a
real pipe, no Windows Hello.

Run: <venv python> -E -s tests/test_queue.py  (Windows; writes test entries to Credential Manager and removes them)
"""
import json, os, queue, subprocess, sys, tempfile, threading, time, traceback, types
from pathlib import Path

work = Path(tempfile.mkdtemp(prefix="sbqueue-"))
os.environ["SECRET_BROKER_KDBX"] = str(work / "test.kdbx")
os.environ["SECRET_BROKER_STATE"] = str(work / "state")
os.environ["SECRET_BROKER_LANG"] = "en"
SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, SCRIPTS)

import tkinter as tk
from pykeepass import PyKeePass, create_database

import keeper
import secret_broker as sb
import vault_cache as vc

results = []
out = sys.stdout  # a running command redirects sys.stdout for the whole process


def check(name, cond):
    results.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name, file=out, flush=True)


for quiet in ("deiconify", "lift", "focus_force"):
    setattr(tk.Toplevel, quiet, lambda self, *a: None)

kp = create_database(str(sb.KDBX_PATH), password="pw")
for n in "ABC":
    kp.add_entry(kp.root_group, n, "user", f"value-{n}")
kp.save()
sb._kr_set(str(sb.KDBX_PATH), "pw")
sb.ensure_tray = lambda *a: True

root = tk.Tk()
root.withdraw()
sb.DIALOG_PARENT = root
sb.VAULT_PROVIDER = keeper.KEEPER.vault
runner = keeper.Runner()
trusted = types.SimpleNamespace(agent={"name": "claude.exe"}, program={"name": "x"}, id="t")
project = {n: str(work / n) for n in ("asks", "free")}
for p in project.values():
    Path(p).mkdir()
sb.grant_always(sb.project_root(project["free"]), "A")
sb.grant_always(sb.project_root(project["free"]), "B")


def stranger(ident):
    return types.SimpleNamespace(agent=None, program={"name": "s.exe"}, id=ident, name="s.exe", path="s", publisher="", command="s", trail="s")


calls = queue.Queue()


def pump():
    root.after(20, pump)
    while not calls.empty():
        calls.get_nowait()()
    runner.tick()


def on_tk(fn):
    """The scenario runs on its own thread: the Tk thread sits inside the windows."""
    box, done = [], threading.Event()
    calls.put(lambda: (box.append(fn()), done.set()))
    done.wait(5)
    return box[0] if box else None


class Client:
    def __init__(self, argv, where="free", who=trusted, stdin=""):
        self.resp, self.here = None, True
        req = {"argv": argv, "cwd": project[where], "caller": who, "stdin": stdin, "alive": lambda: self.here}
        threading.Thread(target=lambda: setattr(self, "resp", runner.submit(req)), daemon=True).start()

    @property
    def out(self):
        return self.resp and self.resp["out"]


def until(cond, seconds=10):
    end = time.monotonic() + seconds
    while not cond() and time.monotonic() < end:
        time.sleep(0.005)
    return bool(cond())


def spin(seconds):
    until(lambda: False, seconds)


def press(label):
    def walk(w):
        for c in w.winfo_children():
            if isinstance(c, tk.Button) and c["text"] == label:
                return c
            hit = walk(c)
            if hit:
                return hit
    pressed = sb.WINDOW
    button = on_tk(lambda: walk(pressed.root))
    until(lambda: on_tk(lambda: str(button["state"])) == "normal")
    on_tk(button.invoke)
    until(lambda: sb.WINDOW is not pressed)


def window():
    return until(lambda: sb.WINDOW is not None)


def rows(**want):
    lines = [json.loads(line) for line in sb.AUDIT_FILE.read_text(encoding="utf-8").splitlines()]
    return [r for r in lines if all(r.get(k) == v for k, v in want.items())]


def scenario():
    asking = Client(["get", "C", "--reason", "one"], "asks")
    check("a read without consent opens a window", window())
    first = sb.WINDOW
    free = Client(["get", "A"])
    spin(0.3)
    check("nothing runs beside a window that is not armed yet", free.resp is None)
    check("an approved read is answered while the window waits", until(lambda: free.resp) and free.out == "value-A" and sb.WINDOW is first)
    check("a missing entry is answered too", (c := Client(["get", "nope"])) and until(lambda: c.resp) and c.resp["code"] == 2)
    check("the list is answered too", (c := Client(["list"])) and until(lambda: c.resp) and "A " in c.out)
    second = Client(["get", "B", "--reason", "two"], "asks")
    spin(0.5)
    check("a second question waits: one window at a time", second.resp is None and sb.WINDOW is first)
    check("only the answered reads are in the log", len(rows(secret="A", decision="remembered")) == 1 and not rows(secret="B"))
    press("Once")
    check("the answer goes to the one who asked", until(lambda: asking.resp) and asking.out == "value-C" and second.resp is None)
    check("the next question gets its own window", window() and sb.WINDOW is not first)
    press("Deny")
    check("its refusal is its own", until(lambda: second.resp) and second.resp["code"] == sb.EXIT_DENIED and not second.out)
    check("the caller's context is gone afterwards", sb.REMOTE is None and sb.ATTEMPT is None and sb.WINDOW is None)

    a, b = Client(["get", "C"], "asks"), None
    window()
    b = Client(["get", "C"], "asks")
    spin(1.3)
    press("Always in this project")
    check("a lasting consent also covers the one who waited", until(lambda: a.resp and b.resp) and a.out == b.out == "value-C" and sb.WINDOW is None)

    a = Client(["get", "A"], "asks")
    window()
    b, c = Client(["get", "B"], "asks"), Client(["get", "A"], "asks")
    spin(1.5)
    press("Always in this project")
    check("tried again after an answer, even behind another window", until(lambda: c.resp) and c.out == "value-A" and b.resp is None)
    press("Deny")
    until(lambda: b.resp)
    on_tk(lambda: sb.revoke(sb.project_root(project["asks"]), "A"))

    s = Client(["get", "A"], who=stranger("s1"))
    window()
    other = Client(["get", "A"], who=stranger("s2"))
    fine = Client(["get", "A"])
    check("an unknown program holds up only itself", until(lambda: fine.resp) and fine.out == "value-A" and other.resp is None)
    press("Always")
    check("a consent for one program is not a consent for another", until(lambda: s.resp) and s.out == "value-A" and window() and other.resp is None)
    press("Deny")
    until(lambda: other.resp)
    asking = Client(["get", "B"], "asks")
    window()
    s = Client(["get", "A"], who=stranger("s1"))
    check("a remembered program is answered beside a window", until(lambda: s.resp) and s.out == "value-A")
    n = len(rows(action="program", decision="remembered"))
    s = Client(["get", "A"], "asks", who=stranger("s1"))
    spin(0.5)
    press("Deny")
    window()
    press("Deny")
    check("an admission is logged once, however often the command was tried", until(lambda: s.resp) and len(rows(action="program", decision="remembered")) == n + 1)

    burst = [Client(["get", "B"], "asks", who=stranger("s3"))]
    window()
    burst += [Client(["get", n], "asks", who=stranger("s4")) for n in "ABC"]
    spin(1.3)
    press("Allow every read for 5 minutes")
    check("one answer lets the whole queue of reads through", until(lambda: all(c.resp for c in burst)) and [c.out for c in burst] == ["value-B", "value-A", "value-B", "value-C"]
          and sb.WINDOW is None)
    on_tk(lambda: sb.set_allow_all(False))

    sb.grant_always(sb.project_root(project["free"]), "New")
    store = Client(["set", "New", "--generate"], "asks")
    window()
    change = Client(["set", "A", "--username", "changed"])
    mode = Client(["mode", "prompt"])
    fine = Client(["get", "A"])
    check("a read passes a save that waits for the user", until(lambda: fine.resp) and fine.out == "value-A")
    spin(0.4)
    check("other saves and settings wait", change.resp is None and mode.resp is None)

    def interrupted():
        try:
            with sb.without_windows():
                sb.audit(secret="Cut", decision="notified")
                sb.audit(action="tampered", vault="cut", decision="refused")
                raise sb.NeedsWindow
        except sb.NeedsWindow:
            return True

    on_tk(interrupted)
    check("an attempt cut short logs no read, but keeps a tampering alarm", not rows(secret="Cut") and len(rows(vault="cut")) == 1)

    def ride():
        with sb.without_windows():
            with sb.state_lock(), sb.state_lock():
                pass
            try:
                with sb.file_lock("vault", 1):
                    return "rode"
            except sb.Locked:
                return "refused"

    def menu():
        with sb.without_windows():
            seen = []

            def other():
                try:
                    with sb.file_lock("vault", 0.1):
                        pass
                except BaseException as e:  # noqa: BLE001
                    seen.append(type(e))

            t = threading.Thread(target=other)
            t.start()
            t.join()
            return seen

    check("another thread's lock wait is not part of the attempt", on_tk(menu) == [sb.Locked])
    check("an attempt cannot ride on the vault lock of the waiting save", "vault" in {k[1] for k in sb._held} and on_tk(ride) == "refused")
    press("Save")
    check("the save itself is untouched", until(lambda: store.resp) and store.resp["code"] == 0 and store.out
          and sb.vault_entries(PyKeePass(str(sb.KDBX_PATH), password="pw"))["New"].password == store.out)
    window()
    press("Deny")
    check("the queue moves on in order", until(lambda: change.resp and mode.resp) and change.resp["code"] == sb.EXIT_DENIED)

    gone = Client(["get", "B"], "asks")
    window()
    waiting = Client(["get", "B"], "asks")
    waiting.here = False
    gone.here = False
    check("the window closes when its client dies", until(lambda: sb.WINDOW is None and gone.resp, 3) and gone.resp["code"] == sb.EXIT_DENIED)
    check("a dead client in the queue opens nothing", until(lambda: waiting.resp) and not waiting.resp["ok"] and sb.WINDOW is None)
    check("the log says why", len(rows(action="abandoned")) == 1)

    gone = Client(["get", "B"], "asks")
    window()
    n, nested = len(rows(action="abandoned")), []

    def on_top():
        end = time.monotonic() + 2.5
        while time.monotonic() < end:
            root.update()
            time.sleep(0.005)
        nested.append(True)

    calls.put(on_top)
    gone.here = False
    fine = Client(["get", "A"])
    check("a prompt on top of the closed window: reads go on", until(lambda: fine.resp, 2.2) and not nested and fine.out == "value-A")
    check("and it is logged once", until(lambda: nested and gone.resp) and len(rows(action="abandoned")) == n + 1)
    typing = Client(["ask", "Fresh"], "asks")
    window()
    typing.here = False
    spin(0.3)
    check("a window with typed text stays", sb.WINDOW is not None)
    on_tk(sb.WINDOW.root.destroy)
    until(lambda: typing.resp)

    # The real pipe: the client is a process that dies while its window is open.
    vc._client = lambda h: trusted
    threading.Thread(target=vc.serve, kwargs={"on_run": runner.submit}, daemon=True).start()
    time.sleep(0.2)
    code = ("import sys, vault_cache; r = vault_cache.request({'op': 'run', 'argv': ['get', sys.argv[1]], 'cwd': sys.argv[2]}); "
            "print(r['out'])")
    env = {**os.environ, "PYTHONPATH": SCRIPTS}

    def process(name, where):
        return subprocess.Popen([sys.executable, "-c", code, name, project[where]], env=env, stdout=subprocess.PIPE, text=True)

    p = process("B", "asks")
    window()
    q = process("A", "free")
    check("through the pipe: answered beside the window", until(lambda: q.poll() is not None) and q.stdout.read().strip() == "value-A")
    spin(0.5)
    check("a living client keeps its window", sb.WINDOW is not None)
    # A venv's python.exe is a launcher; its child holds the pipe.
    subprocess.run(["taskkill", "/f", "/t", "/pid", str(p.pid)], capture_output=True)
    check("a killed one loses it", until(lambda: sb.WINDOW is None, 5))


def main():
    try:
        scenario()
    except Exception:  # noqa: BLE001
        results.append(False)
        traceback.print_exc()
    for u in (str(sb.KDBX_PATH), f"{sb.KDBX_PATH}#transformed_key"):
        sb._kr_del(u)
    print(f"{sum(results)}/{len(results)} passed", file=out, flush=True)
    os._exit(0 if results and all(results) else 1)


root.after(20, pump)
threading.Thread(target=main, daemon=True).start()
root.mainloop()
