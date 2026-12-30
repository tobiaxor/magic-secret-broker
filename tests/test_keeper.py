"""The Hello-protected vault on a throwaway vault, with the Windows Hello key and the dialogs faked.

Run: <venv python> -E -s tests/test_keeper.py  (Windows; writes test entries to Credential Manager and removes them)
"""
import contextlib, hashlib, hmac, io, json, os, sys, tempfile, threading, time, types
from pathlib import Path

work = Path(tempfile.mkdtemp(prefix="sbkeep-"))
os.environ["SECRET_BROKER_KDBX"] = str(work / "test.kdbx")
os.environ["SECRET_BROKER_STATE"] = str(work / "state")
os.environ["SECRET_BROKER_LANG"] = "en"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from pykeepass import create_database

import keeper
import secret_broker as sb
import vault_cache

PW = "keeper-pw-1"
results = []
prompts = []
hello_ok = True


def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


def fake_sign(name, data, pump, create=False):
    prompts.append(create)
    return hmac.new(b"device-key", data, hashlib.sha256).digest() if hello_ok else None


keeper.hello.sign = fake_sign
keeper.hello.keys_supported = lambda: True
keeper.hello.delete_key = lambda name: None
keeper.hello.raise_prompt = lambda: None
USERS = (str(sb.KDBX_PATH), f"{sb.KDBX_PATH}#transformed_key", sb.hello_user())


def agent(**kw):
    return types.SimpleNamespace(**{"agent": {"name": "claude.exe"}, "program": {"name": "x.exe"}, "id": "id", "name": "x.exe", "path": "", "publisher": "",
                                    "command": "", "trail": "", **kw})


def run(k, argv, stdin=b"", stdout_file=None, caller=None):
    sb.VAULT_PROVIDER = k.vault
    keeper.KEEPER = k
    import base64
    return keeper.run_command({"argv": argv, "cwd": str(work), "tty": False, "stdout_file": stdout_file, "caller": caller or agent(),
                               "stdin": base64.b64encode(stdin).decode()})


try:
    kp = create_database(str(sb.KDBX_PATH), password=PW)
    kp.add_entry(kp.root_group, "Api", "user", "value-1")
    kp.save()

    k = keeper.Keeper()
    check("nothing remembered: refuses to turn on", k.enable() and not sb.protected())
    sb._kr_set(USERS[0], PW)
    sb._kr_set(USERS[1], "stale")
    check("turned on", k.enable() is None and sb.protected())
    check("asked for a second signature before deleting", prompts == [True, False])
    check("plain password and key removed", sb._kr_get(USERS[0]) is None and sb._kr_get(USERS[1]) is None)
    check("stored blob does not hold the password", PW not in sb._kr_get(USERS[2]))

    sb.VAULT_PROVIDER = None
    sb.dialog_password = lambda *a, **kw: {"password": PW, "remember": True}
    try:
        sb.open_vault("p")
        refused = False
    except sb.Locked:
        refused = True
    check("a command caught by turning Hello on is refused", refused)
    sb._kr_set(USERS[0], PW)
    sb._kr_set(USERS[1], "key")
    check("the plain password cannot be stored while protected", sb._kr_get(USERS[0]) is None and sb._kr_get(USERS[1]) is None)

    prompts.clear()
    k = keeper.Keeper()
    sb.dialog_approve = lambda *a, **kw: ("once", "")
    r = run(k, ["get", "Api", "--reason", "test"])
    check("get through the tray", r["code"] == 0 and r["out"] == "value-1")
    r = run(k, ["list"])
    check("list through the tray", r["code"] == 0 and "Api" in r["out"])
    check("one Hello prompt for the whole session", prompts == [False])

    sb.dialog_approve = lambda *a, **kw: ("deny", "use the other one")
    r = run(k, ["get", "Api"])
    check("refusal and comment reach the client", r["code"] == sb.EXIT_DENIED and "use the other one" in r["err"] and not r["out"])

    sb.dialog_store = lambda *a, **kw: (True, "", {"no_file": True, "always": False})
    r = run(k, ["set", "Group/New", "--stdin"], stdin=b"value-2\n")
    check("set through the tray", r["code"] == 0)
    sb.dialog_approve = lambda *a, **kw: ("once", "")
    r = run(k, ["get", "Group/New"])
    check("the shared copy follows the save", r["out"] == "value-2")
    r = run(k, ["get", "Group/New"], stdout_file=str(Path.home() / "nofile-out.txt"))
    check("no-file redirect refused from the client's stdout", r["code"] == sb.EXIT_FORBIDDEN and not r["out"])
    r = run(k, ["get"])
    check("bad arguments give an exit code, not a crash", r["code"] == 2 and sb.REMOTE is None)

    check("cache pipe gives no entry while protected", vault_cache.Cache().lookup("Api") == {"ok": False, "reason": "off"})

    stranger = agent(agent=None)
    asked = []
    answer = "deny"
    def ask(*a):
        asked.append(a)
        return answer
    sb.dialog_program = ask
    r = run(k, ["get", "Api"], caller=stranger)
    check("unknown program asked about and refused", r["code"] == sb.EXIT_DENIED and not r["out"] and len(asked) == 1)
    answer = "never"
    run(k, ["get", "Api"], caller=stranger)
    r = run(k, ["list"], caller=stranger)
    check("always deny is remembered", r["code"] == sb.EXIT_DENIED and len(asked) == 2)
    sb.forget_program("id")
    answer = "always"
    run(k, ["get", "Api"], caller=stranger)
    r = run(k, ["get", "Api"], caller=stranger)
    check("always allow is remembered", r["out"] == "value-1" and len(asked) == 3)
    for argv in (["get", "Group/New"], ["list"], ["set", "Api", "--generate"], ["delete", "Api"]):
        asked.clear()
        answer = "deny"
        r = run(k, argv, caller=stranger)
        check(f"consent for one secret does not cover {argv}", r["code"] == sb.EXIT_DENIED and len(asked) == 1)
    check("cache pipe follows the same consent", vault_cache._admitted(stranger, "Api") and not vault_cache._admitted(stranger, "Group/New"))
    answer = "never"
    run(k, ["list"], caller=stranger)
    check("always deny beats an earlier consent", run(k, ["get", "Api"], caller=stranger)["code"] == sb.EXIT_DENIED)
    sb.forget_program("id")
    with sb.state_lock():
        sb._save_state(sb.PROGRAMS_FILE, {"old": {"decision": "allow"}})
    asked.clear()
    answer = "deny"
    run(k, ["get", "Api"], caller=agent(agent=None, id="old"))
    check("a consent without a scope asks again", len(asked) == 1)
    asked.clear()
    answer = "always"
    class Swapped:
        agent, program, name, path, publisher, command, trail = None, {"name": "x"}, "x", "x", "", "x", "x"
        ids = iter(["before", "after", "after", "after"])
        id = property(lambda self: next(self.ids))
    run(k, ["list"], caller=Swapped())
    check("consent binds to the program as it was when asked", "before list" in sb.load_programs() and "after list" not in sb.load_programs())
    for answer, seconds in (("hour", 3600), ("day", 86400)):
        asked.clear()
        c = agent(agent=None, id=answer)
        run(k, ["list"], caller=c)
        run(k, ["list"], caller=c)
        check(f"{answer} grant asks once", len(asked) == 1 and abs(sb.load_programs()[f"{answer} list"]["until"] - time.time() - seconds) < 30)
        real_time = sb.time.time
        sb.time.time = lambda: real_time() + seconds + 5
        run(k, ["list"], caller=c)
        check(f"{answer} grant expires", len(asked) == 2)
        sb.time.time = real_time
        sb.forget_program(f"{answer} list")
    asked[:] = [None] * 3
    answer = "once"
    for _ in range(2):
        run(k, ["get", "Api"], caller=agent(agent=None, id="other"))
    check("once is not remembered", len(asked) == 5)
    asked.clear()
    answer = "all"
    run(k, ["get", "Api"], caller=agent(agent=None, id="burst"))
    until = sb.allow_all_until()
    check("allow all lasts five minutes", until and abs(until - time.time() - 300) < 30)
    answer = "deny"
    approve = sb.dialog_approve
    windows = []
    sb.dialog_approve = lambda *a, **kw: (windows.append(a), ("deny", ""))[1]
    for c in (agent(agent=None, id="burst"), agent(agent=None, id=None), agent()):
        for argv in (["get", "Group/New"], ["list"]):
            check(f"allow all covers {argv[0]}", run(k, argv, caller=c)["code"] == 0)
    check("allow all opens no window", len(asked) == 1 and not windows)
    for argv in (["set", "Api", "--generate"], ["delete", "Api"], ["approvals"], ["mode", "notify"], ["cache", "off"], ["forget"],
                 ["ask", "Api"], ["vault", "list"], ["migrate", "--to", "x"]):
        asked.clear()
        r = run(k, argv, caller=agent(agent=None, id="burst"))
        check(f"allow all does not cover {argv[0]}", r["code"] == sb.EXIT_DENIED and len(asked) == 1)
    stored, sb.dialog_store = sb.dialog_store, lambda *a, **kw: (windows.append(a), (False, "", {}))[1]
    deleted, sb.dialog_delete = sb.dialog_delete, lambda *a, **kw: (windows.append(a), (False, ""))[1]
    for argv in (["set", "Api", "--generate"], ["delete", "Api"]):
        windows.clear()
        r = run(k, argv)
        check(f"a trusted agent's {argv[0]} still asks", r["code"] == sb.EXIT_DENIED and len(windows) == 1)
    sb.dialog_store, sb.dialog_delete = stored, deleted
    windows.clear()
    sb.remember_program(agent(agent=None, id="banned"), "banned", "deny")
    check("always deny beats allow all", run(k, ["get", "Api"], caller=agent(agent=None, id="banned"))["code"] == sb.EXIT_DENIED)
    sb.forget_program("banned")
    asked.clear()
    real_time = sb.time.time
    sb.time.time = lambda: real_time() + 305
    r = run(k, ["get", "Api"], caller=agent(agent=None, id="burst"))
    check("allow all runs out", r["code"] == sb.EXIT_DENIED and len(asked) == 1)
    sb.time.time = real_time
    sb.set_allow_all(False)
    check("allow all ends early", run(k, ["get", "Api"], caller=agent(agent=None, id="burst"))["code"] == sb.EXIT_DENIED)
    sb.set_allow_all(True)
    sealed = sb.ALLOW_ALL_FILE.read_text(encoding="utf-8")
    sb.set_allow_all(False)
    sb.ALLOW_ALL_FILE.write_text(sealed, encoding="utf-8")
    check("an ended allow all cannot be put back while the tray runs", sb.allow_all_until() is None)
    sb.ALLOW_ALL_FILE.write_text(json.dumps({"until": time.time() + 60}), encoding="utf-8")
    check("a forged allow all is ignored", sb.allow_all_until() is None)
    sb.set_allow_all(False)
    sb.dialog_approve = lambda *a, **kw: ("all", "")
    r = run(k, ["get", "Group/New"])
    check("the approval window opens the same five minutes", r["code"] == 0 and sb.allow_all_until())
    sb.set_allow_all(False)
    sb.dialog_approve = approve
    for argv in (["set", "Api", "--generate"], ["ask", "Api"], ["delete", "Api"], ["forget"], ["approvals"], ["mode", "notify"], ["cache", "off"]):
        answer = "deny"
        r = run(k, argv, caller=agent(agent=None, id=None))
        check(f"{argv[0]} is gated", r["code"] == sb.EXIT_DENIED)
    check("no identified caller is refused", run(k, ["list"], caller=agent(agent=None, program=None))["code"] == sb.EXIT_DENIED)

    sb.grant_always("p", "Api")
    old = sb.APPROVALS_FILE.read_bytes()
    check("approval is signed", sb.has_always("p", "Api") and b"mac" in old)
    sb.revoke("p", "Api")
    sb.APPROVALS_FILE.write_bytes(old)
    check("an older signed file is refused", not sb.has_always("p", "Api"))
    sb.APPROVALS_FILE.write_text('{"p": ["Api"]}')
    check("an unsigned file is refused", not sb.has_always("p", "Api"))
    sb.APPROVALS_FILE.write_bytes(old.replace(b"Api", b"Bpi"))
    check("an edited file is refused", not sb.has_always("p", "Bpi"))
    sb.SETTINGS_FILE.write_text('{"default_mode": "notify"}')
    check("edited settings fall back to asking", sb.project_mode("p") == "prompt")
    sb.PROGRAMS_FILE.write_text('{"evil get Api": {"decision": "allow", "scope": "get Api"}}')
    asked.clear()
    k2 = keeper.Keeper()
    sb.STATE_KEY = None
    r = run(k2, ["get", "Api"], caller=agent(agent=None, id="evil"))
    check("a planted program is checked after unlocking, then asked about", r["code"] == sb.EXIT_DENIED and len(asked) == 1)
    sb.set_mode("notify", None)

    hello_ok = False
    k3 = keeper.Keeper()
    k3.lock()
    r = run(k3, ["get", "Api"])
    check("Hello cancelled: locked", r["code"] == sb.EXIT_LOCKED and not r["out"])
    hello_ok = True

    k = keeper.Keeper()
    stop = threading.Event()
    threading.Thread(target=vault_cache.serve, kwargs={"stop": stop, "on_run": lambda req: run(k, req["argv"], caller=req["caller"])}, daemon=True).start()
    sb.VAULT_PROVIDER = None
    sb.ensure_tray = lambda *a: True
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = sb.main(["get", "Api", "--reason", "pipe"])
    check("CLI forwards to the pipe", code == 0 and out.getvalue() == "value-1")

    k = keeper.Keeper()
    check("turned off", k.disable() is None and not sb.protected() and sb._kr_get(USERS[0]) == PW)
    check("state is plain again", sb.load_settings()["default_mode"] == "notify" and "mac" not in sb.SETTINGS_FILE.read_text())
finally:
    for u in USERS:
        sb._kr_del(u)

print(f"\n{sum(ok for _n, ok in results)}/{len(results)} passed; work dir {work}")
sys.exit(0 if all(ok for _n, ok in results) else 1)
