"""The on-disk copy of a Bitwarden account: reads while the server is down (also after a restart), rollback, logout.

Run: <venv python> -E -s tests/test_offline_copy.py  (Windows; writes test entries to Credential Manager and removes them)
The server is a fake behind bitwarden.Session._request, so no network is needed.
"""
import base64, json, os, socket, sys, tempfile, time, types, uuid
from pathlib import Path

work = Path(tempfile.mkdtemp(prefix="sboffline-"))
os.environ["SECRET_BROKER_KDBX"] = str(work / "default.kdbx")
os.environ["SECRET_BROKER_STATE"] = str(work / "state")
os.environ["SECRET_BROKER_LANG"] = "en"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from pykeepass import create_database

import bitwarden as bw
import keeper
import offline_copy
import secret_broker as sb
import vaults

PW, BWPW = "default-pw-1", "bw-offline-pass-1"
URL, EMAIL = "https://vw.offline.test", f"sbtest{uuid.uuid4().hex[:8]}@example.test"
project = work / "repo"
project.mkdir()
results, dialogs, logins = [], [], []
answers = {"approve": "once", "password": BWPW}


def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


class Server:
    def __init__(self):
        self.down = False
        self.kdf = {"kdf": 0, "kdfIterations": 1000}
        self.user_key, self.org_key = bw.SymKey.generate(), bw.SymKey.generate()
        self.pub, self.private = bw.new_keypair(self.user_key)
        mkey = bw.master_key(BWPW, EMAIL, self.kdf)
        self.hash = bw.password_hash(mkey, BWPW)
        self.key = bw.encrypt(bw.stretch(mkey), self.user_key.raw())
        self.org = str(uuid.uuid4())
        self.cols = {n: str(uuid.uuid4()) for n in ("afro", "other")}
        # Stored once, as on a real server: the same ciphertext comes back with every sync.
        self.org_entry = {"id": self.org, "name": "Panpower", "key": bw.rsa_encrypt(self.pub, self.org_key.raw())}
        self.col_entries = [{"id": i, "organizationId": self.org, "name": bw.encrypt(self.org_key, n)} for n, i in self.cols.items()]
        self.ciphers = {}
        self.clock = 0

    def stamp(self):
        self.clock += 1
        return f"2026-12-08T10:00:{self.clock:02d}.000000Z"

    def add(self, name, password, col="afro"):
        cid = str(uuid.uuid4())
        self.ciphers[cid] = {
            "id": cid, "type": 1, "organizationId": self.org, "collectionIds": [self.cols[col]], "deletedDate": None,
            "name": bw.encrypt(self.org_key, name), "notes": None, "fields": [], "revisionDate": self.stamp(),
            "login": {"username": bw.encrypt(self.org_key, "user"), "password": bw.encrypt(self.org_key, password), "uris": None}}
        return cid

    def request(self, session, method, path, body=None, form=None, auth=True):
        if self.down:
            raise bw.BitwardenError(f"{method} {path}: connection refused")
        if path == "/identity/accounts/prelogin":
            return dict(self.kdf)
        if path == "/identity/connect/token":
            if form.get("grant_type") == "password" and form["password"] != self.hash:
                raise bw.BitwardenError("invalid_grant", 400)
            return {"access_token": "a", "refresh_token": "r", "expires_in": 3600, "key": self.key, "privateKey": self.private}
        if path.startswith("/api/sync"):
            return json.loads(json.dumps({
                "profile": {"id": "user-1", "email": EMAIL, "organizations": [self.org_entry]},
                "collections": self.col_entries,
                "ciphers": list(self.ciphers.values())}))
        cid = path.split("/")[3] if path.startswith("/api/ciphers/") else None
        if method == "GET" and cid in self.ciphers:
            return json.loads(json.dumps(self.ciphers[cid]))
        if method == "PUT" and path.endswith("/delete"):
            self.ciphers[cid]["deletedDate"] = self.stamp()
            return None
        if method == "PUT" and cid in self.ciphers:
            self.ciphers[cid] = {**self.ciphers[cid], **{k: v for k, v in body.items() if k in ("login", "fields", "notes", "name")},
                                 "revisionDate": self.stamp()}
            return self.ciphers[cid]
        if method == "POST" and path == "/api/ciphers/create":
            cid = str(uuid.uuid4())
            self.ciphers[cid] = {**body["cipher"], "id": cid, "collectionIds": body["collectionIds"], "deletedDate": None,
                                 "revisionDate": self.stamp()}
            return self.ciphers[cid]
        raise bw.BitwardenError(f"{method} {path}: HTTP 404", 404)


server = Server()
real_http = bw.Session._request
bw.Session._request = lambda self, method, path, body=None, form=None, auth=True: server.request(self, method, path, body, form, auth)


def approve(secret, field, project, reason, no_file=False, offline=""):
    dialogs.append(("approve", secret, offline))
    return answers["approve"], ""


def password_dialog(vault, error, project=None):
    logins.append(error)
    return {"password": answers["password"], "remember": True}


sb.dialog_approve = approve
sb.dialog_vault = lambda action, vault_id, description, project, detail="": True
sb.dialog_store = lambda secret, changes, project, reason, new, locked=False, nf=False, offer=True: (True, "", {"no_file": nf, "always": False})
sb.dialog_delete = lambda secret, fields, project, reason: (True, "")
sb.dialog_password = password_dialog
sb.ensure_tray = lambda wait_s=3.0: True


def agent():
    return types.SimpleNamespace(agent={"name": "claude.exe"}, program={"name": "x.exe"}, id="id", name="x.exe", path="",
                                 publisher="", command="", trail="")


def run(argv, stdin=b""):
    sb.VAULT_PROVIDER = lambda for_write: None
    dialogs.clear()
    return keeper.run_command({"argv": argv, "cwd": str(project), "tty": False, "stdout_file": None, "caller": agent(),
                               "stdin": base64.b64encode(stdin).decode()})


def restart():
    """What a new tray process starts with: no sessions, nothing remembered about the copy."""
    vaults._SESSIONS.clear()
    offline_copy._LAST_MAC.clear()
    vaults._COPY_KEY, vaults._COPY_ANCHORS = None, {}


def copy_text():
    """The copy as the broker reads it; the file itself is encrypted with the key from the default vault."""
    return json.dumps(offline_copy.read(ACCOUNT, vaults._copy_key(None)) or "")


def audited(**want):
    lines = [json.loads(x) for x in sb.AUDIT_FILE.read_text(encoding="utf-8").splitlines()]
    return [e for e in lines if all(e.get(k) == v for k, v in want.items())]


SPEC = {"type": "bitwarden", "server": URL, "email": EMAIL, "organization": "Panpower", "collection": "afro"}
ACCOUNT = vaults._account(SPEC)
COPY = offline_copy.path(ACCOUNT)
USERS = [str(sb.KDBX_PATH), f"{sb.KDBX_PATH}#transformed_key", ACCOUNT, ACCOUNT + "#hello", ACCOUNT + "#2fa", ACCOUNT + "#2fa#hello"]
try:
    kp = create_database(str(sb.KDBX_PATH), password=PW)
    kp.add_entry(kp.add_group(kp.root_group, "Hosting"), "db", "admin", "default-secret")
    kp.save()
    sb._kr_set(USERS[0], PW)
    api = server.add("Hosting/api", "api-secret-1")
    server.add("Hosting/second", "second-secret-2")
    foreign = server.add("Private/else", "foreign-secret-3", col="other")

    add = ["--server", URL, "--email", EMAIL, "--org", "Panpower", "--collection", "afro"]
    run(["vault", "add", "pp", *add])
    run(["vault", "bind", "pp"])
    check("no copy before the first sync", json.loads(run(["vault", "list"])["out"])["vaults"]["pp"]["offline_copy"] is None)
    r = run(["get", "pp:Hosting/api"])
    check("online get", r["code"] == 0 and r["out"] == "api-secret-1" and dialogs == [("approve", "pp:Hosting/api", "")]
          and "local copy" not in r["err"])
    text = copy_text() if COPY.exists() else ""
    check("a sync writes the copy", bool(text) and api in text)
    from pykeepass import PyKeePass
    check("the key of the copy is kept in the default vault",
          keeper._state_key(PyKeePass(str(sb.KDBX_PATH), password=PW), name=vaults.COPY_KEY_NAME) == vaults._COPY_KEY
          and len(vaults._COPY_KEY) == 32)
    saves = []
    real_save = sb.save_vault
    sb.save_vault = lambda kp: (saves.append(1), real_save(kp))[1]
    next(iter(vaults._SESSIONS.values())).synced = (0.0, None)
    stamp = COPY.stat().st_mtime_ns
    time.sleep(0.05)
    run(["get", "pp:Hosting/api"])
    check("a sync without changes rewrites the copy but not the default vault", not saves and COPY.stat().st_mtime_ns != stamp)
    on_disk = COPY.read_text(encoding="utf-8")
    check("the file alone names nothing", not any(x in on_disk + COPY.name for x in (EMAIL, "vw.offline.test", "Panpower", api, "kdf", "user-1")))
    check("the copy holds no plain values or names", not any(x in text for x in ("api-secret-1", "second-secret-2", "Hosting/api", BWPW)))
    check("the copy holds only the registered collection", foreign not in text and server.cols["other"] not in text)
    st = json.loads(run(["vault", "list"])["out"])["vaults"]["pp"]["offline_copy"]
    check("vault list shows the copy", st and st["entries"] == 2 and st["saved"][:4].isdigit())
    check("the password is remembered", sb._kr_get(ACCOUNT) == BWPW)

    server.down = True
    live = next(iter(vaults._SESSIONS.values()))
    live.synced = (time.time() - 300, live.synced[1])
    r = run(["get", "pp:Hosting/api"])
    check("server down, tray still running: the last sync answers and says so", r["code"] == 0 and r["out"] == "api-secret-1"
          and "local copy made 5 min ago" in r["err"] and dialogs == [("approve", "pp:Hosting/api", "5 min")])

    # Beside an open window: the network may not freeze it.
    tries = []
    real_request = server.request
    server.request = lambda session, *a, **kw: (tries.append(session.timeout), real_request(session, *a, **kw))[1]

    def beside(name):
        with sb.without_windows():
            return run(["get", name])

    live.sync_retry_at = 0.0
    first, second = beside("pp:Hosting/api"), beside("pp:Hosting/second")
    check("beside a window: one short try, then the last sync", first["out"] == "api-secret-1" and second["out"] == "second-secret-2"
          and tries == [vaults.BESIDE_WINDOW_TIMEOUT_S] and "local copy made" in second["err"])
    check("the short limit does not stay", live.timeout == bw.TIMEOUT)
    server.down = False
    live.sync_retry_at = 0.0
    run(["get", "pp:Hosting/api"])
    server.down = True
    r = beside("pp:Hosting/api")
    check("a server that is back is no longer called unreachable", r["out"] == "api-secret-1" and "local copy" not in r["err"])
    live.synced, live.sync_retry_at = (time.time() - 300, live.synced[1]), time.time() + 60
    server.down = False
    run(["get", "pp:Hosting/api"])
    check("a good sync ends the pause", live.sync_retry_at == 0.0)
    server.down = True
    with socket.create_server(("127.0.0.1", 0)) as silent:
        s = bw.Session(f"http://127.0.0.1:{silent.getsockname()[1]}", EMAIL, "d", {})
        s.timeout = 0.3
        try:
            real_http(s, "GET", "/x", auth=False)
            error = None
        except Exception as e:  # noqa: BLE001
            error = type(e)
    check("a server that connects but does not answer counts as unreachable", error is bw.BitwardenError)
    kept = dict(vaults._SESSIONS)
    vaults._SESSIONS.clear()
    tries.clear()
    try:
        beside("pp:Hosting/api")
        waits = False
    except sb.NeedsWindow:
        waits = True
    check("beside a window: logging in waits for its turn", waits and not tries and sb._kr_get(ACCOUNT) == BWPW)
    vaults._SESSIONS.update(kept)
    server.request = real_request

    restart()
    logins.clear()
    r = run(["get", "pp:Hosting/api"])
    check("server down after a restart: get reads the copy", r["code"] == 0 and r["out"] == "api-secret-1" and not logins)
    check("the read says it is from the copy", "local copy made" in r["err"] and dialogs and dialogs[0][2] != ""
          and audited(action="unlock", decision="ok-offline") and audited(secret="pp:Hosting/api", source="offline-copy"))
    r = run(["list", "--json"])
    listed = json.loads(r["out"])
    check("server down after a restart: list reads the copy", r["code"] == 0 and "pp" in listed.get("offline_copies", {})
          and {s["name"] for s in listed["secrets"]} == {"Hosting/db", "pp:Hosting/api", "pp:Hosting/second"}
          and "vault pp is unreachable" in r["err"])

    before = json.dumps(server.ciphers, sort_keys=True)
    sb.set_mode("notify", None, write=True)
    r = run(["set", "pp:Hosting/api", "--stdin"], stdin=b"changed")
    check("set is refused without the server", r["code"] == sb.EXIT_LOCKED and "read-only" in r["err"])
    r = run(["set", "pp:Hosting/new", "--stdin"], stdin=b"new")
    check("set of a new entry is refused without the server", r["code"] == sb.EXIT_LOCKED)
    check("delete is refused without the server", run(["delete", "pp:Hosting/api"])["code"] == sb.EXIT_LOCKED)
    check("migrate from the copy is refused", run(["migrate", "--from", "pp", "--to", "default"])["code"] == sb.EXIT_LOCKED
          and "Hosting/api" not in vaults.store_for(vaults.DEFAULT, vaults.registry()[vaults.DEFAULT]).load(None))
    check("migrate into the vault is refused", run(["migrate", "--from", "default", "--to", "pp"])["code"] == sb.EXIT_LOCKED)
    check("vault move from the copy is refused", run(["vault", "move", "pp", "--kdbx", str(work / "moved.kdbx")])["code"] == sb.EXIT_LOCKED
          and vaults.registry()["pp"]["type"] == "bitwarden")
    check("nothing reached the server", json.dumps(server.ciphers, sort_keys=True) == before)
    sb.set_mode(None, None, write=True)

    restart()
    sb._kr_set(ACCOUNT, "not-the-password")
    logins.clear()
    r = run(["get", "pp:Hosting/second"])
    check("offline: a wrong remembered password asks again", r["code"] == 0 and r["out"] == "second-secret-2"
          and logins == ["Wrong password, try again."])
    restart()
    answers["password"] = None
    sb._kr_del(ACCOUNT)
    check("offline: no password, no values", run(["get", "pp:Hosting/api"])["code"] == sb.EXIT_LOCKED)
    answers["password"] = BWPW
    sb._kr_set(ACCOUNT, BWPW)

    restart()
    run(["get", "pp:Hosting/api"])
    server.down = False
    server.ciphers[api]["login"]["password"] = bw.encrypt(server.org_key, "api-secret-2")
    server.ciphers[api]["revisionDate"] = server.stamp()
    r = run(["get", "pp:Hosting/api"])
    check("server back: the offline session is kept until the next retry", r["out"] == "api-secret-1" and "local copy" in r["err"])
    next(iter(vaults._SESSIONS.values())).retry_at = 0
    r = run(["get", "pp:Hosting/api"])
    check("server back: logs in again and reads the new value", r["code"] == 0 and r["out"] == "api-secret-2"
          and "local copy" not in r["err"] and not next(iter(vaults._SESSIONS.values())).offline)
    check("the copy follows the sync", server.ciphers[api]["revisionDate"] in copy_text())
    check("a change on the server saves the default vault once", len(saves) == 1)
    older = on_disk

    newest = json.loads(json.dumps(server.ciphers[api]))
    kept = COPY.read_text(encoding="utf-8")
    server.ciphers[api]["login"]["password"] = bw.encrypt(server.org_key, "api-secret-1")
    server.ciphers[api]["revisionDate"] = "2026-12-08T09:00:00.000000Z"
    restart()
    r = run(["get", "pp:Hosting/api"])
    check("an older entry than the copy on disk is refused after a restart", r["code"] == sb.EXIT_LOCKED and r["out"] == ""
          and "older version" in r["err"] and audited(action="tampered", vault="pp", file=api))
    check("the refused answer does not replace the copy", COPY.read_text(encoding="utf-8") == kept)
    server.ciphers[api] = newest
    restart()
    check("the newer entry reads again", run(["get", "pp:Hosting/api"])["out"] == "api-secret-2")

    server.down = True
    data = offline_copy.read(ACCOUNT, vaults._copy_key(None))
    a, b = (next(c for c in data["sync"]["ciphers"] if c["id"] == i) for i in (api, next(i for i in server.ciphers if i not in (api, foreign))))
    a["login"]["password"], b["login"]["password"] = b["login"]["password"], a["login"]["password"]
    COPY.write_text(offline_copy._seal(vaults._copy_key(None), ACCOUNT, data), encoding="utf-8")
    restart()
    n = len(audited(action="tampered", file=COPY.name))
    r = run(["get", "pp:Hosting/api"])
    check("a copy with fields moved between entries is refused", r["code"] == sb.EXIT_LOCKED and r["out"] == ""
          and len(audited(action="tampered", file=COPY.name)) == n + 1)
    COPY.write_text(kept, encoding="utf-8")
    check("the intact copy still reads", run(["get", "pp:Hosting/api"])["out"] == "api-secret-2")
    restart()
    vaults._COPY_KEY = os.urandom(32)
    check("a copy is useless with another vault's key", run(["get", "pp:Hosting/api"])["code"] == sb.EXIT_LOCKED)
    restart()
    days, sb.OFFLINE_DAYS = sb.OFFLINE_DAYS, 1e-9
    r = run(["get", "pp:Hosting/api"])
    check("a copy past its age limit is not used", r["code"] == sb.EXIT_LOCKED and r["out"] == "" and "older than" in r["err"])
    sb.OFFLINE_DAYS = days
    run(["get", "pp:Hosting/api"])
    server.down = False
    next(iter(vaults._SESSIONS.values())).retry_at = 0
    server.ciphers[api]["login"]["password"] = bw.encrypt(server.org_key, "api-secret-3")
    server.ciphers[api]["revisionDate"] = server.stamp()
    check("a later sync", run(["get", "pp:Hosting/api"])["out"] == "api-secret-3")
    newer = COPY.read_text(encoding="utf-8")
    server.down = True
    for name, old in (("the previous copy", kept), ("a much older copy", older)):
        COPY.write_text(old, encoding="utf-8")
        restart()
        r = run(["get", "pp:Hosting/api"])
        check(f"{name} put back while the tray was stopped is refused", r["code"] == sb.EXIT_LOCKED and r["out"] == ""
              and audited(action="tampered", reason="not the newest copy"))
    COPY.write_text(newer, encoding="utf-8")
    restart()
    check("the newest copy still reads", run(["get", "pp:Hosting/api"])["out"] == "api-secret-3")
    server.down = False

    restart()
    run(["get", "pp:Hosting/api"])
    run(["vault", "add", "pq", "--server", URL, "--email", EMAIL, "--org", "Panpower", "--collection", "other"])
    next(iter(vaults._SESSIONS.values())).synced = (0.0, None)
    run(["get", "pp:Hosting/api"])
    check("a second vault of the account joins the copy", foreign in copy_text())
    run(["vault", "remove", "pq"])
    check("vault remove deletes the copy", not COPY.exists())
    next(iter(vaults._SESSIONS.values())).synced = (0.0, None)
    run(["get", "pp:Hosting/api"])
    check("the next sync writes it again without the removed vault", COPY.exists() and foreign not in copy_text() and api in copy_text())
    sb.OFFLINE_DAYS = 0
    next(iter(vaults._SESSIONS.values())).synced = (0.0, None)
    run(["get", "pp:Hosting/api"])
    check("offline_days 0 keeps no copy", not COPY.exists())
    sb.OFFLINE_DAYS = days
    next(iter(vaults._SESSIONS.values())).synced = (0.0, None)
    run(["get", "pp:Hosting/api"])
    run(["vault", "logout", "pp"])
    check("vault logout deletes the copy and the password", not COPY.exists() and sb._kr_get(ACCOUNT) is None and not vaults._SESSIONS
          and json.loads(run(["vault", "list"])["out"])["vaults"]["pp"]["offline_copy"] is None)
    server.down = True
    answers["password"] = BWPW
    check("after logout nothing is read without the server", run(["get", "pp:Hosting/api"])["code"] == sb.EXIT_LOCKED)
finally:
    for u in USERS:
        sb._kr_del(u)

failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed; work dir {work}")
sys.exit(1 if failed else 0)
