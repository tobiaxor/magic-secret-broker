"""Several vaults: a second .kdbx vault, project binding, and (when a test server is given) a Bitwarden collection.

Run: <venv python> -E -s tests/test_vaults.py  (Windows; writes test entries to Credential Manager and removes them)
Bitwarden part: set SB_TEST_VW_URL=https://127.0.0.1:8087 and SB_TEST_VW_CA=<CA file> for a throwaway Vaultwarden that
allows sign-ups and many logins (docker run -e SIGNUPS_ALLOWED=true -e LOGIN_RATELIMIT_MAX_BURST=1000
-e LOGIN_RATELIMIT_SECONDS=1 -e ROCKET_TLS=... vaultwarden/server); skipped otherwise.
"""
import base64, json, os, ssl, sys, tempfile, time, types, uuid
from pathlib import Path

work = Path(tempfile.mkdtemp(prefix="sbvaults-"))
os.environ["SECRET_BROKER_KDBX"] = str(work / "default.kdbx")
os.environ["SECRET_BROKER_STATE"] = str(work / "state")
os.environ["SECRET_BROKER_LANG"] = "en"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from pykeepass import create_database

import keeper
import secret_broker as sb
import vaults

PW, PW2 = "default-pw-1", "second-pw-2"
SECOND = work / "lionbridge.kdbx"
project = work / "repo"
project.mkdir()
results, dialogs = [], []
answers = {"approve": "once", "vault": True}


def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


def approve(secret, field, project, reason, no_file=False, offline=""):
    dialogs.append(("approve", secret))
    return answers["approve"], ""


def vault_dialog(action, vault_id, description, project, detail=""):
    dialogs.append(("vault", action, vault_id))
    return answers["vault"]


sb.dialog_approve = approve
sb.dialog_vault = vault_dialog
sb.dialog_store = lambda secret, changes, project, reason, new, locked=False, nf=False, offer=True: (True, "", {"no_file": nf, "always": False})
sb.dialog_delete = lambda secret, fields, project, reason: (True, "")
sb.dialog_ask = lambda secret, fields, project, reason, username, url, attrs, existing, overwrite, locked, nf, to_agent, offer=True: (
    {"values": {f: f"typed-{f}" for f in fields}, "username": username, "url": url, "no_file": nf, "always": False}, "")
sb.dialog_password = lambda vault, error, project=None: {"password": None, "remember": False}
sb.ensure_tray = lambda wait_s=3.0: True


def agent():
    return types.SimpleNamespace(agent={"name": "claude.exe"}, program={"name": "x.exe"}, id="id", name="x.exe", path="",
                                 publisher="", command="", trail="")


def run(argv, stdin=b""):
    sb.VAULT_PROVIDER = lambda for_write: None
    dialogs.clear()
    r = keeper.run_command({"argv": argv, "cwd": str(project), "tty": False, "stdout_file": None, "caller": agent(),
                            "stdin": base64.b64encode(stdin).decode()})
    return r


USERS = [str(sb.KDBX_PATH), f"{sb.KDBX_PATH}#transformed_key", str(SECOND), f"{SECOND}#transformed_key"]
bw_spec = None
try:
    kp = create_database(str(sb.KDBX_PATH), password=PW)
    kp.add_entry(kp.add_group(kp.root_group, "Hosting"), "db", "admin", "default-secret")
    kp.save()
    kp2 = create_database(str(SECOND), password=PW2)
    e = kp2.add_entry(kp2.add_group(kp2.root_group, "Hosting"), "db", "lb-admin", "lionbridge-secret")
    e.set_custom_property("host", "lb.example", protect=False)
    e.set_custom_property("token", "lb-token", protect=True)
    kp2.add_entry(kp2.root_group, "a:b", "x", "colon-name")
    kp2.save()
    sb._kr_set(USERS[0], PW)
    sb._kr_set(USERS[2], PW2)

    from pykeepass import PyKeePass
    kpd = PyKeePass(str(sb.KDBX_PATH), password=PW)
    kpd.add_entry(kpd.root_group, "lb:clash", "x", "y")
    kpd.save()
    r = run(["vault", "add", "lb", "--kdbx", str(SECOND)])
    check("add refused when default-vault names would clash", r["code"] == sb.EXIT_NOT_FOUND and "lb" not in vaults.registry())
    kpd = PyKeePass(str(sb.KDBX_PATH), password=PW)
    kpd.delete_entry(kpd.find_entries(title="lb:clash", first=True))
    kpd.save()
    run(["vault", "add", "lb", "--kdbx", "../lionbridge.kdbx"])
    check("relative path resolves against the caller's directory", vaults.registry().get("lb", {}).get("path") == str(SECOND.resolve()))
    run(["vault", "remove", "lb"])
    r = run(["vault", "add", "lb", "--kdbx", str(SECOND)])
    check("add asks in a window", r["code"] == 0 and ("vault", "add", "lb") in dialogs)
    answers["vault"] = False
    r = run(["vault", "add", "other", "--kdbx", str(SECOND)])
    check("add refused in the window is not saved", r["code"] == sb.EXIT_DENIED and "other" not in vaults.registry())
    answers["vault"] = True
    check("cannot replace the default vault", run(["vault", "add", "default", "--kdbx", str(SECOND)])["code"] == sb.EXIT_NOT_FOUND)
    check("bitwarden spec needs https", run(["vault", "add", "x", "--server", "http://a", "--email", "a@b", "--org", "O",
                                              "--collection", "C"])["code"] == sb.EXIT_NOT_FOUND)

    r = run(["list", "--json"])
    names = [s["name"] for s in json.loads(r["out"])["secrets"]]
    check("unbound vault is not listed", names == ["Hosting/db"])

    r = run(["get", "lb:Hosting/db"])
    check("qualified get reads the second vault", r["code"] == 0 and r["out"] == "lionbridge-secret" and dialogs == [("approve", "lb:Hosting/db")])
    check("bare name stays in the default vault", run(["get", "Hosting/db"])["out"] == "default-secret")
    check("colon in a default-vault name is not a vault", vaults.resolve("a:b").vault == vaults.DEFAULT
          and vaults.resolve("zz:Hosting/db").vault == vaults.DEFAULT)
    check("plain and secret custom fields read", run(["get", "lb:Hosting/db", "--field", "host"])["out"] == "lb.example"
          and run(["get", "lb:Hosting/db", "--field", "token"])["out"] == "lb-token")

    answers["approve"] = "always"
    run(["get", "lb:Hosting/db"])
    answers["approve"] = "once"
    r = run(["get", "lb:Hosting/db"])
    check("approval is keyed by the qualified name", r["code"] == 0 and not dialogs and sb.has_always(str(project), "lb:Hosting/db")
          and not sb.has_always(str(project), "Hosting/db"))
    r = run(["get", "Hosting/db"])
    check("approval in one vault does not open the other", dialogs == [("approve", "Hosting/db")])

    (project / vaults.PROJECT_FILE).write_text(json.dumps({"vault": "lb"}), encoding="utf-8")
    answers["vault"] = False
    r = run(["list", "--json"])
    check("project request asks once; declined stays unlisted", ("vault", "bind", "lb") in dialogs
          and [s["name"] for s in json.loads(r["out"])["secrets"]] == ["Hosting/db"])
    r = run(["list", "--json"])
    check("declined request is not asked again", not dialogs)
    answers["vault"] = True
    r = run(["vault", "bind", "lb"])
    check("explicit bind asks and binds", r["code"] == 0 and ("vault", "bind", "lb") in dialogs and vaults.bound(str(project), False) == ["lb"])
    r = run(["list", "--json"])
    listed = {s["name"]: s for s in json.loads(r["out"])["secrets"]}
    check("bound vault listed with prefix", set(listed) == {"Hosting/db", "lb:Hosting/db", "lb:a:b"} and listed["lb:Hosting/db"]["approval"])

    sb.set_mode("notify", str(project))
    sb.revoke(str(project), "lb:Hosting/db")
    r = run(["get", "lb:Hosting/db"])
    check("notify mode covers a bound vault", r["code"] == 0 and not dialogs)
    run(["vault", "unbind", "lb"])
    r = run(["get", "lb:Hosting/db"])
    check("notify mode does not cover an unbound vault", dialogs == [("approve", "lb:Hosting/db")])
    sb.set_mode(None, str(project))
    run(["vault", "bind", "lb"])

    sb.set_mode("notify", None, write=True)
    run(["vault", "unbind", "lb"])
    stored = []
    real_store = sb.dialog_store
    sb.dialog_store = lambda *a, **k: (stored.append(a[0]), real_store(*a, **k))[1]
    run(["set", "lb:Svc/other", "--stdin"], stdin=b"v")
    check("notify-mode saving does not cover an unbound vault", stored == ["lb:Svc/other"])
    sb.dialog_store = real_store
    run(["vault", "bind", "lb"])
    check("reserved field names are refused", run(["set", "lb:Svc/other", "--attr", "secret-broker:no-file=false"])["code"] == sb.EXIT_NOT_FOUND
          and run(["ask", "lb:Svc/other", "--field", "Secret-Broker:history"])["code"] == sb.EXIT_NOT_FOUND)
    r = run(["set", "lb:Svc/api", "--stdin", "--username", "svc"], stdin=b"new-value\n")
    check("set writes into the named vault", r["code"] == 0 and "Svc/api" in vaults.store_for("lb", vaults.registry()["lb"]).load(None)
          and "Svc/api" not in vaults.store_for(vaults.DEFAULT, vaults.registry()[vaults.DEFAULT]).load(None))
    r = run(["set", "lb:Svc/api", "--stdin"], stdin=b"second\n")
    from pykeepass import PyKeePass
    hist = PyKeePass(str(SECOND), password=PW2).find_entries(title="api", first=True).history
    check("overwrite keeps history in the second vault", r["code"] == 0 and len(hist) == 1 and hist[0].password == "new-value")
    r = run(["ask", "lb:Svc/typed", "--field", "password"])
    check("ask writes into the named vault", r["code"] == 0 and run(["get", "lb:Svc/typed"])["out"] == "typed-password")
    r = run(["delete", "lb:Svc/typed"])
    check("delete trashes in the named vault", r["code"] == 0 and run(["get", "lb:Svc/typed"])["code"] == sb.EXIT_NOT_FOUND)
    sb.set_mode(None, None, write=True)

    MOVED = work / "moved" / "lb.kdbx"
    USERS.extend([str(MOVED), f"{MOVED}#transformed_key"])
    sb.dialog_new_vault = lambda path: {"password": "moved-pw-3", "remember": True}
    sb.grant_always(str(project), "lb:Hosting/db")
    answers["vault"] = False
    r = run(["vault", "move", "lb", "--kdbx", str(MOVED)])
    check("move refused in the window changes nothing", r["code"] == sb.EXIT_DENIED and not MOVED.exists()
          and vaults.registry()["lb"]["path"] == str(SECOND))
    answers["vault"] = True
    r = run(["vault", "move", "lb", "--kdbx", str(MOVED)])
    check("move to a new .kdbx file", r["code"] == 0 and vaults.registry()["lb"]["path"] == str(MOVED.resolve())
          and ("vault", "move", "lb") in dialogs)
    r = run(["get", "lb:Hosting/db", "--field", "token"])
    check("moved vault keeps names and approvals", r["code"] == 0 and r["out"] == "lb-token" and not dialogs)
    check("old copy is left untouched", "Hosting/db" in vaults.store_for("x", {"type": "kdbx", "path": str(SECOND)}).load(None))
    check("moving to the same place is refused", run(["vault", "move", "lb", "--kdbx", str(MOVED)])["code"] == sb.EXIT_NOT_FOUND)
    run(["vault", "move", "lb", "--kdbx", str(SECOND)])
    check("moving back onto an identical copy works", vaults.registry()["lb"]["path"] == str(SECOND.resolve()))

    sb.grant_day(str(project), "lb:Hosting/db")
    sb.grant_always(str(project), "Hosting/db")
    run(["vault", "remove", "lb"])
    check("remove drops the vault and its bindings", "lb" not in vaults.registry() and vaults.bound(str(project), False) == []
          and run(["get", "lb:Hosting/db"])["code"] == sb.EXIT_NOT_FOUND)
    check("remove drops only that vault's approvals", sb.approval(str(project), "lb:Hosting/db") is None
          and sb.has_always(str(project), "Hosting/db"))
    sb.revoke(str(project), "Hosting/db")
    check("revision order ignores trimmed zeros",
          vaults._revision("2026-01-01T00:00:00.12Z") < vaults._revision("2026-01-01T00:00:00.1234567Z"))
    run(["vault", "add", "lb", "--kdbx", str(SECOND)])

    elsewhere = str(work / "elsewhere")
    r = run(["vault", "bind", "lb", "--all-projects"])
    check("bind for every project asks and covers any project", r["code"] == 0 and ("vault", "bind", "lb") in dialogs
          and vaults.bound(elsewhere, False) == ["lb"] and vaults.bound(str(project), False) == ["lb"])
    check("vault list shows the all-projects binding", json.loads(run(["vault", "list"])["out"])["vaults"]["lb"]["all_projects"])
    sb.set_mode("notify", None)
    r = run(["get", "lb:Hosting/db"])
    check("notify mode covers a vault bound for every project", r["code"] == 0 and not dialogs)
    sb.set_mode(None, None)
    run(["vault", "unbind", "lb", "--all-projects"])
    check("unbind for every project", vaults.bound(elsewhere, False) == [])

    run(["set", "Move/one", "--stdin"], stdin=b"one-old")
    run(["set", "Move/one", "--stdin", "--username", "u1"], stdin=b"one-value")
    run(["set", "Move/two", "--stdin"], stdin=b"two-value")
    run(["set", "lb:Move/two", "--stdin"], stdin=b"two-value")
    sb.grant_always(str(project), "Move/one")
    sb.remember_program(agent(), "prog-1", "allow", sb.program_scope("get", "Move/one"))
    kpd = PyKeePass(str(sb.KDBX_PATH), password=PW)
    att = kpd.add_entry(sb.ensure_group(kpd, ["Move"]), "file", "u", "file-pw")
    att.add_attachment(kpd.add_binary(b"payload"), "key.pem")
    kpd.save()
    r = run(["migrate", "--from", "default", "--to", "lb", "--prefix", "Move", "--move", "--dry-run"])
    check("move dry run changes nothing", r["code"] == 0 and "Move/one" in vaults.store_for(vaults.DEFAULT, vaults.registry()[vaults.DEFAULT]).load(None))
    r = run(["migrate", "--from", "default", "--to", "lb", "--prefix", "Move", "--move"])
    rep = json.loads(r["out"])
    left = vaults.store_for(vaults.DEFAULT, vaults.registry()[vaults.DEFAULT]).load(None)
    check("move copies, verifies and trashes the originals", r["code"] == 0 and rep["moved"] == 2 and rep["copied"] == 1
          and "Move/one" not in left and "Move/two" not in left and "Hosting/db" in left)
    check("an entry with attachments is neither copied nor moved", rep["skipped_attachments"] == ["Move/file"]
          and "Move/file" in left and run(["get", "lb:Move/file"])["code"] == sb.EXIT_NOT_FOUND)
    check("moved entry readable under the new name with its approval", run(["get", "lb:Move/one"])["out"] == "one-value"
          and not dialogs and sb.has_always(str(project), "lb:Move/one") and not sb.has_always(str(project), "Move/one"))
    check("a program's grant follows the moved entry", sb.known_program("prog-1", "get lb:Move/one") is not None
          and sb.known_program("prog-1", "get Move/one") is None)
    kpl = PyKeePass(str(SECOND), password=PW2)
    moved = kpl.find_entries(title="one", first=True)
    check("a move into a .kdbx vault carries the entry's history",
          [(h.password, h.username) for h in moved.history] == [("one-old", None)] and moved.password == "one-value")
    check("a written vault keeps every version", [kpl.tree.find("Meta/" + t).text for t in ("HistoryMaxItems", "HistoryMaxSize")] == ["-1", "-1"])
    kpd = PyKeePass(str(sb.KDBX_PATH), password=PW)
    check("originals wait in the recycle bin", {e.title for e in kpd.recyclebin_group.entries} >= {"one", "two"})
    r = run(["migrate", "--from", "default", "--to", "lb", "--prefix", "Move", "--move"])
    check("repeated move has nothing to do", r["code"] == 0 and json.loads(r["out"])["copy"] == [])

    import bitwarden as bw
    plain = bw.decrypt_str
    bw.decrypt_str = lambda _k, v: v
    try:
        bws = vaults.BitwardenStore("x", {})
        bws.s = types.SimpleNamespace(item_key=lambda c: None)
        bws.items["H/x"] = {"creationDate": "2026-01-01T00:00:00Z", "passwordHistory": [
            {"password": "p2", "lastUsedDate": "2026-03-01T00:00:00.000Z"},
            {"password": "p1", "lastUsedDate": "2026-02-01T00:00:00.000Z"}], "fields": [
            {"name": vaults.HISTORY_FIELD, "value": json.dumps([{"date": "2026-03-01T00:00:00.500Z", "fields": {"username": "u-old"}}])}]}
        cur = types.SimpleNamespace(username="u-new", password="p3", url=None, notes=None, custom_properties={"token": "t"})
        got = bws.versions("H/x", cur)
    finally:
        bw.decrypt_str = plain
    check("Bitwarden history rebuilt oldest first, one write = one version",
          [({f: v for f, v, _s in vs}, t.month) for t, vs in got]
          == [({"username": "u-old", "password": "p1", "token": "t"}, 1), ({"username": "u-old", "password": "p2", "token": "t"}, 2)])
    lbs = vaults.store_for("lb", vaults.registry()["lb"])
    lbs.load(None, for_write=True)
    lbs.write("H/x", sb._all_values(cur), False, got)
    hx = PyKeePass(str(SECOND), password=PW2).find_entries(title="x", first=True)
    check("rebuilt history lands in the .kdbx entry", [(h.password, h.username, h.mtime.month) for h in hx.history]
          == [("p1", "u-old", 1), ("p2", "u-old", 2)] and (hx.password, hx.username, hx.get_custom_property("token")) == ("p3", "u-new", "t"))

    kpd = PyKeePass(str(sb.KDBX_PATH), password=PW)
    kpd.add_entry(sb.ensure_group(kpd, ["CF"]), "vw-access", "client-id-1", "client-secret-1")
    kpd.save()
    fake = ["--server", "https://vw.example.test", "--email", "a@example.test", "--collection", "C"]
    run(["vault", "add", "fa", "--org", "A", *fake])
    run(["vault", "add", "fb", "--org", "B", *fake])
    answers["vault"] = False
    r = run(["vault", "access", "--server", "https://vw.example.test", "--access", "CF/vw-access"])
    check("access token refused in the window changes nothing", r["code"] == sb.EXIT_DENIED and "access" not in vaults.registry()["fa"])
    answers["vault"] = True
    check("access token must be a default-vault entry",
          run(["vault", "access", "--server", "https://vw.example.test", "--access", "lb:Move/one"])["code"] == sb.EXIT_NOT_FOUND
          and run(["vault", "access", "--server", "https://vw.example.test", "--access", "CF/missing"])["code"] == sb.EXIT_NOT_FOUND)
    r = run(["vault", "access", "--server", "https://vw.example.test", "--access", "CF/vw-access"])
    reg = vaults.registry()
    check("access token set for every vault on the server", r["code"] == 0 and ("vault", "access", "fa, fb") in dialogs
          and reg["fa"]["access"] == reg["fb"]["access"] == "CF/vw-access" and "access" not in reg["lb"])
    hdrs = vaults._access_headers(reg["fa"], None, False)
    h_id, h_secret = vaults.ACCESS_HEADER + "Id", vaults.ACCESS_HEADER + "Secret"
    check("access headers come from the default vault", hdrs == {h_id: "client-id-1", h_secret: "client-secret-1"})
    run(["vault", "access", "--server", "https://vw.example.test", "--access", ""])
    check("empty access removes the token", "access" not in vaults.registry()["fa"])
    run(["vault", "remove", "fa"])
    run(["vault", "remove", "fb"])

    import http.server, threading
    import bitwarden as bwmod
    seen = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.update({k.lower(): v for k, v in self.headers.items()})
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{self.server.server_port}/cdn-cgi/access/login")
                self.end_headers()
                return
            body = b'{"kdf":0,"kdfIterations":1000}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html>sign in</html>")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    s = bwmod.Session(base, "a@example.test", "dev", hdrs)
    s.prelogin()
    check("client sends the access headers", seen.get(h_id.lower()) == "client-id-1" and seen.get(h_secret.lower()) == "client-secret-1")
    try:
        bwmod.Session(base + "/redirect", "a@example.test", "dev").prelogin()
        check("a redirect to a sign-in page is reported as Access", False)
    except bwmod.BitwardenError as e:
        check("a redirect to a sign-in page is reported as Access", "Cloudflare Access" in str(e))
    srv.shutdown()

    real_protected, sealed_user = sb.protected, "bw:hello-test@example.test"
    USERS += [sealed_user, sealed_user + "#hello"]
    try:
        sb.protected = lambda: True
        keeper.KEEPER.key, keeper.KEEPER.challenge, keeper.KEEPER.password = b"k" * 32, b"c" * 32, "unlocked"
        vaults._remember(sealed_user, "sealed-value")
        blob = sb._kr_get(sealed_user + "#hello") or ""
        check("with Hello protection a Bitwarden password is sealed", sb._kr_get(sealed_user) is None and blob
              and "sealed-value" not in blob and vaults._remembered(sealed_user) == "sealed-value")
    finally:
        sb.protected = real_protected
        keeper.KEEPER.lock()

    url, ca = os.environ.get("SB_TEST_VW_URL"), os.environ.get("SB_TEST_VW_CA")
    if not url:
        print("SKIP Bitwarden part (SB_TEST_VW_URL not set)")
    else:
        import bitwarden as bw
        bw.SSL_CONTEXT = ssl.create_default_context(cafile=ca) if ca else None
        email, bwpw = f"sbtest{uuid.uuid4().hex[:8]}@example.test", "bw-test-pass-123"
        bw.register(url, email, bwpw, iterations=100000)
        s = bw.Session(url, email, str(uuid.uuid4()))
        s.login(bwpw)
        s.sync()
        org = s.create_organization("Panpower")
        s.sync()
        s.create_collection(org, "afro")
        bw_spec = {"server": url, "email": email}
        logins = []

        def bw_password(vault, error, project=None):
            logins.append((vault, error))
            return {"password": bwpw, "remember": True}

        sb.dialog_password = bw_password
        r = run(["vault", "add", "pp", "--server", url, "--email", email, "--org", "Panpower", "--collection", "afro"])
        check("bitwarden vault added", r["code"] == 0 and vaults.registry()["pp"]["type"] == "bitwarden")
        check("bitwarden commands go to the tray", sb._needs_tray(sb.build_parser().parse_args(["get", "pp:X"]))
              and not sb._needs_tray(sb.build_parser().parse_args(["get", "X"])))
        run(["vault", "bind", "pp"])
        sb.set_mode("notify", None, write=True)
        r = run(["set", "pp:Hosting/api", "--stdin", "--username", "deploy", "--url", "https://api.example", "--attr", "host=h1",
                 "--no-file"], stdin="zażółć-1".encode())
        check("bitwarden set", r["code"] == 0 and logins and "remember" not in str(logins))
        check("password remembered in Credential Manager", sb._kr_get(vaults._account(vaults.registry()["pp"])) == bwpw)
        r = run(["get", "pp:Hosting/api"])
        check("bitwarden get (non-ASCII)", r["code"] == 0 and r["out"] == "zażółć-1")
        check("bitwarden fields", run(["get", "pp:Hosting/api", "--field", "username"])["out"] == "deploy"
              and run(["get", "pp:Hosting/api", "--field", "url"])["out"] == "https://api.example"
              and run(["get", "pp:Hosting/api", "--field", "host"])["out"] == "h1")
        listed = {x["name"]: x for x in json.loads(run(["list", "--json"])["out"])["secrets"]}
        check("bitwarden entries listed, no-file kept", listed.get("pp:Hosting/api", {}).get("no_file") is True
              and "pp:Hosting/api" in sb.load_no_file()["names"])
        r = run(["set", "pp:Hosting/api", "--stdin", "--attr", "host=h2"], stdin=b"second")
        s.sync()
        raw = next(c for c in s.sync()["ciphers"] if c.get("organizationId") == org)
        k = s.item_key(raw)
        fields = {bw.decrypt_str(k, f["name"]): bw.decrypt_str(k, f["value"]) for f in raw["fields"]}
        hist = json.loads(fields[vaults.HISTORY_FIELD])
        check("overwrite: password history + field history", r["code"] == 0 and bw.decrypt_str(k, raw["passwordHistory"][0]["password"]) == "zażółć-1"
              and hist[0]["fields"] == {"host": "h1"} and fields["host"] == "h2")
        st = vaults.BitwardenStore("pp", vaults.registry()["pp"])
        st.load(None, for_write=True)
        s.update_cipher(raw["id"], dict(raw, lastKnownRevisionDate=raw["revisionDate"]))
        try:
            st.write("Hosting/api", [("password", "x", True)], False)
            stale = False
        except sb.Locked:
            stale = True
        check("a change made meanwhile is not overwritten", stale)
        vaults._SESSIONS.clear()
        logins.clear()
        r = run(["get", "pp:Hosting/api"])
        check("remembered password unlocks without a window", r["code"] == 0 and not logins)
        live = next(iter(vaults._SESSIONS.values()))
        live.access_token, live.refresh_token, live.expires, live.synced = "bad", "bad", 0, (0.0, None)
        r = run(["get", "pp:Hosting/api"])
        check("expired tokens: logs in again", r["code"] == 0 and next(iter(vaults._SESSIONS.values())) is not live)
        okey = s.key_for(org)
        cols = [c["id"] for c in s.sync()["collections"] if c["organizationId"] == org and bw.decrypt_str(okey, c["name"]) == "afro"]
        for _ in range(2):
            s.create_cipher({"type": 1, "organizationId": org, "name": bw.encrypt(okey, "Dup/x"), "notes": None, "favorite": False,
                             "reprompt": 0, "login": {"username": None, "password": bw.encrypt(okey, "d"), "uris": None},
                             "fields": []}, cols)
        next(iter(vaults._SESSIONS.values())).synced = (0.0, None)
        live_count = lambda: len([c for c in s.sync()["ciphers"] if not c.get("deletedDate")])
        before = live_count()
        r = run(["set", "pp:Dup/x", "--stdin"], stdin=b"overwrite")
        check("duplicate names are not listed or overwritten", r["code"] == sb.EXIT_LOCKED
              and "pp:Dup/x" not in run(["list"])["out"] and live_count() == before)
        r = run(["delete", "pp:Hosting/api"])
        check("bitwarden delete goes to trash", r["code"] == 0 and run(["get", "pp:Hosting/api"])["code"] == sb.EXIT_NOT_FOUND
              and any(c.get("deletedDate") for c in s.sync()["ciphers"]))

        answers["approve"] = "always"
        run(["get", "lb:Hosting/db"])
        answers["approve"] = "once"
        r = run(["migrate", "--from", "lb", "--to", "pp", "--prefix", "Hosting"])
        rep = json.loads(r["out"]) if r["out"].strip().startswith("{") else {}
        check("migrate copies and verifies", r["code"] == 0 and rep.get("copied") == 1 and rep.get("mismatched") == [])
        check("migrated values", run(["get", "pp:Hosting/db"])["out"] == "lionbridge-secret"
              and run(["get", "pp:Hosting/db", "--field", "token"])["out"] == "lb-token")
        check("approval moved to the new name", sb.has_always(str(project), "pp:Hosting/db") and not sb.has_always(str(project), "lb:Hosting/db"))
        check("original stays in the source vault", "Hosting/db" in vaults.store_for("lb", vaults.registry()["lb"]).load(None))
        r = run(["migrate", "--from", "lb", "--to", "pp", "--prefix", "Hosting"])
        check("second migrate skips existing", r["code"] == 0 and json.loads(r["out"])["skipped_existing"] == ["Hosting/db"])
        sb.grant_always(str(project), "lb:Svc/api")
        r = run(["vault", "move", "lb", "--server", url, "--email", email, "--org", "Panpower", "--collection", "lionbridge"])
        check("move a .kdbx vault to a new Bitwarden collection", r["code"] == 0 and vaults.registry()["lb"]["type"] == "bitwarden"
              and sb._needs_tray(sb.build_parser().parse_args(["get", "lb:Svc/api"])))
        r = run(["get", "lb:Svc/api"])
        check("moved to Bitwarden: same name, approval kept", r["code"] == 0 and r["out"] == "second" and not dialogs)
        BACK = work / "back.kdbx"
        USERS.extend([str(BACK), f"{BACK}#transformed_key"])
        r = run(["vault", "move", "lb", "--kdbx", str(BACK)])
        check("move from Bitwarden back to a .kdbx file", r["code"] == 0 and vaults.registry()["lb"]["type"] == "kdbx"
              and run(["get", "lb:Hosting/db", "--field", "host"])["out"] == "lb.example")
        sb.set_mode(None, None, write=True)
        run(["vault", "logout", "pp"])
        check("logout forgets the account", sb._kr_get(vaults._account(vaults.registry()["pp"])) is None and not vaults._SESSIONS)
finally:
    for u in USERS:
        sb._kr_del(u)
    if bw_spec:
        vaults.forget_account(bw_spec)

failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed; work dir {work}")
sys.exit(1 if failed else 0)
