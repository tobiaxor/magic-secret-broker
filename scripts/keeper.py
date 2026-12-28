"""Tray side of a Hello-protected vault: the master password is stored encrypted with a Windows Hello key, the tray decrypts
it once and then opens the vault, asks for approval and saves on behalf of the CLI until the tray exits."""

import base64
import contextlib
import hashlib
import io
import json
import os
import threading

import hello
import secret_broker as sb
from secret_broker import tr

KEY_NAME = "secret-broker-" + hashlib.sha256(str(sb.KDBX_PATH).lower().encode()).hexdigest()[:16]


def _state_key(kp, create: bool = False, name: str | None = None) -> bytes | None:
    """Kept in the vault's own CustomData, so only whoever can open the vault can sign approvals and settings."""
    from lxml.etree import SubElement

    name = name or STATE_KEY_NAME
    meta = kp.tree.getroot().find("Meta")
    for item in meta.findall("CustomData/Item"):
        if item.findtext("Key") == name:
            return base64.b64decode(item.findtext("Value") or "") or None
    if not create:
        return None
    key = os.urandom(32)
    data = meta.find("CustomData")
    item = SubElement(data if data is not None else SubElement(meta, "CustomData"), "Item")
    SubElement(item, "Key").text = name
    SubElement(item, "Value").text = base64.b64encode(key).decode()
    return key


def _signature():
    st = sb.KDBX_PATH.stat()
    return st.st_mtime_ns, st.st_size

STATE_KEY_NAME = "secret-broker.state-key"


def _seal(key: bytes, challenge: bytes, password: str) -> str:
    from Cryptodome.Cipher import AES

    cipher = AES.new(key, AES.MODE_GCM)
    data, tag = cipher.encrypt_and_digest(password.encode("utf-8"))
    return json.dumps({"v": 1, **{k: base64.b64encode(v).decode() for k, v in
                                  (("challenge", challenge), ("nonce", cipher.nonce), ("data", data), ("tag", tag))}})


def _open(key: bytes, blob: dict) -> str | None:
    from Cryptodome.Cipher import AES

    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=base64.b64decode(blob["nonce"]))
        return cipher.decrypt_and_verify(base64.b64decode(blob["data"]), base64.b64decode(blob["tag"])).decode("utf-8")
    except (KeyError, ValueError):
        return None


class Keeper:
    def __init__(self):
        self.pump = lambda: None
        self.key = None
        self.challenge = None
        self.password = None
        self.kp = None
        self.sig = None

    @property
    def unlocked(self) -> bool:
        return self.password is not None

    def lock(self) -> None:
        self.key = self.challenge = self.password = self.kp = self.sig = None
        sb.STATE_KEY = None
        sb._LAST_MAC.clear()

    def _sign(self, challenge: bytes, create: bool = False) -> bytes | None:
        if sb.ATTEMPT is not None:
            raise sb.NeedsWindow

        def pump():
            hello.raise_prompt()
            self.pump()

        signature = hello.sign(KEY_NAME, challenge, pump, create)
        return hashlib.sha256(signature).digest() if signature else None

    def unlock(self) -> bool:
        """One Hello prompt; afterwards the password stays in this process."""
        if self.unlocked:
            return True
        try:
            blob = json.loads(sb._kr_get(sb.hello_user()) or "")
            challenge = base64.b64decode(blob["challenge"])
        except (ValueError, KeyError):
            return False
        key = self._sign(challenge)
        password = _open(key, blob) if key else None
        if password is None:
            return False
        self.key, self.challenge, self.password = key, challenge, password
        return True

    def adopt(self, password: str, remember: bool) -> None:
        """The user typed the master password: as good as Hello for this session."""
        self.password, self.kp = password, None
        if remember and self.key:
            sb._kr_set(sb.hello_user(), _seal(self.key, self.challenge, password))

    def enable(self) -> str | None:
        """Moves the remembered password under a new Hello key. Returns an error text, or None when done."""
        password = sb._kr_get(str(sb.KDBX_PATH))
        if password is None:
            return tr("Unlock the vault in the Secrets window with \"Remember\" ticked first.")
        if not hello.keys_supported():
            return tr("Windows Hello is not set up on this computer.")
        challenge = os.urandom(32)
        key = self._sign(challenge, create=True)
        # The stored password is deleted only once a second prompt gave the same key again.
        if not key or self._sign(challenge) != key:
            hello.delete_key(KEY_NAME)
            return tr("Windows Hello did not confirm it is you; nothing was changed.")
        blob = _seal(key, challenge, password)
        if _open(key, json.loads(blob)) != password:
            return tr("Windows Hello did not confirm it is you; nothing was changed.")
        # Read before protection starts, so the state as the user knows it is what gets signed.
        state = {p: sb._load_state(p) for p in sb.SEALED_FILES}
        sb._kr_set(sb.hello_user(), blob)
        sb._kr_del(str(sb.KDBX_PATH))
        sb._kr_del(f"{sb.KDBX_PATH}#transformed_key")
        self.key, self.challenge, self.password, self.kp = key, challenge, password, None
        self.vault()
        with sb.state_lock():
            for p, data in state.items():
                if p.exists():
                    sb._save_state(p, data)
        sb.audit(action="hello", decision="ok-tray", mode="on")
        return None

    def disable(self) -> str | None:
        if not self.unlock():
            return tr("Windows Hello did not confirm it is you; nothing was changed.")
        self.vault()
        state = {p: sb._load_state(p) for p in sb.SEALED_FILES}
        sealed = sb._kr_get(sb.hello_user())
        sb._kr_del(sb.hello_user())
        try:
            sb._kr_set(str(sb.KDBX_PATH), self.password)
        except OSError:
            sb._kr_set(sb.hello_user(), sealed)
            raise
        hello.delete_key(KEY_NAME)
        self.lock()
        with sb.state_lock():
            for p, data in state.items():
                if p.exists():
                    sb._save_state(p, data)
        sb.audit(action="hello", decision="ok-tray", mode="off")
        return None

    def forget(self) -> None:
        sb._kr_del(sb.hello_user())
        hello.delete_key(KEY_NAME)
        self.lock()

    def vault(self, for_write: bool = False):
        """sb.VAULT_PROVIDER: a write gets its own freshly read copy, so a refused or failed save never dirties the shared one."""
        from pykeepass import PyKeePass
        from pykeepass.exceptions import CredentialsError

        if not self.unlock():
            raise sb.Locked(tr("Windows Hello did not confirm it is you; the vault stays locked."))
        sig = _signature()
        if for_write or self.kp is None or sig != self.sig:
            try:
                kp = PyKeePass(str(sb.KDBX_PATH), password=self.password, keyfile=sb.KEYFILE)
            except CredentialsError:
                self.lock()
                raise sb.Locked(tr("The remembered password no longer opens the vault."))
            if sb.STATE_KEY is None:
                sb.STATE_KEY = _state_key(kp)
                if sb.STATE_KEY is None:
                    with sb.file_lock("vault", 15):
                        sb.STATE_KEY = _state_key(kp, create=True)
                        sb.save_vault(kp)
                    sig = _signature()
            if for_write:
                self.kp = None
                return kp
            self.kp, self.sig = kp, sig
        return self.kp


KEEPER = Keeper()


def run_command(req: dict) -> dict:
    """One CLI command on behalf of a pipe client; must run on the Tk thread. Only Runner nests one inside another."""
    out, err = io.StringIO(), io.StringIO()
    code = sb.EXIT_LOCKED
    outer = sb.REMOTE
    try:
        argv = [str(a) for a in req["argv"]]
        sb.REMOTE = {"cwd": str(req["cwd"]), "tty": bool(req.get("tty")), "stdout_file": req.get("stdout_file") or None,
                     "caller": req.get("caller"), "stdin": base64.b64decode(req.get("stdin") or "")}
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = sb.build_parser().parse_args(argv)
            if args.cmd in sb.FORWARDED:
                code = sb.run(args)
                if not sb.protected():
                    KEEPER.lock()
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else sb.EXIT_NOT_FOUND
    except Exception as e:  # noqa: BLE001 - the client gets an exit code, the tray keeps running
        err.write(f"{type(e).__name__}: {e}\n")
    finally:
        sb.REMOTE = outer
    return {"ok": True, "code": code, "out": out.getvalue(), "err": err.getvalue()}


class Job:
    def __init__(self, req: dict):
        self.req = req
        self.alive = req.get("alive") or (lambda: True)
        self.done = threading.Event()
        self.resp = {"ok": False, "reason": "error"}
        self.tried = False
        # Only reads are attempted beside an open window: they change nothing the command behind it may have loaded.
        self.reads = (req.get("argv") or [None])[0] in ("get", "list")


class Runner:
    """Commands of all pipe clients, on the Tk thread. One at a time may open windows; while its window waits for the user,
    reads that need no window are answered in between and everything else keeps its place in the queue."""

    def __init__(self):
        self.jobs: list[Job] = []
        self.current: Job | None = None
        self.attempting = False

    def submit(self, req: dict) -> dict:
        """Any thread; returns when the command has run."""
        job = Job(req)
        self.jobs.append(job)
        job.done.wait()
        return job.resp

    def tick(self) -> None:
        """Tk thread. An open window keeps the event loop running, so this is also called from inside `current`."""
        if self.attempting:
            return
        if self.current is not None:
            return self._beside_window()
        while self.jobs:
            self.current = job = self.jobs.pop(0)
            try:
                # Whoever gave up waiting gets no window.
                if job.alive():
                    job.resp = run_command(job.req)
            finally:
                self.current = None
                job.done.set()
                # The answer may have been a lasting consent that covers a waiting command too.
                for other in list(self.jobs):
                    other.tried = False

    def _beside_window(self) -> None:
        window = sb.WINDOW
        if window is None:
            return
        if not self.current.alive() and window.abandon():
            sb.audit(action="abandoned", decision="client-gone", command=str(self.current.req["argv"][0]))
            return
        if not window.settled:
            return
        for job in list(self.jobs):
            if job.tried or not job.reads:
                continue
            job.tried = True
            if job.alive():
                self.attempting = True
                try:
                    with sb.without_windows():
                        job.resp = run_command(job.req)
                except sb.NeedsWindow:
                    continue
                finally:
                    self.attempting = False
            self.jobs.remove(job)
            job.done.set()
            # One per tick: the window stays responsive.
            return
