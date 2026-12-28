"""Vault registry, project bindings, and the stores behind each vault (.kdbx files and Bitwarden collections).

Names in the default vault stay bare (`Group/Title`); every other vault's entries are always named `vault:Group/Title`,
so an entry in a project vault can never shadow one in the default vault.
"""
import json
import re
import time
import types
import uuid
from datetime import datetime, timezone
from pathlib import Path

import secret_broker as sb
from secret_broker import tr

DEFAULT = "default"
PROJECT_FILE = ".secret-broker.json"
ALL_PROJECTS = "*"
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
NO_FILE_FIELD = "secret-broker:no-file"
HISTORY_FIELD = "secret-broker:history"
HISTORY_KEEP = 5
SYNC_MAX_AGE_S = 20
OFFLINE_RETRY_S = 60
BESIDE_WINDOW_TIMEOUT_S = 3


# ---- registry and bindings -------------------------------------------------------------------------------------------

def _valid_spec(spec) -> bool:
    if not isinstance(spec, dict) or not isinstance(spec.get("label", ""), str):
        return False
    if spec.get("type") == "kdbx":
        return isinstance(spec.get("path"), str) and spec["path"] != ""
    if spec.get("type") == "bitwarden":
        return (isinstance(spec.get("server"), str) and spec["server"].startswith("https://")
                and isinstance(spec.get("email"), str) and "@" in spec["email"]
                and isinstance(spec.get("organization"), str) and bool(spec["organization"])
                and isinstance(spec.get("collection"), str) and bool(spec["collection"])
                and (spec.get("access") is None or (isinstance(spec["access"], str) and ":" not in spec["access"].split("/")[0])))
    return False


def default_spec() -> dict:
    return {"type": "kdbx", "path": str(sb.KDBX_PATH), "keyfile": sb.KEYFILE, "label": tr("default vault")}


def registry() -> dict:
    """{id: spec}; the default vault is always there and cannot be replaced through the file."""
    raw = sb._load_state(sb.VAULTS_FILE)
    out = {k: v for k, v in raw.items() if ID_RE.match(k) and k != DEFAULT and _valid_spec(v)}
    return {DEFAULT: default_spec(), **out}


def save_registry(data: dict) -> None:
    with sb.state_lock():
        sb._save_state(sb.VAULTS_FILE, {k: v for k, v in data.items() if k != DEFAULT})


def bindings() -> dict:
    """{project: {"vaults": [id, ...], "declined": [id, ...]}}"""
    raw = sb._load_state(sb.BINDINGS_FILE)
    out = {}
    for project, b in raw.items():
        if isinstance(b, dict):
            out[project] = {k: [v for v in b.get(k) or [] if isinstance(v, str)] for k in ("vaults", "declined")}
    return out


def _save_bindings(data: dict) -> None:
    sb._save_state(sb.BINDINGS_FILE, {p: b for p, b in data.items() if b["vaults"] or b["declined"]})


def bind(project: str, vault_id: str, on: bool = True) -> None:
    with sb.state_lock():
        data = bindings()
        b = data.setdefault(project, {"vaults": [], "declined": []})
        b["vaults"] = sorted((set(b["vaults"]) | {vault_id}) if on else (set(b["vaults"]) - {vault_id}))
        b["declined"] = [v for v in b["declined"] if v != vault_id]
        _save_bindings(data)


def decline(project: str, vault_id: str) -> None:
    with sb.state_lock():
        data = bindings()
        b = data.setdefault(project, {"vaults": [], "declined": []})
        b["declined"] = sorted(set(b["declined"]) | {vault_id})
        _save_bindings(data)


def requested(project: str) -> list[str]:
    """Vault ids the repository's .secret-broker.json asks for. A request only: the user binds in a window."""
    try:
        data = json.loads((Path(project) / PROJECT_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    ids = data.get("vaults") if isinstance(data, dict) else None
    if ids is None and isinstance(data, dict):
        ids = [data.get("vault")]
    return [i for i in ids or [] if isinstance(i, str) and ID_RE.match(i) and i != DEFAULT]


def bound(project: str, interactive: bool = True) -> list[str]:
    """Vaults visible in this project besides the default one; asks once about each vault the repository requests."""
    reg = registry()
    everywhere = bindings().get(ALL_PROJECTS, {"vaults": []})["vaults"]
    b = bindings().get(project, {"vaults": [], "declined": []})
    if interactive:
        for vid in requested(project):
            if vid in reg and vid not in b["vaults"] and vid not in everywhere and vid not in b["declined"]:
                ok = sb.dialog_vault("bind", vid, describe(reg[vid]), project)
                sb.audit(project=project, action="vault-bind", vault=vid, decision="ok" if ok else "deny", source=PROJECT_FILE)
                (bind if ok else decline)(project, vid)
        b = bindings().get(project, b)
    return [v for v in sorted(set(b["vaults"]) | set(everywhere)) if v in reg]


def describe(spec: dict) -> str:
    if spec["type"] == "kdbx":
        return spec["path"]
    return f"{spec['organization']} / {spec['collection']}  ({spec['server']}, {spec['email']})"


class Target:
    def __init__(self, vault_id: str, spec: dict, name: str):
        self.vault, self.spec, self.name = vault_id, spec, name
        self.key = name if vault_id == DEFAULT else f"{vault_id}:{name}"

    @property
    def remote(self) -> bool:
        return self.spec["type"] == "bitwarden"

    def store(self):
        return store_for(self.vault, self.spec)


def split(name: str) -> tuple[str | None, str]:
    head, sep, rest = name.partition(":")
    if sep and ID_RE.match(head) and "/" not in head:
        return head, rest
    return None, name


def resolve(name: str) -> Target:
    """`vault:Group/Title` for a registered vault, otherwise the default vault (a colon in a bare name is kept)."""
    reg = registry()
    vid, rest = split(name)
    if vid is not None and vid in reg:
        return Target(vid, reg[vid], "/".join(p for p in rest.split("/") if p))
    return Target(DEFAULT, reg[DEFAULT], "/".join(p for p in name.split("/") if p))


def lock_name(vault_id: str) -> str:
    return "vault" if vault_id == DEFAULT else f"vault-{vault_id}"


# ---- stores ----------------------------------------------------------------------------------------------------------

class KdbxStore:
    offline_at = None

    def __init__(self, vault_id: str, spec: dict):
        self.vault, self.spec = vault_id, spec
        self.kp = None

    def load(self, project: str | None, for_write: bool = False, interactive: bool = True, create_collection: bool = False) -> dict:
        if self.vault == DEFAULT:
            self.kp = sb.open_vault(project, for_write=for_write, interactive=interactive)
        else:
            self.kp = sb.open_vault(project, for_write=for_write, interactive=interactive, path=Path(self.spec["path"]),
                                    keyfile=self.spec.get("keyfile"), label=f"{self.vault}: {self.spec['path']}")
        return sb.vault_entries(self.kp)

    keeps_history = True

    def versions(self, name: str, entry) -> list:
        """[(modified, values)], oldest first."""
        return [(h.mtime, sb._all_values(h)) for h in entry.history]

    def write(self, name: str, values: list[tuple[str, str, bool]], add_no_file: bool, history=()) -> None:
        """`history` (from versions()) is replayed only into a new entry."""
        entry = sb.vault_entries(self.kp).get(name)
        if entry is None:
            parts = name.split("/")
            entry = self.kp.add_entry(sb.ensure_group(self.kp, parts[:-1]), parts[-1], "", "")
            for when, old in history:
                _replace_fields(entry, old)
                if when is not None:
                    entry.mtime = when
                entry.save_history()
            if history:
                _replace_fields(entry, [])
        else:
            entry.save_history()
        for field, value, sensitive in values:
            sb.set_field(entry, field, value, sensitive)
        if add_no_file and not sb.is_no_file(entry):
            entry.tags = (entry.tags or []) + [sb.NO_FILE_TAG]
        entry.touch(modify=True)
        sb.save_vault(self.kp)

    def trash(self, name: str) -> None:
        self.trash_many([name])

    def trash_many(self, names) -> None:
        entries = sb.vault_entries(self.kp)
        for n in names:
            sb.trash_entry(self.kp, entries[n])
        sb.save_vault(self.kp)


def _replace_fields(entry, values: list[tuple[str, str, bool]]) -> None:
    given = {f for f, _v, _s in values}
    for field, attr in sb.STANDARD_FIELDS.items():
        if field not in given and getattr(entry, attr):
            setattr(entry, attr, "")
    for k in list(entry.custom_properties):
        if k not in given:
            entry.delete_custom_property(k)
    for field, value, sensitive in values:
        sb.set_field(entry, field, value, sensitive)


_SESSIONS: dict[tuple[str, str], object] = {}


def _account(spec: dict) -> str:
    return f"bw:{spec['email'].lower()}@{spec['server'].rstrip('/')}"


def _device_id() -> str:
    path = sb.STATE_DIR / "bitwarden_device"
    try:
        value = path.read_text(encoding="utf-8").strip()
        uuid.UUID(value)
        return value
    except (OSError, ValueError):
        value = str(uuid.uuid4())
        sb.STATE_DIR.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return value


def _remembered(user: str) -> str | None:
    """Plain in Credential Manager, or sealed with the tray's Hello key while the default vault is Hello-protected."""
    if sb.protected():
        import keeper
        if not keeper.KEEPER.unlock():
            return None
        try:
            return keeper._open(keeper.KEEPER.key, json.loads(sb._kr_get(user + "#hello") or ""))
        except ValueError:
            return None
    return sb._kr_get(user)


def _remember(user: str, value: str) -> None:
    if sb.protected():
        import keeper
        if keeper.KEEPER.unlock():
            sb._kr_set(user + "#hello", keeper._seal(keeper.KEEPER.key, keeper.KEEPER.challenge, value))
        return
    sb._kr_set(user, value)


def forget_account(spec: dict) -> None:
    user = _account(spec)
    for u in (user, user + "#hello", user + "#2fa", user + "#2fa#hello"):
        sb._kr_del(u)
    _SESSIONS.pop((spec["server"].rstrip("/"), spec["email"].lower()), None)
    drop_copy(spec)


COPY_KEY_NAME = "secret-broker.offline-copy-key"
COPY_ANCHORS_NAME = "secret-broker.offline-copy-anchors"
_COPY_KEY: bytes | None = None
_COPY_ANCHORS: dict = {}


def _vault_item(kp, name: str, value: str | None = None) -> str | None:
    """Reads, or with a value sets, an item of the vault's CustomData."""
    from lxml.etree import SubElement

    meta = kp.tree.getroot().find("Meta")
    for item in meta.findall("CustomData/Item"):
        if item.findtext("Key") == name:
            if value is not None:
                item.find("Value").text = value
            return item.findtext("Value")
    if value is not None:
        data = meta.find("CustomData")
        item = SubElement(data if data is not None else SubElement(meta, "CustomData"), "Item")
        SubElement(item, "Key").text = name
        SubElement(item, "Value").text = value
    return value


def _anchors(kp) -> dict:
    try:
        data = json.loads(_vault_item(kp, COPY_ANCHORS_NAME) or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _anchor_id(account: str) -> str:
    import hashlib
    return hashlib.sha256(account.encode()).hexdigest()[:24]


def _set_anchor(project: str | None, interactive: bool, account: str, digest: str) -> None:
    """The default vault remembers which copy is the newest, so an older file put back on disk is not taken for it."""
    global _COPY_ANCHORS
    # A short wait: a window of another command may hold the vault for minutes, and the sync must not hang on it.
    with sb.file_lock(lock_name(DEFAULT), 3):
        store = KdbxStore(DEFAULT, registry()[DEFAULT])
        store.load(project, for_write=True, interactive=interactive)
        anchors = {**_anchors(store.kp), _anchor_id(account): digest}
        _vault_item(store.kp, COPY_ANCHORS_NAME, json.dumps(anchors, sort_keys=True))
        sb.save_vault(store.kp)
    _COPY_ANCHORS = anchors


def _read_copy(user: str, project: str | None, interactive: bool) -> dict | None:
    import offline_copy

    raw = offline_copy.read(user, _copy_key(project, interactive))
    if raw is not None and offline_copy.digest(raw) != _COPY_ANCHORS.get(_anchor_id(user)):
        sb.audit(action="tampered", file=offline_copy.path(user).name, decision="ignored", reason="not the newest copy")
        return None
    return raw


def _copy_key(project: str | None, interactive: bool = True, create: bool = False) -> bytes | None:
    """The key that encrypts the copies on disk lives inside the default vault: a copy taken without that vault is noise."""
    global _COPY_KEY, _COPY_ANCHORS
    if _COPY_KEY is None:
        import keeper
        store = KdbxStore(DEFAULT, registry()[DEFAULT])
        store.load(project, interactive=interactive)
        key = keeper._state_key(store.kp, name=COPY_KEY_NAME)
        if key is None and create:
            with sb.file_lock(lock_name(DEFAULT), 15):
                store.load(project, for_write=True, interactive=interactive)
                key = keeper._state_key(store.kp, name=COPY_KEY_NAME)
                if key is None:
                    key = keeper._state_key(store.kp, create=True, name=COPY_KEY_NAME)
                    sb.save_vault(store.kp)
        _COPY_KEY, _COPY_ANCHORS = key, _anchors(store.kp)
    return _COPY_KEY


def drop_copy(spec: dict) -> None:
    """The copy covers every vault of the account; the next sync writes it again for the vaults still registered."""
    import offline_copy
    offline_copy.drop(_account(spec))


def copy_status(spec: dict, project: str | None) -> dict | None:
    import offline_copy
    try:
        key = _copy_key(project, interactive=False)
    except sb.Locked:
        key = None
    return offline_copy.status(_account(spec), key)


def _seen(body: dict) -> dict:
    return {c["id"]: _revision(c.get("revisionDate")) for c in body["sync"]["ciphers"]}


class _WrongPassword(Exception):
    pass


def _unlock_offline(s, user: str, password: str, project: str | None, interactive: bool) -> bool:
    import bitwarden as bw
    import offline_copy

    raw = _read_copy(user, project, interactive)
    if raw is None:
        return False
    if time.time() - raw["saved"] > sb.OFFLINE_DAYS * 86400:
        raise sb.Locked(tr("The Bitwarden server is unreachable and the local copy is older than {days} days, so it is no "
                           "longer used.", days=f"{sb.OFFLINE_DAYS:g}"))
    try:
        s.unlock_offline(password, raw["kdf"], raw["key"], raw["privateKey"])
    except (bw.BitwardenError, ValueError, KeyError, TypeError):
        raise _WrongPassword() from None
    body = offline_copy.checked(user, s.user_key, raw)
    if body is None:
        s.user_key = s.private_key = None
        return False
    s.take_profile(body["sync"]["profile"])
    # Kept only in this process, to log in again without a window once the server answers.
    s.password, s.retry_at = password, time.time() + OFFLINE_RETRY_S
    s.synced, s.seen = (body["saved"], body["sync"]), _seen(body)
    return True


# Built from parts: a no-file entry may hold the bare header names as field values, and the guard hook matches values.
ACCESS_HEADER = "CF-Access-" + "Client-"


def _access_headers(spec: dict, project: str | None, interactive: bool) -> dict:
    """Cloudflare Access service token for the server, from a default-vault entry: username = client id, password = secret.
    The default vault, not a Bitwarden one, so reaching the server never depends on the server."""
    name = spec.get("access")
    if not name:
        return {}
    entry = KdbxStore(DEFAULT, registry()[DEFAULT]).load(project, interactive=interactive).get(name)
    if entry is None or not entry.username or not entry.password:
        raise sb.Locked(tr("The Cloudflare Access token {name} (client id as username, secret as password) is not in the "
                           "default vault.", name=name))
    return {ACCESS_HEADER + "Id": entry.username, ACCESS_HEADER + "Secret": entry.password}


def bitwarden_session(spec: dict, project: str | None, interactive: bool = True):
    import bitwarden as bw

    key = (spec["server"].rstrip("/"), spec["email"].lower())
    import offline_copy

    s = _SESSIONS.get(key)
    offline = None
    if s is not None and s.user_key is not None:
        if not s.offline or time.time() < s.retry_at:
            return s
        offline = s
    if sb.ATTEMPT is not None:
        # Logging in takes several requests and may ask for the password; an open window must not freeze for that.
        if offline is not None:
            return offline
        raise sb.NeedsWindow
    user = _account(spec)
    label = f"{spec['email']} @ {spec['server']}"
    s = bw.Session(key[0], spec["email"], _device_id(), _access_headers(spec, project, interactive))
    password, remember, error = offline.password if offline else _remembered(user), False, ""
    from_memory = password is not None
    for _ in range(4):
        if password is None:
            if not interactive:
                raise sb.Locked(tr("The Bitwarden account {account} is locked; run any secret-broker command to unlock it.", account=label))
            res = sb.dialog_password(label, error, project)
            password, remember, from_memory = res.get("password"), bool(res.get("remember")), False
            if password is None:
                raise sb.Locked(tr("The user did not unlock the vault."))
        try:
            try:
                token = s.login(password, remember_token=_remembered(user + "#2fa"))
            except bw.TwoFactorRequired as e:
                if 0 not in e.providers:
                    raise sb.Locked(tr("This account needs a two-step login method other than an authenticator app; "
                                       "add an authenticator app (TOTP) to it."))
                token = None
                for _attempt in range(3):
                    code = sb.dialog_code(label, project) if interactive else None
                    if not code:
                        raise sb.Locked(tr("The user did not unlock the vault."))
                    try:
                        token = s.login(password, two_factor=(0, code))
                        break
                    except bw.TwoFactorRequired:
                        continue
                else:
                    raise sb.Locked(tr("The two-step login code was not accepted."))
            if token:
                _remember(user + "#2fa", token)
        except bw.BitwardenError as e:
            if e.status in (400, 401) and not isinstance(e, bw.TwoFactorRequired):
                if from_memory:
                    sb._kr_del(user)
                    sb._kr_del(user + "#hello")
                password, error, from_memory = None, tr("Wrong password, try again."), False
                continue
            if offline is not None:
                offline.retry_at = time.time() + OFFLINE_RETRY_S
                return offline
            try:
                if not _unlock_offline(s, user, password, project, interactive):
                    raise sb.Locked(tr("Could not reach the Bitwarden server: {error}", error=str(e)))
            except _WrongPassword:
                password, error, from_memory = None, tr("Wrong password, try again."), False
                continue
            if remember:
                _remember(user, password)
            _SESSIONS[key] = s
            sb.audit(action="unlock", vault=label, decision="ok-offline", error=str(e))
            return s
        if remember:
            _remember(user, password)
        # A restart must not forget what was already seen: the copy on disk is the floor for the server's revisions.
        try:
            body = offline_copy.checked(user, s.user_key, _read_copy(user, project, interactive))
        except sb.Locked:
            body = None
        if body is not None:
            s.seen = _seen(body)
        _SESSIONS[key] = s
        sb.audit(action="unlock", vault=label, decision="ok")
        return s
    raise sb.Locked(tr("Could not unlock the vault."))


def _revision(value: str | None) -> str:
    """Sortable form of an ISO timestamp: the official server trims trailing zeros of the fraction, Vaultwarden does not."""
    if not value:
        return ""
    head, _, frac = value.rstrip("Z").partition(".")
    return f"{head}.{frac.ljust(7, '0')[:7]}"


class _Expired(Exception):
    pass


def _parse_time(value) -> datetime | None:
    try:
        t = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class BitwardenStore:
    """One collection of one organization. Entry names are the item names ("Group/Title")."""

    def __init__(self, vault_id: str, spec: dict):
        self.vault, self.spec = vault_id, spec
        self.s = None
        self.org = self.col = None
        self.items: dict[str, dict] = {}
        self.offline_at = None
        self.fresh = False

    def _sync(self, force: bool) -> dict:
        """A recent sync of this session is reused; when the server is unreachable a read falls back to the last one,
        or to the copy on disk. offline_at is then the time that data was fetched."""
        self.offline_at, self.fresh = None, False
        at, data = getattr(self.s, "synced", (0.0, None))
        if self.s.offline:
            if force:
                raise sb.Locked(tr("The Bitwarden server is unreachable; the local copy is read-only."))
            self.offline_at = at
        elif force or data is None or time.time() - at > SYNC_MAX_AGE_S:
            if sb.ATTEMPT is not None and time.time() < getattr(self.s, "sync_retry_at", 0.0):
                if data is None or force:
                    raise sb.NeedsWindow
                self.offline_at = at
                return data
            import bitwarden as bw
            try:
                self.s.timeout = bw.TIMEOUT if sb.ATTEMPT is None else BESIDE_WINDOW_TIMEOUT_S
                data = self.s.sync()
                self.s.synced, self.s.sync_retry_at = (time.time(), data), 0.0
                self.fresh = True
            except bw.BitwardenError as e:
                if e.status in (400, 401):
                    raise _Expired() from None
                self.s.sync_retry_at = time.time() + OFFLINE_RETRY_S
                if data is None and sb.ATTEMPT is not None:
                    raise sb.NeedsWindow from None
                if data is None or force:
                    raise sb.Locked(tr("Could not reach the Bitwarden server: {error}", error=str(e)))
                self.offline_at = at
            finally:
                self.s.timeout = bw.TIMEOUT
        return data

    def _save_copy(self, data: dict, project: str | None, interactive: bool) -> None:
        import offline_copy
        account = _account(self.spec)
        if sb.OFFLINE_DAYS <= 0:
            return offline_copy.drop(account)
        try:
            key = _copy_key(project, interactive, create=True)
        except sb.Locked:
            return
        wanted = {(v["organization"], v["collection"]) for v in registry().values()
                  if v["type"] == "bitwarden" and _account(v) == account} | {(self.spec["organization"], self.spec["collection"])}
        body = offline_copy.build(account, self.s, data, wanted)
        found = offline_copy.digest(body)
        # The vault file is saved only when something in the vaults changed on the server, not on every sync.
        if _COPY_ANCHORS.get(_anchor_id(account)) != found:
            try:
                _set_anchor(project, interactive, account, found)
            except sb.Locked:
                return
        offline_copy.write(account, key, self.s.user_key, body)

    def load(self, project: str | None, for_write: bool = False, interactive: bool = True, create_collection: bool = False) -> dict:
        import bitwarden as bw

        self.s = bitwarden_session(self.spec, project, interactive)
        try:
            data = self._sync(for_write)
        except _Expired:
            # The refresh token ran out while the tray kept the session: log in again once.
            _SESSIONS.pop((self.spec["server"].rstrip("/"), self.spec["email"].lower()), None)
            self.s = bitwarden_session(self.spec, project, interactive)
            data = self._sync(for_write if self.s.offline else True)
        self.org = next((oid for oid, name in self.s.orgs.items() if name == self.spec["organization"]), None)
        if self.org is None:
            raise sb.Locked(tr("The Bitwarden account has no organization {org}.", org=self.spec["organization"]))
        okey = self.s.org_keys[self.org]
        self.col = None
        for c in data.get("collections") or []:
            if c.get("organizationId") == self.org and bw.decrypt_str(okey, c["name"]) == self.spec["collection"]:
                self.col = c["id"]
        if self.col is None and create_collection:
            self.col = self.s.create_collection(self.org, self.spec["collection"])["id"]
            self.s.synced = (0.0, None)
            data = self._sync(True)
        if self.col is None:
            raise sb.Locked(tr("The organization {org} has no collection {collection}.", org=self.spec["organization"],
                               collection=self.spec["collection"]))
        self.items = {}
        self.ambiguous = set()
        out = {}
        seen = self.s.__dict__.setdefault("seen", {})
        for c in data.get("ciphers") or []:
            rev = _revision(c.get("revisionDate"))
            if rev < seen.get(c["id"], ""):
                # The server handed back an older copy than this session already saw: keep using nothing from it.
                sb.audit(action="tampered", vault=self.vault, file=c["id"], decision="refused")
                raise sb.Locked(tr("The Bitwarden server returned an older version of an entry than before; nothing was read. "
                                   "If the server was restored from a backup, run: secret-broker vault logout {vault}",
                                   vault=self.vault))
            seen[c["id"]] = rev
            if c.get("organizationId") != self.org or self.col not in (c.get("collectionIds") or []) or c.get("deletedDate") \
                    or c.get("type") not in (1, 2):
                continue
            entry = self._entry(c)
            if entry.name in out:
                self.ambiguous.add(entry.name)
            out[entry.name] = entry
            self.items[entry.name] = c
        for n in self.ambiguous:
            out.pop(n)
            self.items.pop(n)
        # Only after the rollback check, so an older answer of the server never replaces a newer copy.
        if self.fresh:
            self._save_copy(data, project, interactive)
        return out

    def _entry(self, c: dict):
        import bitwarden as bw

        k = self.s.item_key(c)
        login = c.get("login") or {}
        uris = login.get("uris") or []
        fields, tags = {}, []
        for f in c.get("fields") or []:
            name, value = bw.decrypt_str(k, f.get("name")), bw.decrypt_str(k, f.get("value"))
            if name == NO_FILE_FIELD:
                if value == "true":
                    tags.append(sb.NO_FILE_TAG)
            elif name and name != HISTORY_FIELD and f.get("type") in (0, 1, 2):
                fields[name] = value or ""
        name = bw.decrypt_str(k, c["name"]) or ""
        return types.SimpleNamespace(
            name="/".join(p for p in name.split("/") if p), title=name.split("/")[-1],
            username=bw.decrypt_str(k, login.get("username")), password=bw.decrypt_str(k, login.get("password")),
            url=bw.decrypt_str(k, uris[0].get("uri")) if uris else None, notes=bw.decrypt_str(k, c.get("notes")),
            custom_properties=fields, tags=tags, revision=c.get("revisionDate"), id=c["id"])

    keeps_history = False

    def versions(self, name: str, entry) -> list:
        """[(modified, values)], oldest first, rebuilt from the password history and the broker's field history.
        A version's time is when it was set, i.e. when the one before it was replaced."""
        import bitwarden as bw

        c = self.items[name]
        k = self.s.item_key(c)
        events = [(p.get("lastUsedDate"), {"password": bw.decrypt_str(k, p.get("password"))}) for p in c.get("passwordHistory") or []]
        for f in c.get("fields") or []:
            if bw.decrypt_str(k, f.get("name")) == HISTORY_FIELD:
                try:
                    hist = json.loads(bw.decrypt_str(k, f.get("value")) or "[]")
                except ValueError:
                    hist = []
                events += [(h.get("date"), h["fields"]) for h in hist if isinstance(h, dict) and isinstance(h.get("fields"), dict)]
        timed = sorted(((t, prev) for t, prev in ((_parse_time(t), prev) for t, prev in events) if t is not None),
                       key=lambda e: e[0], reverse=True)
        events = []
        for t, prev in timed:  # one write logs its password and its other fields a moment apart
            if events and (events[-1][0] - t).total_seconds() < 2:
                events[-1] = (t, {**events[-1][1], **prev})
            else:
                events.append((t, prev))
        state = {f: (v, s) for f, v, s in sb._all_values(entry)}
        out = []
        for i, (_t, prev) in enumerate(events):
            for f, v in prev.items():
                if isinstance(v, str) and v:
                    sensitive = state[f][1] if f in state else f.lower() not in sb.STANDARD_FIELDS or f.lower() == "password"
                    state[f] = (v, sensitive)
            when = events[i + 1][0] if i + 1 < len(events) else _parse_time(c.get("creationDate"))
            out.append((when, [(f, v, s) for f, (v, s) in state.items()]))
        return out[::-1]

    def write(self, name: str, values: list[tuple[str, str, bool]], add_no_file: bool, history=()) -> None:
        import bitwarden as bw

        if name in self.ambiguous:
            raise sb.Locked(tr("Several items in the collection are named {name}; rename them in Bitwarden first.", name=name))
        old = self.items.get(name)
        if old is not None:
            fresh = self.s._request("GET", f"/api/ciphers/{old['id']}")
            if fresh.get("revisionDate") != old.get("revisionDate"):
                raise sb.Locked(tr("{name} was changed meanwhile; run the command again.", name=name))
            c = fresh
            k = self.s.item_key(c)
            before = self._entry(c)
        else:
            c = {"type": 1, "organizationId": self.org, "folderId": None, "name": None, "notes": None, "favorite": False,
                 "reprompt": 0, "login": {"username": None, "password": None, "uris": None, "totp": None}, "fields": [],
                 "passwordHistory": None}
            k = self.s.key_for(self.org)
            before = None
            c["name"] = bw.encrypt(k, name)
        c["login"] = dict(c.get("login") or {})
        fields = [dict(f) for f in c.get("fields") or []]
        by_name = {bw.decrypt_str(k, f.get("name")): f for f in fields}
        previous = {}
        for field, value, sensitive in values:
            low = field.lower()
            if low == "password":
                prev = before.password if before else None
                if prev and prev != value:
                    hist = list(c.get("passwordHistory") or [])
                    c["passwordHistory"] = ([{"password": bw.encrypt(k, prev), "lastUsedDate": _now()}] + hist)[:5]
                    c["login"]["passwordRevisionDate"] = _now()
                c["login"]["password"] = bw.encrypt(k, value)
            elif low == "username":
                previous["username"] = before.username if before else None
                c["login"]["username"] = bw.encrypt(k, value) if value else None
            elif low == "url":
                previous["url"] = before.url if before else None
                uris = list(c["login"].get("uris") or [])
                first = dict(uris[0]) if uris else {"match": None}
                first["uri"] = bw.encrypt(k, value)
                first.pop("uriChecksum", None)
                c["login"]["uris"] = [first] + uris[1:] if value else uris[1:] or None
            elif low == "notes":
                previous["notes"] = before.notes if before else None
                c["notes"] = bw.encrypt(k, value) if value else None
            else:
                f = by_name.get(field)
                if f is None:
                    f = {"type": 1 if sensitive else 0, "name": bw.encrypt(k, field), "value": None, "linkedId": None}
                    fields.append(f)
                    by_name[field] = f
                else:
                    previous[field] = bw.decrypt_str(k, f.get("value"))
                f["value"] = bw.encrypt(k, value)
        previous = {f: v for f, v in previous.items() if v}
        if previous:
            hf = by_name.get(HISTORY_FIELD)
            try:
                hist = json.loads(bw.decrypt_str(k, hf["value"]) or "[]") if hf else []
            except ValueError:
                hist = []
            hist = ([{"date": _now(), "fields": previous}] + (hist if isinstance(hist, list) else []))[:HISTORY_KEEP]
            if hf is None:
                hf = {"type": 1, "name": bw.encrypt(k, HISTORY_FIELD), "value": None, "linkedId": None}
                fields.append(hf)
            hf["value"] = bw.encrypt(k, json.dumps(hist, ensure_ascii=False))
        if add_no_file and NO_FILE_FIELD not in by_name:
            fields.append({"type": 2, "name": bw.encrypt(k, NO_FILE_FIELD), "value": bw.encrypt(k, "true"), "linkedId": None})
        elif add_no_file:
            by_name[NO_FILE_FIELD]["value"] = bw.encrypt(k, "true")
        c["fields"] = fields
        if old is None:
            self.s.create_cipher(c, [self.col])
        else:
            c["lastKnownRevisionDate"] = old.get("revisionDate")
            self.s.update_cipher(old["id"], c)
        self.s.synced = (0.0, None)

    def trash(self, name: str) -> None:
        self.s.trash_cipher(self.items[name]["id"])
        self.s.synced = (0.0, None)


def store_for(vault_id: str, spec: dict):
    return (BitwardenStore if spec["type"] == "bitwarden" else KdbxStore)(vault_id, spec)
