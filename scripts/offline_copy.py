"""On-disk copy of a Bitwarden account's last sync, kept as the server sent it (ciphertext), for reads while the server is down.

Inside is what an official Bitwarden client keeps while locked: the KDF settings, the user key wrapped with the master
password, the wrapped private key and the encrypted items. The whole file is encrypted once more with a key kept in the
default vault, so the file alone gives nothing to guess the master password against and shows no names of servers or accounts.
"""
import base64
import hashlib
import hmac
import json
import os
import tempfile
import time
from datetime import datetime

import secret_broker as sb

VERSION = 2
# The MAC of the copy this process last wrote or accepted: a file swapped for another one while the tray runs is refused.
_LAST_MAC: dict[str, str] = {}


def path(account: str):
    return sb.STATE_DIR / "offline" / (hashlib.sha256(account.encode()).hexdigest()[:24] + ".json")


def _mac(user_key, body: dict) -> str:
    # Every field is authenticated on its own, but only a MAC over the whole file stops a field of one item being
    # pasted into another item that shares its key.
    key = hmac.new(user_key.mac, b"secret-broker offline copy\x01", hashlib.sha256).digest()
    text = json.dumps(body, sort_keys=True, ensure_ascii=False)
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def _seal(copy_key: bytes, account: str, body: dict) -> str:
    from Cryptodome.Cipher import AES

    cipher = AES.new(copy_key, AES.MODE_GCM)
    cipher.update(account.encode("utf-8"))
    data, tag = cipher.encrypt_and_digest(json.dumps(body, ensure_ascii=False).encode("utf-8"))
    return json.dumps({"v": VERSION, **{k: base64.b64encode(v).decode() for k, v in
                                        (("nonce", cipher.nonce), ("data", data), ("tag", tag))}})


def read(account: str, copy_key: bytes | None) -> dict | None:
    from Cryptodome.Cipher import AES

    if copy_key is None:
        return None
    try:
        outer = json.loads(path(account).read_text(encoding="utf-8"))
        if outer.get("v") != VERSION:
            return None
        cipher = AES.new(copy_key, AES.MODE_GCM, nonce=base64.b64decode(outer["nonce"]))
        cipher.update(account.encode("utf-8"))
        raw = json.loads(cipher.decrypt_and_verify(base64.b64decode(outer["data"]), base64.b64decode(outer["tag"])))
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        return None
    if not isinstance(raw, dict) or raw.get("account") != account \
            or not isinstance(raw.get("mac"), str) or not isinstance(raw.get("sync"), dict) \
            or not isinstance(raw.get("saved"), (int, float)) or not isinstance(raw.get("kdf"), dict) \
            or not isinstance(raw.get("key"), str) or not isinstance(raw.get("privateKey"), str) \
            or not isinstance(raw["sync"].get("ciphers"), list) or not isinstance(raw["sync"].get("profile"), dict):
        return None
    return raw


def checked(account: str, user_key, raw: dict | None) -> dict | None:
    """The copy, if it is the one written with this user key (and, while this process runs, the one it last saw)."""
    if raw is None:
        return None
    body = {k: v for k, v in raw.items() if k != "mac"}
    if not hmac.compare_digest(raw["mac"].encode(), _mac(user_key, body).encode()) \
            or _LAST_MAC.setdefault(account, raw["mac"]) != raw["mac"]:
        sb.audit(action="tampered", file=path(account).name, decision="ignored")
        return None
    return body


STABLE = ("id", "organizationId", "collectionIds", "revisionDate", "type", "key", "name", "notes", "login", "fields")


def digest(body: dict) -> str:
    """What the default vault remembers as the newest copy: the keys and every item's content and revision, but not the
    time of the sync nor fields a server may fill in anew with each answer (attachment links, permissions)."""
    sync = body["sync"]
    stable = {"account": body["account"], "kdf": body["kdf"], "key": body["key"], "privateKey": body["privateKey"],
              "organizations": sync["profile"].get("organizations"),
              "collections": sorted((c.get("id"), c.get("name")) for c in sync.get("collections") or []),
              "ciphers": sorted(([c.get(k) for k in STABLE] for c in sync["ciphers"]), key=lambda c: str(c[0]))}
    return hashlib.sha256(json.dumps(stable, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def build(account: str, session, data: dict, wanted: set[tuple[str, str]]) -> dict:
    """Keeps only the collections the registered vaults use: the rest of the account never reaches the disk."""
    import bitwarden as bw

    orgs = {oid for oid, name in session.orgs.items() if any(o == name for o, _c in wanted)}
    cols = [c for c in data.get("collections") or [] if c.get("organizationId") in orgs
            and (session.orgs[c["organizationId"]], bw.decrypt_str(session.org_keys[c["organizationId"]], c["name"])) in wanted]
    ids = {c["id"] for c in cols}
    profile = data.get("profile") or {}
    return {
        "account": account, "saved": time.time(), "kdf": session.kdf, "key": session.protected_key,
        "privateKey": session.protected_private_key,
        "sync": {
            "profile": {"id": profile.get("id"),
                        "organizations": [{"id": o["id"], "name": o.get("name"), "key": o.get("key")}
                                          for o in profile.get("organizations") or [] if o.get("id") in orgs]},
            "collections": cols,
            "ciphers": [c for c in data.get("ciphers") or [] if c.get("organizationId") in orgs
                        and ids & set(c.get("collectionIds") or []) and not c.get("deletedDate")],
        },
    }


def write(account: str, copy_key: bytes, user_key, body: dict) -> None:
    mac = _mac(user_key, body)
    target = path(account)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=target.name, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(_seal(copy_key, account, {**body, "mac": mac}))
    os.replace(tmp, target)
    _LAST_MAC[account] = mac


def drop(account: str) -> None:
    _LAST_MAC.pop(account, None)
    try:
        path(account).unlink()
    except OSError:
        pass


def status(account: str, copy_key: bytes | None) -> dict | None:
    raw = read(account, copy_key)
    if raw is None:
        try:
            # Not readable right now (the default vault is locked, or the copy belongs to another vault file).
            return {"saved": datetime.fromtimestamp(path(account).stat().st_mtime).isoformat(timespec="seconds"), "entries": None}
        except OSError:
            return None
    return {"saved": datetime.fromtimestamp(raw["saved"]).isoformat(timespec="seconds"), "entries": len(raw["sync"]["ciphers"])}
