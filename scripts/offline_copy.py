"""On-disk copy of a Bitwarden account's last sync, kept as the server sent it (ciphertext), for reads while the server is down.

The file holds what an official Bitwarden client keeps while locked: the KDF settings, the user key wrapped with the master
password, the wrapped private key and the encrypted items. Nothing in it can be read without the master password.
"""
import hashlib
import hmac
import json
import os
import tempfile
import time
from datetime import datetime

import secret_broker as sb

VERSION = 1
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


def read(account: str) -> dict | None:
    try:
        raw = json.loads(path(account).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict) or raw.get("v") != VERSION or raw.get("account") != account \
            or not isinstance(raw.get("mac"), str) or not isinstance(raw.get("sync"), dict) \
            or not isinstance(raw.get("saved"), (int, float)) or not isinstance(raw.get("kdf"), dict) \
            or not isinstance(raw.get("key"), str) or not isinstance(raw.get("privateKey"), str) \
            or not isinstance(raw["sync"].get("ciphers"), list) or not isinstance(raw["sync"].get("profile"), dict):
        return None
    return raw


def checked(account: str, user_key, raw: dict | None = None) -> dict | None:
    """The copy, if it is the one written with this user key (and, while this process runs, the one it last saw)."""
    raw = raw or read(account)
    if raw is None:
        return None
    body = {k: v for k, v in raw.items() if k != "mac"}
    if not hmac.compare_digest(raw["mac"].encode(), _mac(user_key, body).encode()) \
            or _LAST_MAC.setdefault(account, raw["mac"]) != raw["mac"]:
        sb.audit(action="tampered", file=path(account).name, decision="ignored")
        return None
    return body


def save(account: str, session, data: dict, wanted: set[tuple[str, str]]) -> None:
    """Keeps only the collections the registered vaults use: the rest of the account never reaches the disk."""
    import bitwarden as bw

    orgs = {oid for oid, name in session.orgs.items() if any(o == name for o, _c in wanted)}
    cols = [c for c in data.get("collections") or [] if c.get("organizationId") in orgs
            and (session.orgs[c["organizationId"]], bw.decrypt_str(session.org_keys[c["organizationId"]], c["name"])) in wanted]
    ids = {c["id"] for c in cols}
    profile = data.get("profile") or {}
    body = {
        "v": VERSION, "account": account, "saved": time.time(), "kdf": session.kdf, "key": session.protected_key,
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
    mac = _mac(session.user_key, body)
    target = path(account)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=target.name, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps({**body, "mac": mac}, ensure_ascii=False))
    os.replace(tmp, target)
    _LAST_MAC[account] = mac


def drop(account: str) -> None:
    _LAST_MAC.pop(account, None)
    try:
        path(account).unlink()
    except OSError:
        pass


def status(account: str) -> dict | None:
    raw = read(account)
    if raw is None:
        return None
    return {"saved": datetime.fromtimestamp(raw["saved"]).isoformat(timespec="seconds"), "entries": len(raw["sync"]["ciphers"])}
