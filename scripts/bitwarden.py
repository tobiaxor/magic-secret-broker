"""Minimal Bitwarden/Vaultwarden client: key derivation, EncString, login, sync and cipher writes."""
import base64, hashlib, hmac, json, os, time, urllib.error, urllib.parse, urllib.request, uuid

from Cryptodome.Cipher import AES, PKCS1_OAEP
from Cryptodome.Hash import SHA1, SHA256
from Cryptodome.PublicKey import RSA
from Cryptodome.Util.Padding import pad, unpad

TIMEOUT = 20
SSL_CONTEXT = None  # tests only: trust a throwaway CA
DEVICE_TYPE = 6  # WindowsDesktop; the server shows it in the account's device list


class BitwardenError(Exception):
    def __init__(self, msg: str, status: int = 0):
        super().__init__(msg)
        self.status = status


class TwoFactorRequired(BitwardenError):
    def __init__(self, providers: list[int]):
        super().__init__("two-step login required")
        self.providers = providers


class Stale(BitwardenError):
    pass


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


class SymKey:
    def __init__(self, enc: bytes, mac: bytes):
        self.enc, self.mac = enc, mac

    @classmethod
    def from_bytes(cls, raw: bytes) -> "SymKey":
        if len(raw) != 64:
            raise BitwardenError(f"unexpected symmetric key length {len(raw)}")
        return cls(raw[:32], raw[32:])

    @classmethod
    def generate(cls) -> "SymKey":
        return cls.from_bytes(os.urandom(64))

    def raw(self) -> bytes:
        return self.enc + self.mac


def _hkdf_expand(prk: bytes, info: bytes) -> bytes:
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def master_key(password: str, email: str, kdf: dict) -> bytes:
    salt = email.strip().lower().encode()
    if kdf.get("kdf", 0) == 0:
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(kdf["kdfIterations"]), 32)
    from argon2.low_level import Type, hash_secret_raw
    return hash_secret_raw(password.encode(), hashlib.sha256(salt).digest(), time_cost=int(kdf["kdfIterations"]),
                           memory_cost=int(kdf["kdfMemory"]) * 1024, parallelism=int(kdf["kdfParallelism"]),
                           hash_len=32, type=Type.ID)


def password_hash(mkey: bytes, password: str) -> str:
    return _b64(hashlib.pbkdf2_hmac("sha256", mkey, password.encode(), 1, 32))


def stretch(mkey: bytes) -> SymKey:
    return SymKey(_hkdf_expand(mkey, b"enc"), _hkdf_expand(mkey, b"mac"))


def encrypt(key: SymKey, data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    iv = os.urandom(16)
    ct = AES.new(key.enc, AES.MODE_CBC, iv).encrypt(pad(data, 16))
    mac = hmac.new(key.mac, iv + ct, hashlib.sha256).digest()
    return f"2.{_b64(iv)}|{_b64(ct)}|{_b64(mac)}"


def decrypt(key: SymKey, s: str) -> bytes:
    kind, _, body = s.partition(".")
    if kind != "2":
        raise BitwardenError(f"unsupported symmetric EncString type {kind}")
    iv, ct, mac = (_unb64(p) for p in body.split("|"))
    if not hmac.compare_digest(mac, hmac.new(key.mac, iv + ct, hashlib.sha256).digest()):
        raise BitwardenError("EncString MAC mismatch")
    return unpad(AES.new(key.enc, AES.MODE_CBC, iv).decrypt(ct), 16)


def decrypt_str(key: SymKey, s: str | None) -> str | None:
    return None if s is None else decrypt(key, s).decode()


def rsa_decrypt(private_der: bytes, s: str) -> bytes:
    kind, _, body = s.partition(".")
    hashes = {"3": SHA256, "4": SHA1, "6": SHA1}
    if kind not in hashes:
        raise BitwardenError(f"unsupported asymmetric EncString type {kind}")
    return PKCS1_OAEP.new(RSA.import_key(private_der), hashAlgo=hashes[kind]).decrypt(_unb64(body.split("|")[0]))


def rsa_encrypt(public_der: bytes, data: bytes) -> str:
    return "4." + _b64(PKCS1_OAEP.new(RSA.import_key(public_der), hashAlgo=SHA1).encrypt(data))


def new_keypair(key: SymKey) -> tuple[bytes, str]:
    """(public SPKI DER, private PKCS#8 DER encrypted with key)."""
    k = RSA.generate(2048)
    return k.publickey().export_key("DER"), encrypt(key, k.export_key("DER", pkcs=8))


def _camel(o):
    if isinstance(o, dict):
        return {(k[:1].lower() + k[1:]): _camel(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_camel(v) for v in o]
    return o


ACCESS_REFUSED = ("Cloudflare Access refused the request (a sign-in page instead of the server); check the vault's "
                  "Access service token")


class Session:
    """A logged-in account: tokens plus the decrypted user key, private key and organization keys."""

    def __init__(self, base: str, email: str, device_id: str, headers: dict | None = None):
        self.base = base.rstrip("/")
        self.extra_headers = dict(headers or {})
        self.email = email
        self.device_id = device_id
        self.access_token = ""
        self.refresh_token = ""
        self.expires = 0.0
        self.user_key: SymKey | None = None
        self.private_key: bytes | None = None
        self.public_key: bytes | None = None
        self.org_keys: dict[str, SymKey] = {}
        self.orgs: dict[str, str] = {}
        self.user_id = ""
        self.kdf: dict | None = None
        self.protected_key = self.protected_private_key = ""
        self.offline = False
        self.timeout = TIMEOUT

    def _request(self, method: str, path: str, body=None, form: dict | None = None, auth: bool = True):
        # Cloudflare's Browser Integrity Check answers urllib's default User-Agent with 403 (error 1010).
        headers = {"Accept": "application/json", "Device-Type": str(DEVICE_TYPE), "User-Agent": "secret-broker",
                   "Bitwarden-Client-Name": "cli", "Bitwarden-Client-Version": "2026.10.0"}
        headers.update(self.extra_headers)
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json; charset=utf-8"
        if auth:
            if time.time() > self.expires - 60 and self.refresh_token:
                self._refresh()
            headers["Authorization"] = "Bearer " + self.access_token
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=SSL_CONTEXT) as r:
                raw = r.read()
                if urllib.parse.urlsplit(r.geturl()).netloc != urllib.parse.urlsplit(self.base).netloc:
                    raise BitwardenError(f"{method} {path}: {ACCESS_REFUSED}", 403)
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                err = _camel(json.loads(raw or b"{}"))
            except ValueError:
                err = {}
                if e.code in (401, 403) and (b"cloudflareaccess" in raw.lower() or e.headers.get("cf-access-domain")):
                    raise BitwardenError(f"{method} {path}: HTTP {e.code}: {ACCESS_REFUSED}", e.code) from None
            if "twoFactorProviders" in err or "twoFactorProviders2" in err:
                raise TwoFactorRequired([int(p) for p in err.get("twoFactorProviders") or []]) from None
            msg = (err.get("errorModel") or {}).get("message") or err.get("message") \
                or err.get("error_description") or err.get("error") or raw[:200].decode(errors="replace")
            if "out of date" in str(msg):
                raise Stale(str(msg), e.code) from None
            raise BitwardenError(f"{method} {path}: HTTP {e.code}: {msg}", e.code) from None
        except OSError as e:  # URLError, and the bare TimeoutError of a server that connects but does not answer
            raise BitwardenError(f"{method} {path}: {getattr(e, 'reason', e)}") from None
        return _camel(json.loads(raw)) if raw else None

    def prelogin(self) -> dict:
        return self._request("POST", "/identity/accounts/prelogin", {"email": self.email}, auth=False)

    def login(self, password: str, two_factor: tuple[int, str] | None = None, remember_token: str | None = None) -> str | None:
        """Returns a two-step 'remember' token when the server issued one."""
        kdf = self.prelogin()
        mkey = master_key(password, self.email, kdf)
        form = {"grant_type": "password", "username": self.email, "password": password_hash(mkey, password),
                "scope": "api offline_access", "client_id": "cli", "deviceType": str(DEVICE_TYPE),
                "deviceIdentifier": self.device_id, "deviceName": "secret-broker"}
        if two_factor:
            form.update(twoFactorProvider=str(two_factor[0]), twoFactorToken=two_factor[1], twoFactorRemember="1")
        elif remember_token:
            form.update(twoFactorProvider="5", twoFactorToken=remember_token)
        tok = self._request("POST", "/identity/connect/token", form=form, auth=False)
        self._take_tokens(tok)
        self.user_key = SymKey.from_bytes(decrypt(stretch(mkey), tok["key"]))
        self.private_key = decrypt(self.user_key, tok["privateKey"])
        self.kdf = {k: kdf.get(k) for k in ("kdf", "kdfIterations", "kdfMemory", "kdfParallelism")}
        self.protected_key, self.protected_private_key = tok["key"], tok["privateKey"]
        return tok.get("twoFactorToken")

    def unlock_offline(self, password: str, kdf: dict, protected_key: str, protected_private_key: str) -> None:
        """Keys from a saved login answer instead of the server; a wrong password fails the MAC of the wrapped user key."""
        user_key = SymKey.from_bytes(decrypt(stretch(master_key(password, self.email, kdf)), protected_key))
        self.private_key = decrypt(user_key, protected_private_key)
        self.user_key = user_key
        self.offline = True

    def _take_tokens(self, tok: dict) -> None:
        self.access_token = tok["access_token"]
        self.refresh_token = tok.get("refresh_token") or self.refresh_token
        self.expires = time.time() + int(tok.get("expires_in", 3600))

    def _refresh(self) -> None:
        tok = self._request("POST", "/identity/connect/token", form={
            "grant_type": "refresh_token", "client_id": "cli", "refresh_token": self.refresh_token}, auth=False)
        self._take_tokens(tok)

    def sync(self) -> dict:
        data = self._request("GET", "/api/sync?excludeDomains=true")
        self.take_profile(data["profile"])
        return data

    def take_profile(self, prof: dict) -> None:
        self.user_id = prof["id"]
        self.org_keys.clear()
        self.orgs.clear()
        for o in prof.get("organizations") or []:
            if o.get("key"):
                self.org_keys[o["id"]] = SymKey.from_bytes(rsa_decrypt(self.private_key, o["key"]))
                self.orgs[o["id"]] = o.get("name") or o["id"]

    def key_for(self, org_id: str | None) -> SymKey:
        if org_id:
            if org_id not in self.org_keys:
                raise BitwardenError(f"no key for organization {org_id}")
            return self.org_keys[org_id]
        return self.user_key

    def item_key(self, cipher: dict) -> SymKey:
        base = self.key_for(cipher.get("organizationId"))
        return SymKey.from_bytes(decrypt(base, cipher["key"])) if cipher.get("key") else base

    def create_cipher(self, cipher: dict, collection_ids: list[str] | None = None) -> dict:
        cipher = dict(cipher, encryptedFor=self.user_id)
        if cipher.get("organizationId"):
            return self._request("POST", "/api/ciphers/create", {"cipher": cipher, "collectionIds": collection_ids or []})
        return self._request("POST", "/api/ciphers", cipher)

    def update_cipher(self, cipher_id: str, cipher: dict) -> dict:
        return self._request("PUT", f"/api/ciphers/{cipher_id}", dict(cipher, encryptedFor=self.user_id))

    def trash_cipher(self, cipher_id: str) -> None:
        self._request("PUT", f"/api/ciphers/{cipher_id}/delete")

    def restore_cipher(self, cipher_id: str) -> dict:
        return self._request("PUT", f"/api/ciphers/{cipher_id}/restore")

    def purge_cipher(self, cipher_id: str) -> None:
        self._request("DELETE", f"/api/ciphers/{cipher_id}")

    def create_collection(self, org_id: str, name: str) -> dict:
        return self._request("POST", f"/api/organizations/{org_id}/collections",
                             {"name": encrypt(self.org_keys[org_id], name), "groups": [], "users": []})

    def create_organization(self, name: str) -> str:
        org_key = SymKey.generate()
        pub, priv = new_keypair(org_key)
        if self.public_key is None:
            self.public_key = RSA.import_key(self.private_key).publickey().export_key("DER")
        res = self._request("POST", "/api/organizations", {
            "name": name, "billingEmail": self.email, "planType": 0,
            "key": rsa_encrypt(self.public_key, org_key.raw()),
            "keys": {"publicKey": _b64(pub), "encryptedPrivateKey": priv},
            "collectionName": encrypt(org_key, "Default collection")})
        self.org_keys[res["id"]] = org_key
        return res["id"]


def register(base: str, email: str, password: str, iterations: int = 600000) -> None:
    """Create an account (setup and tests only; the server must allow sign-ups or invitations)."""
    kdf = {"kdf": 0, "kdfIterations": iterations}
    mkey = master_key(password, email, kdf)
    user_key = SymKey.generate()
    pub, priv = new_keypair(user_key)
    s = Session(base, email, str(uuid.uuid4()))
    # Without SMTP the server answers with the verification token itself.
    token = s._request("POST", "/identity/accounts/register/send-verification-email",
                       {"email": email, "name": email.split("@")[0], "receiveMarketingEmails": False}, auth=False)
    s._request("POST", "/identity/accounts/register/finish", {
        "email": email, "emailVerificationToken": token, "masterPasswordHash": password_hash(mkey, password),
        "masterPasswordHint": None, "userSymmetricKey": encrypt(stretch(mkey), user_key.raw()),
        "userAsymmetricKeys": {"publicKey": _b64(pub), "encryptedPrivateKey": priv},
        "kdf": 0, "kdfIterations": iterations}, auth=False)
