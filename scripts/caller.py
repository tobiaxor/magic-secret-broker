"""Which program is behind a request: the chain of parent processes, their signatures, and an identity to remember."""

import ctypes
import hashlib
import os
import re
import subprocess
import sys
from ctypes import wintypes

# Publisher (certificate organisation) -> allowed file names; None allows any program of that publisher.
TRUSTED = {
    "Anthropic, PBC": None,
    "OpenAI OpCo, LLC": None,
    "Google LLC": re.compile(r"(agy|antigravity.*)\.exe", re.I),
}
SHELLS = {"cmd.exe", "conhost.exe", "openconsole.exe", "sh.exe", "bash.exe", "dash.exe", "env.exe", "uv.exe", "uvx.exe"}
INTERPRETERS = re.compile(r"(python[\d.]*w?|py|pyw|pwsh|powershell|node|bun|deno|ruby|perl|php|wscript|cscript|mshta|java|javaw|"
                          r"dotnet|rundll32|cmd|sh|bash|dash|env|uv|uvx|conhost|openconsole)\.exe", re.I)
MAX_DEPTH = 32

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_nt = ctypes.WinDLL("ntdll")
_trust = ctypes.WinDLL("wintrust", use_last_error=True)
_crypt = ctypes.WinDLL("crypt32", use_last_error=True)
_shell = ctypes.WinDLL("shell32", use_last_error=True)
_H, _D, _P, _B = wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.BOOL


class _ENTRY(ctypes.Structure):
    _fields_ = [("dwSize", _D), ("cntUsage", _D), ("pid", _D), ("heap", ctypes.c_size_t), ("module", _D), ("threads", _D),
                ("ppid", _D), ("pri", wintypes.LONG), ("flags", _D), ("exe", wintypes.WCHAR * 260)]


class _UNICODE(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", ctypes.c_void_p)]


class _GUID(ctypes.Structure):
    _fields_ = [("a", _D), ("b", wintypes.WORD), ("c", wintypes.WORD), ("d", ctypes.c_ubyte * 8)]


class _FILE_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", _D), ("path", wintypes.LPCWSTR), ("hFile", _H), ("subject", _P)]


class _TRUST_DATA(ctypes.Structure):
    _fields_ = [("cbStruct", _D), ("policy", _P), ("sip", _P), ("ui", _D), ("revocation", _D), ("union", _D), ("file", _P),
                ("action", _D), ("state", _H), ("url", wintypes.LPCWSTR), ("flags", _D), ("context", _D), ("settings", _P)]


class _SGNR(ctypes.Structure):
    _fields_ = [("cbStruct", _D), ("verifyAsOf", wintypes.FILETIME), ("certs", _D), ("chain", _P)]


class _PCERT(ctypes.Structure):
    _fields_ = [("cbStruct", _D), ("cert", _P)]


for _fn, _args, _res in (
    (_k32.CreateToolhelp32Snapshot, [_D, _D], _H),
    (_k32.Process32FirstW, [_H, ctypes.POINTER(_ENTRY)], _B),
    (_k32.Process32NextW, [_H, ctypes.POINTER(_ENTRY)], _B),
    (_k32.OpenProcess, [_D, _B, _D], _H),
    (_k32.CloseHandle, [_H], _B),
    (_k32.GetProcessTimes, [_H] + [ctypes.POINTER(wintypes.FILETIME)] * 4, _B),
    (_k32.QueryFullProcessImageNameW, [_H, _D, wintypes.LPWSTR, ctypes.POINTER(_D)], _B),
    (_nt.NtQueryInformationProcess, [_H, ctypes.c_int, _P, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)], ctypes.c_long),
    (_trust.WinVerifyTrust, [_H, ctypes.POINTER(_GUID), _P], ctypes.c_long),
    (_trust.WTHelperProvDataFromStateData, [_H], _P),
    (_trust.WTHelperGetProvSignerFromChain, [_P, _D, _B, _D], ctypes.POINTER(_SGNR)),
    (_crypt.CertGetNameStringW, [_P, _D, _D, _P, wintypes.LPWSTR, _D], _D),
    (_shell.CommandLineToArgvW, [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)], ctypes.POINTER(wintypes.LPWSTR)),
    (_k32.LocalFree, [_P], _P),
    (_shell.SHGetFolderPathW, [_H, ctypes.c_int, _H, _D, wintypes.LPWSTR], ctypes.c_long),
):
    _fn.argtypes, _fn.restype = _args, _res


def publisher(path: str) -> str:
    """Organisation in the certificate of a valid embedded signature, else empty."""
    info = _FILE_INFO(ctypes.sizeof(_FILE_INFO), path, None, None)
    data = _TRUST_DATA(cbStruct=ctypes.sizeof(_TRUST_DATA), ui=2, revocation=0, union=1,
                       file=ctypes.cast(ctypes.pointer(info), _P), action=1, flags=0x1000)  # cache-only URL retrieval
    guid = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    try:
        if _trust.WinVerifyTrust(_H(-1), ctypes.byref(guid), ctypes.byref(data)) != 0:
            return ""
        prov = _trust.WTHelperProvDataFromStateData(data.state)
        signer = _trust.WTHelperGetProvSignerFromChain(prov, 0, False, 0) if prov else None
        if not signer or not signer.contents.certs:
            return ""
        cert = ctypes.cast(signer.contents.chain, ctypes.POINTER(_PCERT)).contents.cert
        oid = ctypes.create_string_buffer(b"2.5.4.10")
        buf = ctypes.create_unicode_buffer(256)
        _crypt.CertGetNameStringW(cert, 3, 0, ctypes.cast(oid, _P), buf, 256)  # CERT_NAME_ATTR_TYPE
        return buf.value
    finally:
        data.action = 2
        _trust.WinVerifyTrust(_H(-1), ctypes.byref(guid), ctypes.byref(data))


def _parents() -> dict[int, int]:
    snap = _k32.CreateToolhelp32Snapshot(0x2, 0)
    out: dict[int, int] = {}
    e = _ENTRY(dwSize=ctypes.sizeof(_ENTRY))
    try:
        more = _k32.Process32FirstW(snap, ctypes.byref(e))
        while more:
            out[e.pid] = e.ppid
            more = _k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        _k32.CloseHandle(snap)
    return out


def _command_line(h) -> str:
    size = wintypes.ULONG()
    _nt.NtQueryInformationProcess(h, 60, None, 0, ctypes.byref(size))
    if not size.value:
        return ""
    buf = ctypes.create_string_buffer(size.value)
    if _nt.NtQueryInformationProcess(h, 60, buf, size.value, ctypes.byref(size)) < 0:
        return ""
    s = _UNICODE.from_buffer(buf)
    return ctypes.wstring_at(s.Buffer, s.Length // 2) if s.Buffer else ""


def _process(pid: int) -> dict | None:
    h = _k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        t = [wintypes.FILETIME() for _ in range(4)]
        if not _k32.GetProcessTimes(h, *[ctypes.byref(x) for x in t]):
            return None
        buf = ctypes.create_unicode_buffer(32768)
        n = _D(32768)
        path = buf.value if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ""
        # An exited process that someone still holds a handle to opens fine but has no image.
        if not path:
            return None
        return {"pid": pid, "path": path, "name": os.path.basename(path), "started": t[0].dwHighDateTime << 32 | t[0].dwLowDateTime,
                "cmd": _command_line(h)}
    finally:
        _k32.CloseHandle(h)


def _program_files() -> str:
    """Asked of Windows: the tray may run without this variable, and the environment is the starter's to forge."""
    buf = ctypes.create_unicode_buffer(260)
    return buf.value if _shell.SHGetFolderPathW(None, 0x26, None, 0, buf) == 0 else ""


def _msys_parent(below: list[dict]) -> int | None:
    """A Git Bash exec replaces the Windows process, so the recorded Windows parent is gone; its own table knows the real one.
    It lists the program that was started, not the shell process left waiting for it."""
    ps = os.path.join(os.path.dirname(below[-1]["path"]), "ps.exe")
    root = _program_files().lower()
    if not root or not ps.lower().startswith(root + os.sep) or not os.path.isfile(ps):
        return None
    try:
        out = subprocess.run([ps, "-l"], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=5,
                             creationflags=0x08000000).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    rows = []
    for line in out.splitlines():
        # A one-letter status may precede the columns PID PPID PGID WINPID.
        cols = line.split()
        if cols and not cols[0].isdigit():
            cols = cols[1:]
        if len(cols) > 3 and all(c.isdigit() for c in cols[:4]):
            rows.append((cols[0], cols[1], cols[3]))
    windows = {pid: int(win) for pid, _ppid, win in rows}
    parent_of = {int(win): ppid for _pid, ppid, win in rows}
    known = {p["pid"] for p in below}
    for p in reversed(below):
        parent = windows.get(parent_of.get(p["pid"]))
        if parent and parent not in known:
            return parent
    return None


def chain(pid: int) -> list[dict]:
    """The process and its ancestors. A parent younger than its child only reuses the number of one that has exited."""
    parents = _parents()
    out: list[dict] = []
    seen = set()
    while pid and pid not in seen and len(out) < MAX_DEPTH:
        seen.add(pid)
        p = _process(pid)
        if p is None or (out and p["started"] > out[-1]["started"]):
            pid = _msys_parent(out) if out else None
            p = _process(pid) if pid and pid not in seen else None
            if p is None:
                break
            seen.add(pid)
        out.append(p)
        pid = parents.get(pid, 0)
    return out


# Keyed by process, not by file: the file's times can be forged, the pair (pid, start) cannot.
_publishers: dict[tuple[int, int], str] = {}


def _publisher_of(p: dict) -> str:
    key = (p["pid"], p["started"])
    if key not in _publishers:
        if len(_publishers) > 500:
            _publishers.clear()
        _publishers[key] = publisher(p["path"]) if p["path"] else ""
    return _publishers[key]


def is_trusted(p: dict) -> bool:
    org = _publisher_of(p)
    return org in TRUSTED and (TRUSTED[org] is None or bool(TRUSTED[org].fullmatch(p["name"])))


def _argv(cmd: str) -> list[str]:
    n = ctypes.c_int()
    arr = _shell.CommandLineToArgvW(cmd, ctypes.byref(n)) if cmd else None
    if not arr:
        return []
    try:
        return [arr[i] for i in range(n.value)]
    finally:
        _k32.LocalFree(arr)


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def identity(p: dict) -> str | None:
    """What a remembered answer is bound to; None when nothing stable says what the program will do (python -c, a bare shell)."""
    if not p["path"]:
        return None
    org = _publisher_of(p)
    try:
        parts = [p["path"].lower(), f"org:{org}" if org else f"sha256:{_sha(p['path'])}"]
        if INTERPRETERS.fullmatch(p["name"]):
            scripts = [a for a in _argv(p["cmd"])[1:] if os.path.isabs(a) and os.path.isfile(a)]
            if not scripts:
                return None
            parts += [p["cmd"], *(f"{a.lower()}={_sha(a)}" for a in scripts)]
    except OSError:
        return None
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


_HERE = os.path.dirname(os.path.abspath(__file__))
OWN_SCRIPT = os.path.normcase(os.path.join(_HERE, "secret_broker.py"))
OWN_LAUNCHER = os.path.normcase(os.path.join(os.path.dirname(_HERE), "bin", "secret-broker.exe"))


def _own_pythons() -> set[str]:
    exes = {sys.executable, getattr(sys, "_base_executable", None) or sys.executable}
    return {os.path.normcase(os.path.join(os.path.dirname(e), n)) for e in exes for n in ("python.exe", "pythonw.exe")}


def is_own(p: dict) -> bool:
    """The broker's own processes, by full path: a program that merely borrows the name must still be asked about."""
    path = os.path.normcase(p["path"])
    if path == OWN_LAUNCHER:
        return True
    if path not in _own_pythons():
        return False
    script = next((a for a in _argv(p["cmd"])[1:] if not a.startswith("-")), "")
    return os.path.isabs(script) and os.path.normcase(os.path.abspath(script)) in (OWN_SCRIPT, OWN_LAUNCHER)


class Caller:
    def __init__(self, pid: int):
        self.chain = chain(pid)
        self.agent = next((p for p in self.chain if is_trusted(p)), None)
        rest = [p for p in self.chain if not is_own(p)]
        # A bare shell only relays; the program behind it is the one to name, unless the shell is all there is.
        self.program = next((p for p in rest if p["name"].lower() not in SHELLS or identity(p)), rest[0] if rest else None)

    @property
    def id(self) -> str | None:
        return identity(self.program) if self.program else None

    @property
    def name(self) -> str:
        return self.program["name"] if self.program else "?"

    @property
    def path(self) -> str:
        return self.program["path"] if self.program else ""

    @property
    def publisher(self) -> str:
        return _publisher_of(self.program) if self.program else ""

    @property
    def command(self) -> str:
        return self.program["cmd"] if self.program else ""

    @property
    def trail(self) -> str:
        return " → ".join(p["name"] or "?" for p in reversed(self.chain))
