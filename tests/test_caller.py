"""Who is asking: process chains, signatures and remembered identities.

Run: <venv python> -E -s tests/test_caller.py  (Windows)
"""
import os, subprocess, sys, tempfile
from pathlib import Path

SCRIPTS = str(Path(__file__).resolve().parents[1] / "scripts")
sys.path.insert(0, SCRIPTS)
import caller

work = Path(tempfile.mkdtemp(prefix="sbcaller-"))
results = []


def check(name, cond):
    results.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name)


system = os.environ["SystemRoot"]
me = caller.chain(os.getpid())
check("own process first", me[0]["pid"] == os.getpid() and me[0]["path"])
check("no parent younger than its child", all(a["started"] >= b["started"] for a, b in zip(me, me[1:])))
check("an unused pid gives an empty chain", caller.chain(0x7FFFFFF0) == [] and caller.Caller(0x7FFFFFF0).program is None)

plain = work / "claude.exe"
plain.write_bytes(Path(sys.executable).read_bytes() + b"x")
check("a file named claude.exe is not trusted", not caller.is_trusted({"pid": -1, "started": 1, "path": str(plain), "name": "claude.exe"}))
real = caller._publisher_of
orgs = {}
caller._publisher_of = lambda p: orgs.get(p["path"], "")
P = lambda path, cmd="": {"pid": 1, "started": 1, "path": path, "name": os.path.basename(path), "cmd": cmd}
orgs = {r"C:\a\claude.exe": "Anthropic, PBC", r"C:\a\chrome.exe": "Google LLC", r"C:\a\agy.exe": "Google LLC", r"C:\a\x.exe": "Anthropic PBC"}
check("Anthropic trusted", caller.is_trusted(P(r"C:\a\claude.exe")))
check("agy trusted, Chrome not", caller.is_trusted(P(r"C:\a\agy.exe")) and not caller.is_trusted(P(r"C:\a\chrome.exe")))
check("a similar publisher is not trusted", not caller.is_trusted(P(r"C:\a\x.exe")))
check("a renamed Google program is not trusted", not caller.is_trusted(P(r"C:\a\agy.exe.exe")))

py = P(sys.executable)
script = work / "job.py"
script.write_text("print(1)")
cmd = f'"{sys.executable}" "{script}" run'
first = caller.identity({**py, "cmd": cmd})
check("script has an identity", first)
check("same script, same identity", caller.identity({**py, "cmd": cmd}) == first)
check("other arguments, other identity", caller.identity({**py, "cmd": cmd + " more"}) != first)
script.write_text("print(2)")
check("changed script, other identity", caller.identity({**py, "cmd": cmd}) != first)
check("inline code cannot be remembered", caller.identity({**py, "cmd": f'"{sys.executable}" -c "print(1)"'}) is None)
check("relative script cannot be remembered", caller.identity({**py, "cmd": "python job.py"}) is None)
pwsh = P(str(work / "pwsh.exe"))
check("bare shell cannot be remembered", caller.identity(pwsh) is None)
exe = work / "tool.exe"
exe.write_bytes(b"one")
one = caller.identity(P(str(exe)))
exe.write_bytes(b"two")
check("changed unsigned program, other identity", one and caller.identity(P(str(exe))) != one)
launcher = P(caller.OWN_LAUNCHER, "secret-broker  get X")
check("the broker's launcher is never the program asking", caller.is_own(launcher))
check("so is its python", caller.is_own({**py, "cmd": f'"{sys.executable}" -E -s "{caller.OWN_SCRIPT}" get X'}))
check("a namesake elsewhere is not the broker", not caller.is_own(P(str(work / "secret-broker.exe"), "secret-broker get X")))
check("a script given our path as an argument is not the broker",
      not caller.is_own({**py, "cmd": f'"{sys.executable}" "{script}" "{caller.OWN_SCRIPT}"'}))
check("another python running our script name is not the broker",
      not caller.is_own(P(str(work / "python.exe"), f'python "{caller.OWN_SCRIPT}"')))
caller._publisher_of = real

code = f"import sys,os;sys.path.insert(0,{SCRIPTS!r});import caller;c=caller.Caller(os.getpid());print(len(c.chain),[p['pid'] for p in c.chain])"
out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout
check("a child sees this process above it", str(os.getpid()) in out)
bash = Path(os.environ["ProgramFiles"]) / "Git" / "bin" / "bash.exe"
if bash.exists():
    f = work / "c.py"
    f.write_text(code.replace("'", '"') if "'" not in SCRIPTS else code)
    out = subprocess.run([str(bash), "-c", f'bash -c "exec \'{Path(sys.executable).as_posix()}\' \'{f.as_posix()}\'"'],
                         capture_output=True, text=True).stdout
    bare = {k: v for k, v in os.environ.items() if k.upper() not in ("PROGRAMFILES", "PROGRAMW6432")}
    inner = f"exec '{Path(sys.executable).as_posix()}' '{f.as_posix()}'"
    out2 = subprocess.run([str(bash), "-c", f'bash -c "{inner}"'], capture_output=True, text=True, env=bare).stdout
    check("and without ProgramFiles in the environment", str(os.getpid()) in out2)
    check(f"chain survives a Git Bash exec ({out.strip()})", str(os.getpid()) in out)

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
