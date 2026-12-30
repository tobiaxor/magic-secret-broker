"""Test of the tray's filter for repeated notifications.

Run: <venv python> -E -s tests/test_tray.py
"""
import os, sys, tempfile
from pathlib import Path

os.environ["SECRET_BROKER_STATE"] = tempfile.mkdtemp(prefix="sbtray-")
os.environ["SECRET_BROKER_LANG"] = "en"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import tray

results = []
def check(name, cond):
    results.append(bool(cond)); print(("PASS " if cond else "FAIL ") + name)

e = {"project": "C:/p", "secret": "G/A", "field": "password", "decision": "notified", "reason": "x"}
check("a read in the open five minutes gets a card", tray.wants_card({**e, "decision": "allow-all"}))
check("the program check gets none", not tray.wants_card({"action": "program", "requested": "G/A", "decision": "allow-all"}))
check("a standing approval gets none", not tray.wants_card({**e, "decision": "remembered"}))
f = tray.RepeatFilter()
check("first card is shown", f.allow(e, 100))
check("repeat is dropped", not f.allow(e, 101))
check("another reason is still a repeat", not f.allow({**e, "reason": "y"}, 102))
check("another field is shown", f.allow({**e, "field": "username"}, 102))
check("another secret is shown", f.allow({**e, "secret": "G/B"}, 102))
check("another project is shown", f.allow({**e, "project": "C:/q"}, 102))
save = {**e, "action": "set", "fields": ["password:overwrite"]}
check("every save is shown", f.allow(save, 102) and f.allow(save, 103))
check("dropped repeats do not extend the pause", f.allow(e, 110))
check("the pause starts again", not f.allow(e, 119))

sys.exit(0 if all(results) else 1)
