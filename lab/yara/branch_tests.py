"""Positive and near-miss tests for each condition branch of POSGrabber_Strings_HighFidelity."""
import sys
from pathlib import Path

import yara

det = Path(__file__).resolve().parents[2]
rules = yara.compile(filepath=str(det / "rules" / "posgrabber.yar"))

U = [b"WindowsResilienceServiceMutex", b"Software\\Resilience Software"]  # Config.h:6, Globals.h:94
F = [b"page=", b"&ump=", b"&opt=", b"&unm=", b"&cnm=", b"&view=", b"&spec=", b"&query="]  # Globals.h:109-118
C = [b"download-", b"update-", b"checkin:", b"scanin:"]  # Globals.h:127-130
W = [b"LowRiskFileTypes", b".exe;.bat;.reg;.vbs;"]  # Infect.c:126,13


def blob(parts, mz=True, pad=0):
    return (b"MZ" if mz else b"ZZ") + bytes(62) + b"\0".join(parts) + bytes(64 + pad)


CASES = [
    ("branch1: 2 unique", blob(U), True),
    ("branch1 near-miss: 1 unique", blob(U[:1]), False),
    ("branch2: 1 unique + 7 fields", blob(U[:1] + F[:7]), True),
    ("branch2 near-miss: 6 fields", blob(U[:1] + F[:6]), False),
    ("branch3: 8 f + 4 c + warnings", blob(F + C + W), True),
    ("branch3 near-miss: 7 f", blob(F[:7] + C + W), False),
    ("branch3 near-miss: 3 c", blob(F + C[:3] + W), False),
    ("branch3 near-miss: no $ext", blob(F + C + W[:1]), False),
    ("guard: no MZ", blob(U, mz=False), False),
    ("guard: >= 1MB", blob(U, pad=1024 * 1024), False),
]

failed = 0
for name, data, want in CASES:
    got = "POSGrabber_Strings_HighFidelity" in [m.rule for m in rules.match(data=data)]
    failed += got != want
    print(f"{'PASS' if got == want else 'FAIL'}  {name:34} match={got}")
for fixture, want in (("posg_strings_positive.bin", True), ("benign_negative.bin", False)):
    got = bool(rules.match(str(det / "fixtures" / fixture)))
    failed += got != want
    print(f"{'PASS' if got == want else 'FAIL'}  {fixture:34} match={got}")
sys.exit(1 if failed else 0)
