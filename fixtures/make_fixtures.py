"""
Builds SAFE test fixtures for the detection rules. Nothing here is malware.

1. fixtures/posg_strings_positive.bin  - MZ-prefixed blob holding the family strings (YARA positive)
2. fixtures/benign_negative.bin        - MZ-prefixed blob with common words (YARA negative)
3. fixtures/beacon_body.txt            - a synthetic POST body with the same *shape* as a beacon,
                                         built from random bytes (Suricata positive)

Run:  python -I make_fixtures.py
"""
import base64
import os
import random
import string
from pathlib import Path

out = Path(__file__).resolve().parent

FAMILY_STRINGS = [
    b"WindowsResilienceServiceMutex",
    b"Software\\Resilience Software",
    b"DetectShutdownClass",
    b"UpdateMutex:",
    b"page=", b"&ump=", b"&opt=", b"&unm=", b"&cnm=", b"&view=",
    b"&spec=", b"&query=", b"&val=", b"&var=",
    b"download-", b"update-", b"checkin:", b"scanin:", b"uninstall",
    b"LowRiskFileTypes", b".exe;.bat;.reg;.vbs;",
]


def blob(parts):
    # 'MZ' header so uint16(0)==0x5A4D passes; padding keeps it small.
    return b"MZ" + b"\x00" * 62 + b"\x00".join(parts) + b"\x00" * 64


(out / "posg_strings_positive.bin").write_bytes(blob(FAMILY_STRINGS))
(out / "benign_negative.bin").write_bytes(blob([b"hello", b"world", b"page", b"download"]))


def b64_random(n):
    return base64.b64encode(os.urandom(n)).decode()


key = "".join(random.choice(string.ascii_lowercase) for _ in range(5))
body = (
    f"page={b64_random(27)}"
    f"&opt={b64_random(3)}"
    f"&view={b64_random(120)}"
    f"&var={b64_random(6)}"
    f"&val={base64.b64encode(key.encode()).decode()}"
)
(out / "beacon_body.txt").write_text(body)
print("wrote fixtures to", out)
print("val field length check:", len(base64.b64encode(key.encode())), "(expect 8)")
