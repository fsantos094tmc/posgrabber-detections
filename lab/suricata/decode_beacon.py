"""Responder tool: decode a captured beacon body using the key it carries in &val=.

From the source:
  common.c:57-72   _xor applies ALL key bytes to EACH data byte, so the effective key
                   is one byte: k0^k1^k2^k3^k4.
  common.c:74-110  with a Size*2 output buffer (GetOSInfo.c:245) a 1-byte value is
                   emitted as 2 base64 chars with no '=' padding.
  GetOSInfo.c:231  &val= is plain base64 of the key (not XORed).

Output may contain stolen cardholder data (&ump=), so that field is redacted by default.
Usage:  python -I decode_beacon.py body.txt        |  python -I decode_beacon.py --selftest
"""
import base64
import sys
from functools import reduce

SENSITIVE = {"ump"}


def b64(s):
    return base64.b64decode(s + "=" * (-len(s) % 4))


def fields(body):
    for part in body.strip().split("&"):
        name, _, value = part.partition("=")
        yield name, value


def decode(body, show_sensitive=False):
    parts = list(fields(body))
    key = b64(dict(parts)["val"])
    k = reduce(lambda a, c: a ^ c, key, 0)
    out = {"val": key.decode("latin-1")}
    for name, value in parts:
        if name == "val":
            continue
        plain = bytes(c ^ k for c in b64(value))
        if name in SENSITIVE and not show_sensitive:
            out[name] = f"<redacted {len(plain)} bytes>"
        else:
            out[name] = plain.decode("latin-1")
    return out


def selftest():
    # Synthetic values only. The encoder here is the textbook inverse of the facts above.
    key = b"abcde"
    k = reduce(lambda a, c: a ^ c, key, 0)

    def enc(text):
        s = base64.b64encode(bytes(c ^ k for c in text)).decode()
        return s[: len(text) * 2]  # reproduce the short-buffer truncation

    body = (f"page={enc(b'LAB-GUID')}&ump={enc(b'NOT-REAL-DATA')}&opt={enc(b'7')}"
            f"&view={enc(b'lab.exe')}&var={enc(b'Machines')}&val={base64.b64encode(key).decode()}")
    got = decode(body)
    want = {"val": "abcde", "page": "LAB-GUID", "ump": "<redacted 13 bytes>", "opt": "7",
            "view": "lab.exe", "var": "Machines"}
    assert got == want, got
    print("selftest passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        for name, value in decode(open(sys.argv[1]).read()).items():
            print(f"{name}: {value!r}")
