"""Sends synthetic test requests. Raw sockets keep the header bytes exact
(HttpInteract.c:74 sends 'Content-Type:' with no space after the colon).

Each case has its own URI tag and TCP connection so alerts can be attributed.
"""
import socket
import sys
import time
from pathlib import Path

SERVER = sys.argv[1]
FALLBACK_UA = "Mozilla/4.0(compatible; MSIE 7.0b; Windows NT 6.0)"  # HttpInteract.c:38
NORMAL_UA = "Mozilla/5.0 (lab)"

beacon = Path("/fixtures/beacon_body.txt").read_text().strip()
head, val = beacon.split("&val=")
page, rest = head.split("&opt=")
tail = beacon[len(page):]  # &opt=...&view=...&var=...&val=...

profile = "&unm=QUJD&cnm=REVG&query=R0hJ&spec=SktM"  # order: GetOSInfo.c:216-222
short_opt = "&opt=QU" + tail[tail.index("&view="):]  # 1-digit idle time: 2 chars, no '='

# name: (body, user_agent, expected SIDs)
CASES = {
    "positive": (beacon, NORMAL_UA, {1000001, 1000002}),
    "with_ump": (page + "&ump=QUJDREVG" + tail, NORMAL_UA, {1000001, 1000002}),
    "short_opt": (page + short_opt, NORMAL_UA, {1000001, 1000002}),
    "first_contact": (page + profile + tail, NORMAL_UA, {1000001, 1000002, 1000003}),
    "nocookie": (beacon, NORMAL_UA, {1000001}),
    "second_cookie": (beacon, NORMAL_UA, {1000001, 1000002}),
    "lookalike_cookie": (beacon, NORMAL_UA, {1000001}),
    "neg_val10": (head + "&val=abcdefghi=", NORMAL_UA, set()),
    "neg_val12": (head + "&val=YWJjZGVmZw==", NORMAL_UA, set()),
    "neg_order": (page + "&val=" + val + "&opt=" + rest, NORMAL_UA, set()),
    "neg_trailing": (beacon + "&x=1", NORMAL_UA, set()),
    "neg_benign_form": ("page=2&sort=name&view=list", NORMAL_UA, set()),
    "ua_only": ("a=1", FALLBACK_UA, {1000004}),
}


def send(name, body, ua):
    req = (
        f"POST /images/logo/header.php?case={name} HTTP/1.1\r\n"
        f"Host: lab.invalid\r\n"
        f"User-Agent: {ua}\r\n"
        "Content-Type:application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
        f"{body}"
    ).encode()
    with socket.create_connection((SERVER, 80), timeout=5) as s:
        s.sendall(req)
        while s.recv(4096):
            pass


for name, (body, ua, _) in CASES.items():
    send(name, body, ua)
    time.sleep(0.2)
print("sent", len(CASES), "cases")
