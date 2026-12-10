"""Compares Suricata's eve.json alerts with the expectation table in client.py."""
import ast
import json
import re
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
tree = ast.parse((here / "client.py").read_text())
expected = {}
for node in tree.body:
    if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "CASES":
        for key, value in zip(node.value.keys, node.value.values):
            sids = value.elts[2]
            expected[key.value] = set() if isinstance(sids, ast.Call) else ast.literal_eval(sids)

got = {name: set() for name in expected}
seen = set()
for line in Path(sys.argv[1]).read_text().splitlines():
    ev = json.loads(line)
    url = ev.get("http", {}).get("url", "")
    m = re.search(r"case=(\w+)", url)
    if ev["event_type"] == "http" and m:
        seen.add(m.group(1))
    if ev["event_type"] == "alert":
        if not m:
            print("unattributed alert:", ev["alert"]["signature_id"])
            sys.exit(2)
        got[m.group(1)].add(ev["alert"]["signature_id"])

failed = 0
for name, want in expected.items():
    ok = got[name] == want and name in seen
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:16} expected={sorted(want)} got={sorted(got[name])}"
          f"{'' if name in seen else '  (request not seen in capture)'}")
print(f"{len(expected) - failed}/{len(expected)} cases passed")
sys.exit(1 if failed else 0)
