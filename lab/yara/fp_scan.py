"""Item B: false-positive run of posgrabber.yar over clean directories (read-only).

Reports (1) real rule hits, (2) what rule 1 would hit WITHOUT its MZ/filesize guard,
(3) near misses: how many unique / field / command strings clean files contain.

Usage:  python -I fp_scan.py OUT.json DIR [DIR ...]
"""
import collections
import json
import os
import re
import sys
from multiprocessing import Pool
from pathlib import Path

import yara

RULES = Path(__file__).resolve().parents[2] / "rules" / "posgrabber.yar"
GUARD = "uint16(0) == 0x5A4D and filesize < 1MB and"
MAX_BYTES = 300 * 1024 * 1024


def init():
    global real, unguarded, probe
    text = RULES.read_text()
    assert GUARD in text, "guard line changed; update fp_scan.py"
    real = yara.compile(source=text)
    unguarded = yara.compile(source=text.replace(GUARD, ""))
    strings = re.search(r"strings:(.*?)condition:", text, re.S).group(1)
    probe = yara.compile(source="rule probe { strings:" + strings + "condition: any of them }")


def scan(path):
    try:
        size = os.path.getsize(path)
        if size > MAX_BYTES:
            return {"path": path, "skipped": "too large"}
        with open(path, "rb") as fh:
            data = fh.read()
        r = {"path": path, "size": size, "mz": data[:2] == b"MZ", "i386": False}
        if r["mz"] and len(data) > 0x40:
            off = int.from_bytes(data[0x3C:0x40], "little")
            r["i386"] = data[off:off + 6] == b"PE\0\0\x4c\x01"
        r["hits"] = [m.rule for m in real.match(data=data, timeout=120)]
        r["unguarded"] = [m.rule for m in unguarded.match(data=data, timeout=120)
                          if m.rule == "POSGrabber_Strings_HighFidelity"]
        ids = {s.identifier for m in probe.match(data=data, timeout=120) for s in m.strings}
        r["u"] = sorted(ids & {"$mutex", "$regkey", "$wndcls", "$updmark"})
        r["f"] = sum(i.startswith("$f") for i in ids)
        r["c"] = sum(i.startswith("$c") for i in ids)
        return r
    except (OSError, yara.Error) as exc:
        return {"path": path, "skipped": type(exc).__name__}


def walk(roots):
    for root in roots:
        for base, _, files in os.walk(root):
            for name in files:
                yield os.path.join(base, name)


if __name__ == "__main__":
    out, roots = sys.argv[1], sys.argv[2:]
    summary = {}
    for root in roots:
        n = collections.Counter()
        hits, unguarded_hits, unique, f_dist, c_dist = [], [], [], collections.Counter(), collections.Counter()
        with Pool(max(1, os.cpu_count() - 2), initializer=init) as pool:
            for r in pool.imap_unordered(scan, walk([root]), chunksize=8):
                if "skipped" in r:
                    n["skipped_" + r["skipped"]] += 1
                    continue
                n["scanned"] += 1
                n["bytes"] += r["size"]
                n["mz"] += r["mz"]
                n["mz_under_1MB"] += r["mz"] and r["size"] < 1024 * 1024
                n["i386_under_200KB"] += r["i386"] and r["size"] < 200 * 1024
                f_dist[r["f"]] += 1
                c_dist[r["c"]] += 1
                if r["hits"]:
                    hits.append((r["path"], r["hits"]))
                if r["unguarded"]:
                    unguarded_hits.append(r["path"])
                if r["u"]:
                    unique.append((r["path"], r["u"]))
        summary[root] = {"counts": n, "rule_hits": hits, "unguarded_rule1_hits": unguarded_hits,
                         "files_with_unique_strings": unique,
                         "distinct_field_strings_per_file": dict(sorted(f_dist.items())),
                         "distinct_command_strings_per_file": dict(sorted(c_dist.items()))}
        Path(out).write_text(json.dumps(summary, indent=1))
        print(root, json.dumps(summary[root], indent=1)[:4000], flush=True)
