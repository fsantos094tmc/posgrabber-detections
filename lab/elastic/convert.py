"""Sigma -> Elastic detection rules (Lucene and case-insensitive ES|QL), written to converted/.

Usage:  lab/.venv/Scripts/python -I lab/elastic/convert.py
"""
import json
from pathlib import Path

import yaml
from sigma.backends.elasticsearch import ESQLBackend, LuceneBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.pipeline import ProcessingPipeline

HERE = Path(__file__).resolve().parent
RULES = HERE.parents[1] / "rules"
OUT = HERE / "converted"
INDEX = "logs-windows.sysmon_operational-*"
RISK = {"informational": 1, "low": 21, "medium": 47, "high": 73, "critical": 99}


class CaselessESQL(ESQLBackend):
    """Sigma matching is case-insensitive; ES|QL is not. Lower-case both sides."""

    def escape_and_quote_field(self, field_name):
        return f"to_lower({super().escape_and_quote_field(field_name)})"

    def convert_value_str(self, s, state, *args, **kwargs):
        return super().convert_value_str(s, state, *args, **kwargs).lower()


def pipeline():
    fixups = ProcessingPipeline.from_yaml((HERE / "elastic_fixups.yml").read_text())
    return sysmon_pipeline() + ecs_windows() + fixups


def base(uid, name, description, level):
    return {"rule_id": uid, "name": name, "description": description.strip(),
            "severity": "low" if level == "informational" else level, "risk_score": RISK[level],
            "tags": ["posgrabber-lab"], "interval": "1m", "from": "now-15m",
            "max_signals": 200, "enabled": False}


def main():
    OUT.mkdir(exist_ok=True)
    rules = []
    for source in ("sigma_host_artifacts.yml", "sigma_behavioral.yml"):
        for doc in yaml.safe_load_all((RULES / source).read_text(encoding="utf-8")):
            if "correlation" in doc:
                continue  # hand-written below: as ES|QL and as a threshold rule
            for lang, backend in (("lucene", LuceneBackend), ("esql", CaselessESQL)):
                collection = SigmaCollection.from_yaml(yaml.safe_dump(doc))
                query, = backend(pipeline()).convert(collection)
                r = base(f"posg-{doc['id'][-4:]}-{lang}", f"POSG {doc['id'][-4:]} [{lang}] {doc['title']}",
                         doc["description"], doc["level"])
                if lang == "lucene":
                    r.update(type="query", language="lucene", index=[INDEX], query=query)
                else:
                    assert query.startswith("from * "), query[:40]
                    query = f"from {INDEX} " + query[len("from * "):]
                    r.update(type="esql", language="esql", query=query)
                rules.append(r)

    corr = base("posg-0104-esql", "POSG 0104 [esql] iexplore reads >=10 processes in a 2m bucket",
                "value_count correlation, fixed 2-minute buckets.", "high")
    corr.update(type="esql", language="esql", query=(HERE / "correlation_vmread.esql").read_text())
    thr = base("posg-0104-threshold", "POSG 0104 [threshold] iexplore reads >=10 processes in 2m",
               "value_count correlation, 2-minute lookback evaluated every minute.", "high")
    thr.update({"type": "threshold", "language": "lucene", "index": [INDEX], "from": "now-120s",
                "query": next(r["query"] for r in rules if r["rule_id"] == "posg-0103-lucene"),
                "threshold": {"field": ["host.name", "process.executable"], "value": 1,
                              "cardinality": [{"field": "winlog.event_data.TargetImage", "value": 10}]}})
    post = base("posg-0002-postfilter", "POSG 0002 [postfilter] Run key folder name == exe name",
                "Infect.c:58-63: AppData/<x>/<x>.exe where x is 5 lowercase letters.", "high")
    post.update(type="esql", language="esql", query=(HERE / "postfilter_runkey.esql").read_text())
    rules += [corr, thr, post]

    for r in rules:
        (OUT / f"{r['rule_id']}.json").write_text(json.dumps(r, indent=2) + "\n")
    (OUT / "all_rules.ndjson").write_text("".join(json.dumps(r) + "\n" for r in rules))
    print("wrote", len(rules), "rules to", OUT)
    for r in rules:
        if r["rule_id"] in ("posg-0102-lucene", "posg-0004-esql"):
            print(r["rule_id"], "::", r["query"])


if __name__ == "__main__":
    main()
