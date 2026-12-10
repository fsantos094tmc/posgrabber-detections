"""Tiny stdlib client for the local lab stack (127.0.0.1 only)."""
import base64
import json
import urllib.error
import urllib.request

ES = "http://127.0.0.1:9200"
KB = "http://127.0.0.1:5601"
AUTH = "Basic " + base64.b64encode(b"elastic:lab-only-elastic").decode()  # see docker-compose.yml
DATASET = "windows.sysmon_operational"
INDEX = f"logs-{DATASET}-posglab"


def call(base, method, path, body=None, ok=(200, 201)):
    if isinstance(body, str):  # NDJSON
        data, ctype = body.encode(), "application/x-ndjson"
    else:
        data, ctype = None if body is None else json.dumps(body).encode(), "application/json"
    req = urllib.request.Request(base + path, data=data, method=method, headers={
        "Authorization": AUTH, "Content-Type": ctype, "kbn-xsrf": "lab",
        "elastic-api-version": "2023-10-31"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    out = json.loads(raw) if raw else {}
    if ok and status not in ok:
        raise RuntimeError(f"{method} {path} -> {status}: {json.dumps(out)[:600]}")
    return out


def es(method, path, body=None, **kw):
    return call(ES, method, path, body, **kw)


def kb(method, path, body=None, **kw):
    return call(KB, method, path, body, **kw)


def sysmon_pipeline_id():
    ids = [k for k in es("GET", f"/_ingest/pipeline/logs-{DATASET}-*") if k.count("-") == 2]
    assert len(ids) == 1, ids
    return ids[0]


def raw_event(event_id, data, timestamp, computer="LAB-POS01", labels=None):
    """A Sysmon event as Winlogbeat/Elastic Agent hands it to the ingest pipeline."""
    return {
        "@timestamp": timestamp,
        "data_stream": {"type": "logs", "dataset": DATASET, "namespace": "posglab"},
        "labels": labels or {},
        "winlog": {"channel": "Microsoft-Windows-Sysmon/Operational",
                   "provider_name": "Microsoft-Windows-Sysmon",
                   "computer_name": computer, "event_id": str(event_id),
                   "event_data": dict(data, UtcTime=timestamp.replace("T", " ").rstrip("Z"))},
        "event": {"code": str(event_id)},
    }
