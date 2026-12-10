# POSGrabber detections

Detection engineering for POSGrabber, a Dexter-era point-of-sale RAM scraper: **YARA**, **Sigma**, **Suricata** and **Elastic** rules, each derived from the malware's behaviour and tested with synthetic data.

This repository contains **no malware** and no malware source. Citations such as `Infect.c:58-63` point into the publicly circulated source the rules were derived from, which is not redistributed here.

## Coverage

| Layer | Detects | ATT&CK | Level | Rule |
|---|---|---|---|---|
| YARA | Family strings plus C2 field names | T1055, T1547.001, T1071.001 | high | [`posgrabber.yar`](rules/posgrabber.yar) |
| YARA | Small x86 PE with writable and executable `.text`, no `.rdata` | n/a | hunting | [`posgrabber.yar`](rules/posgrabber.yar) |
| Sigma | Registry install marker | T1112 | high | [`0001`](rules/sigma_host_artifacts.yml) |
| Sigma | Run key pointing to a self-named AppData executable | T1547.001 | high | [`0002`](rules/sigma_host_artifacts.yml) |
| Sigma | File-open warning suppression (`LowRiskFileTypes`) | T1562 | medium | [`0003`](rules/sigma_host_artifacts.yml) |
| Sigma | Internet Zone `1806` launch warning disabled | T1562 | medium | [`0004`](rules/sigma_host_artifacts.yml) |
| Sigma | Executable dropped into the Internet cache | T1105 | medium | [`0005`](rules/sigma_host_artifacts.yml) |
| Sigma | Self-update command line | execution | high | [`0006`](rules/sigma_host_artifacts.yml) |
| Sigma | Remote thread injected into `iexplore.exe` | T1055 | high | [`0101`](rules/sigma_behavioral.yml) |
| Sigma | Suspicious parent of `iexplore.exe` | T1055 | medium | [`0102`](rules/sigma_behavioral.yml) |
| Sigma | `iexplore.exe` reading process memory | T1003 | low | [`0103`](rules/sigma_behavioral.yml) |
| Sigma correlation | `0103` against 10 or more processes in 2 minutes | T1003 | high | [`0104`](rules/sigma_behavioral.yml) |
| Sigma | Hidden window class (documented visibility gap) | collection | info | [`0105`](rules/sigma_behavioral.yml) |
| Suricata | C2 beacon body structure | T1071.001 | alert | [`1000001`](rules/posgrabber.rules) |
| Suricata | Command cookie following a beacon | T1071.001 | alert | [`1000002`](rules/posgrabber.rules) |
| Suricata | First-contact host profile | n/a | alert | [`1000003`](rules/posgrabber.rules) |
| Suricata | Hardcoded fallback User-Agent | n/a | hunting | [`1000004`](rules/posgrabber.rules) |

## Test results

| Test | Result |
|---|---|
| YARA: each condition branch, near misses and fixtures | 12 of 12 pass |
| YARA: false positives on a clean Windows corpus | 0 hits in 49,168 files (`System32`, `SysWOW64`, `Program Files (x86)`); see [`fp_results.json`](lab/yara/fp_results.json) |
| Sigma: pySigma parse | 11 documents, 0 errors |
| Sigma to Elastic conversion (Lucene, ES\|QL, threshold) | 23 rules generated |
| Suricata 7.0: positive and negative traffic cases | 13 of 13 pass |
| Beacon decoder self-test | pass |

### Not tested

- **No real sample.** Every rule comes from source analysis and is tested against synthetic data.
- **Elastic alerting end to end.** The rules convert, but there are no recorded results showing each one firing in Kibana.
- **False positives for Sigma and Suricata** against production or baseline telemetry.
- **Memory scanning** of the injected `iexplore.exe`.

## How an attacker would evade these

| Layer | Required change |
|---|---|
| YARA strings | Rename or encrypt the mutex, registry key, window class and field names |
| Host artifacts | Change registry names, drop paths and command-line markers |
| Behaviour | Inject into a host process other than `iexplore.exe` |
| Network | Move to HTTPS, or reorder or rename the POST fields |

## Findings from building them

- The effective XOR key is a single byte, and the key travels in the beacon (`&val=`), so defenders can decode captured traffic. See [`decode_beacon.py`](lab/suricata/decode_beacon.py), which redacts the stolen-data field by default.
- Requesting access `0x410` is normally logged as `0x1410`, so a rule matching only `0x410` would miss it. Measured with [`granted_access.ps1`](lab/validate/granted_access.ps1).
- Sigma matching is case-insensitive but ES|QL is not, so the converter lower-cases both sides.
- Elastic's Sysmon ingest pipeline renames and reformats fields; the corrections are in [`elastic_fixups.yml`](lab/elastic/elastic_fixups.yml).
- Sigma regex cannot express "folder name equals file name", so that check is an [ES|QL post-filter](lab/elastic/postfilter_runkey.esql).

## Run the tests

```bash
pip install -r requirements.txt

python lab/yara/branch_tests.py
python lab/suricata/decode_beacon.py --selftest
python lab/elastic/convert.py          # Sigma -> Elastic
lab/suricata/run.sh                    # needs Docker; run from bash
```

A local Elasticsearch and Kibana stack is defined in [`docker-compose.yml`](lab/elastic/docker-compose.yml). Its credentials are throwaway lab values bound to `127.0.0.1`; do not reuse them.

## Layout

```
rules/       the detections
fixtures/    synthetic test data and its generator
lab/         test harnesses for YARA, Suricata and Elastic
```
