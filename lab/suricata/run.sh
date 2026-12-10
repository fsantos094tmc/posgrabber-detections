#!/usr/bin/env bash
# Item A: capture synthetic beacons between two containers, then replay through Suricata.
# Usage (Git Bash):  lab/suricata/run.sh [rules-file]     capture is reused if it exists
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
LAB="$(pwd -W 2>/dev/null || pwd)"
DET="$(cd ../.. && (pwd -W 2>/dev/null || pwd))"
RULES="${1:-$DET/rules/posgrabber.rules}"
IMG=posg-lab-net
SURI=jasonish/suricata:7.0
NET=posg-lab; SUBNET=172.31.99.0/24; CLIENT=172.31.99.10; SERVER=172.31.99.20
mkdir -p out

cleanup() { docker rm -f posg-server posg-cap >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }

if [ ! -f out/beacon.pcap ]; then
  trap cleanup EXIT; cleanup
  docker build -q -t $IMG . >/dev/null
  docker network create --internal --subnet $SUBNET $NET >/dev/null
  docker run -d --name posg-server --network $NET --ip $SERVER -v "$LAB:/lab:ro" $IMG python /lab/server.py >/dev/null
  docker run -d --name posg-cap --network container:posg-server -v "$LAB/out:/out" $IMG \
    tcpdump -i eth0 -U -w /out/beacon.pcap tcp port 80 >/dev/null
  sleep 2
  docker run --rm --network $NET --ip $CLIENT -v "$LAB:/lab:ro" -v "$DET/fixtures:/fixtures:ro" $IMG \
    python /lab/client.py $SERVER
  sleep 2
  docker stop -t 3 posg-cap >/dev/null
fi

rm -rf out/suricata && mkdir -p out/suricata
# -S loads ONLY these rules; HOME_NET is the client so direction ($HOME_NET -> $EXTERNAL_NET) is real.
docker run --rm --network none \
  -v "$(dirname "$RULES"):/rules:ro" -v "$LAB/out:/data" $SURI \
  -r /data/beacon.pcap -S "/rules/$(basename "$RULES")" -l /data/suricata -k none \
  --set "vars.address-groups.HOME_NET=[$CLIENT/32]" \
  --set "vars.address-groups.EXTERNAL_NET=!\$HOME_NET"
python -I check.py out/suricata/eve.json
