#!/bin/bash
# Host side of the lab. Needs Docker; uses /dev/kvm when it is there.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/lab
cat "${BTF:-/sys/kernel/btf/vmlinux}" > build/lab/vmlinux.btf
docker build -q -t argos-lab -f lab/Dockerfile . >/dev/null
kvm=(); [ -e /dev/kvm ] && kvm=(--device /dev/kvm)
name=argos-lab-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run --name "$name" --network none "${kvm[@]}" argos-lab
docker cp -q "$name:/out/." build/lab/
python3 lab/report.py build/lab/results.json > docs/RESULTS.md
echo "[lab] wrote docs/RESULTS.md"
