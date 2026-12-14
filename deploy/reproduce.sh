#!/bin/sh
# Clean-environment reproduction of the synthetic experiments (run as root).
set -eu
cd "${0%/*}/.."
PY=.venv314/bin/python
mkdir -p results/static
$PY testbed/pki.py
$PY agentcbom/static_inventory.py results/static > /dev/null
$PY -m pytest -q 2>&1 | tail -3
$PY -m pytest -q -m integration 2>&1 | tail -3
$PY experiments/run_experiments.py --reps "${REPS:-5}" --n "${N:-300}" --only "${ONLY:-exp1,stress,exp3}"
$PY experiments/resumption_check.py > /dev/null
$PY experiments/perturb.py > /dev/null
$PY experiments/aggregate.py
# CBOM consumer on the first exp1 run (reads only the emitted CycloneDX files)
rd=$(ls -d results/runs/exp1-pooled-c4-s1 2>/dev/null || true)
[ -n "$rd" ] && $PY experiments/consumer_demo.py "$rd" > /dev/null && echo "consumer: ok"
grep -c " ok " results/progress.log | sed 's/^/runs ok: /'
grep FAILED results/progress.log || true
