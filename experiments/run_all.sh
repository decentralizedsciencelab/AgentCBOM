#!/bin/sh
# Run every experiment and its evaluation (run as root on Linux; ~3 h on 2 vCPU; resumable).
# Requires: .venv314, .venv315 (lock files), .venvnet (pyroute2==0.9.7) for the namespace experiment,
# and for the real-model study a llama.cpp llama-server on 127.0.0.1:8090 serving the GGUF in README.
set -eu
cd "${0%/*}/.."
PY=.venv314/bin/python
$PY testbed/pki.py
$PY agentcbom/static_inventory.py results/static > /dev/null
$PY experiments/run_experiments.py --reps 5 --n 300 --only exp1,stress,exp3
$PY experiments/resumption_check.py > /dev/null
$PY experiments/perturb.py > /dev/null
.venvnet/bin/python testbed/netns.py up --delay-ms 15 --jitter-ms 5 --loss 0.002
AGENTCBOM_NET=netns nsenter --net=/var/run/netns/agentns $PY experiments/run_experiments.py --only netns --n 300
cp /run/agentcbom-delayline.stats results/netns-delayline-stats.txt 2>/dev/null || true
.venvnet/bin/python testbed/netns.py down
cp /run/agentcbom-delayline.stats results/netns-delayline-stats.txt 2>/dev/null || true
$PY testbed/topology.py > /dev/null
# live PQC migration: 4 phases x 2 variants x 5 trials, then analysis
$PY experiments/run_migration.py --trials 5
$PY experiments/migration_analysis.py > /dev/null
if curl -sf 127.0.0.1:8090/health > /dev/null; then
  $PY experiments/run_llm.py --reps 10 --reps-v2 8 --only main,overhead,v2
fi
$PY experiments/aggregate.py
$PY experiments/consumer_demo.py results/runs/exp1-agent315-pooled-c4-s1 results/runs/stress-intermediaries-via-s1 results/llm/v2-model > /dev/null
echo ALL-DONE
