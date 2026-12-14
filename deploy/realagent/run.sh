#!/bin/sh
# Real-framework-agent experiment (results/realagent). Run from the repository root on a host with Docker.
# 1. model server on the host (any OpenAI-compatible llama.cpp server with --jinja), e.g.
#      llama-server -m <Qwen2.5-7B-Instruct GGUF> --jinja -np 8 -c 65536 --host 127.0.0.1 --port 8090
# 2. image and container (project mounted read-only; only results/realagent is writable):
#      docker build -f deploy/realagent/Dockerfile -t agentcbom-realagent .
#      docker run -d --name agentcbom-dev -v "$PWD":/src:ro -v "$PWD/results/realagent":/src/results/realagent agentcbom-realagent sleep infinity
# 3. this script: 5 seeds x 120 executions (resumable: a seed with metrics.json is skipped), then the summary.
set -eu
docker exec -d agentcbom-dev sh -c 'cd /opt/agentcbom && .venvlc315/bin/python experiments/run_realagent.py --seeds "${SEEDS:-1,2,3,4,5}" --n 120 --concurrency 8 >> results/realagent/logs/run-main.log 2>&1 && .venvlc315/bin/python experiments/realagent_summary.py >> results/realagent/logs/run-main.log 2>&1'
echo "started; follow results/realagent/progress.log"
