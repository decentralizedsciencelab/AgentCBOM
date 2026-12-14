# Open-weight model runs: compact results

Essential files from the eight open-weight model configurations in Table III.
The full outputs (about 180 MB) stay in `results/<folder>/`, which git does
not track. Every file here is a byte-identical copy of the file at the same
path under `results/`.

| Table III row | Folder |
|---|---|
| LangChain, Qwen2.5-3B | `realagent_qwen3b` |
| LangChain, Qwen2.5-7B, 4-bit | `realagent` |
| LangChain, Qwen2.5-7B, BF16 | `realagent_qwen7b_bf16` |
| LangChain, Qwen2.5-14B | `realagent_qwen14b` |
| LangChain, gpt-oss-20b | `realagent_gptoss20b` |
| LangChain, Mistral-Small-3.1 | `realagent_mistral24` |
| CrewAI, Qwen2.5-7B, 4-bit | `realagent_crewai` |
| CrewAI, Mistral-Small-3.1 | `realagent_crewai_mistral24` |

Each folder holds:

- `realagent.json`: pooled results for the 5 runs (attribution, labels,
  comparison with TLS-enriched tracing, public endpoints).
- `environment.json`: model file, llama.cpp build, serving command.
- `code_export_sha256.txt`: hashes of the code that ran.
- `progress.log`: run log.
- `compare_four_with_previous.json`: only in `realagent_crewai_mistral24`.
- `runs/main-s1` to `main-s5`: per run `metrics.json` (Table III rows are
  summed from these), `executions.jsonl` (120 executions per run, 600 per
  folder) and `code_sha256.json`.

Left out: CBOMs, spans, sensor records, server and relay logs, packet
captures, smoke tests, failed attempts, and superseded `_old` copies.
The code that produced these files is `experiments/run_realagent.py`,
`agent/langchain_agent.py`, `agent/crew_agent.py`, `testbed/pubrelay.py`,
`experiments/oracle.py` and `experiments/realagent_public_gt.py`.
