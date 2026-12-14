"""Side-by-side of the two real-framework-agent studies (LangChain: results/realagent, CrewAI: results/realagent_crewai).

Reads each study's pooled realagent.json and, for quantities that file does not hold, the raw runs
(executions.jsonl, spans.jsonl). Writes results/realagent_crewai/compare_langchain_crewai.json. Read-only for
results/realagent.

Usage: python experiments/realagent_compare.py
"""
import glob
import json
import os
import statistics
import sys
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STUDIES = {"langchain": "realagent", "crewai": "realagent_crewai"}


def jsonl(p):
    return [json.loads(l) for l in open(p) if l.strip()]


def raw(res):
    runs = sorted(d for d in glob.glob(os.path.join(ROOT, "results", res, "runs", "main-s[0-9]")) if os.path.exists(os.path.join(d, "metrics.json")))
    E, client, chat = [], [], 0
    for rd in runs:
        E += jsonl(os.path.join(rd, "executions.jsonl"))
        for s in jsonl(os.path.join(rd, "spans.jsonl")):
            if s["kind"] == "CLIENT" and "url.full" in s["attrs"]:
                client.append(s)
            chat += s["attrs"].get("gen_ai.operation.name") == "chat"
    tools = lambda e: [t for turn in e["turns"] for t in turn]  # noqa: E731
    n = len(E)
    gw = [s for s in client if s["attrs"].get("server.address", "").startswith("inference")]
    conns = {s["attrs"].get("agentcbom.connection.id") for s in client if s["attrs"].get("agentcbom.connection.id")}
    return {
        "executions": n,
        "model_turns_per_execution_mean": round(sum(len(e["turns"]) for e in E) / n, 2),
        "model_turns_per_execution_max": max(len(e["turns"]) for e in E),
        "chat_spans_per_execution_mean": round(chat / n, 2),
        "tool_calls_per_execution_mean": round(sum(len(tools(e)) for e in E) / n, 2),
        "executions_with_several_tools_in_one_turn": sum(1 for e in E if any(len(t) > 1 for t in e["turns"])),
        "model_turns_without_tool_before_the_last": sum(1 for e in E for t in e["turns"][:-1] if not t),
        "executions_hitting_turn_limit": sum(1 for e in E if len(e["turns"]) >= 8),
        "executions_with_repeated_identical_tool": sum(1 for e in E if any(c > 1 for c in Counter(tools(e)).values())),
        "requests_per_execution_mean": round(sum(e["requests_counted"] for e in E) / n, 2),
        "tokens_in_per_execution_mean": round(sum(e["tokens_in"] for e in E) / n),
        "tokens_out_per_execution_mean": round(sum(e["tokens_out"] for e in E) / n),
        "latency_s_median": round(statistics.median(e["t_end"] - e["t_start"] for e in E), 1),
        "client_spans": len(client), "client_spans_error": sum(s["status"] == "ERROR" for s in client),
        "model_gateway_requests": len(gw), "model_gateway_requests_error": sum(s["status"] == "ERROR" for s in gw),
        "distinct_first_hop_connections": len(conns),
        "requests_per_first_hop_connection": round(len(client) / len(conns), 2) if conns else None,
        "requests_on_reused_connection_share": round(sum(bool(s["attrs"].get("agentcbom.connection.reused")) for s in client) / len(client), 4),
        "fallback_executions": sum(e["fallbacks"] > 0 for e in E),
        "tool_call_counts": dict(Counter(t for e in E for t in tools(e))),
        "no_tool_call_by_task": dict(Counter(str(e["task_id"]) for e in E if not tools(e))),
        "delegation_missed_by_task": dict(Counter(str(e["task_id"]) for e in E if e["needs_delegation"] and "ask_research_agent" not in tools(e))),
    }


def pick(d):
    a, l, b, v = d["attribution"], d["labels"], d["behaviour"], d["vs_tls_enriched_tracing"]
    row = lambda m, c: {k: a[m][c][k] for k in ("gt", "precision", "recall", "f1", "f1_ci95_bootstrap")} | {"min_seed": a[m][c]["over_seeds"].get("min")}  # noqa: E731
    return {
        "executions": d["executions"], "oracle_labels": d["oracle_labels"],
        "no_tool_call": b["no_tool_call"], "delegation_required_not_delegated": b["delegation_required_not_delegated"],
        "public_fetch_required_not_fetched": b["public_fetch_required_not_fetched"], "errors": b["errors"], "error_kinds": b["error_kinds"],
        "subagent_tasks": b["subagent_tasks"], "subagent_no_tool_call": b["subagent_no_tool_call"],
        "distinct_tool_paths": b["distinct_tool_paths"],
        "agentcbom": {c: row("AgentCBOM", c) for c in ("first_hop", "first_hop_testbed", "first_hop_public", "downstream",
                                                       "downstream_subagent", "downstream_proxy")},
        "b4b": {c: row("B4b-otel-tls", c) for c in ("first_hop", "downstream")},
        "agentcbom_labels": l["AgentCBOM"]["confusion"], "b4b_labels": l["B4b-otel-tls"]["confusion"],
        "agentcbom_false_pq": l["AgentCBOM"]["false_pq_claims"], "agentcbom_false_ready": l["AgentCBOM"]["false_ready_claims"],
        "agentcbom_exposure_recall": l["AgentCBOM"]["exposure_recall"],
        "b4b_false_pq": l["B4b-otel-tls"]["false_pq_claims"], "b4b_exposure_recall": l["B4b-otel-tls"]["exposure_recall"],
        "labels_differ_agentcbom_vs_b4b": v["labels_differ"], "labels_differ_breakdown": v["labels_differ_breakdown"],
        "without_uninstrumented_tool": v["without_uninstrumented_tool"],
        "first_hop_extra_pairs": d["first_hop_extra_pairs"],
        "cbom_raw": d["cbom"]["schema_invalid"], "cbom_normalised": d["cbom"]["with_default_port_url_normalised"],
        "public_requests": d["public_endpoints"]["requests"], "public_http_status": d["public_endpoints"]["http_status"],
        "header_names_sent": d["public_endpoints"]["header_names_sent"],
        "via_undeclared_notes": d["public_endpoints"]["via_undeclared_notes"],
    }


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--studies", default=",".join(f"{k}={v}" for k, v in STUDIES.items()), help="name=results_subdir,...")
    ap.add_argument("--out", default="realagent_crewai/compare_langchain_crewai.json", help="path under results/")
    a = ap.parse_args()
    out = {}
    for item in a.studies.split(","):
        name, res = item.split("=")
        p = os.path.join(ROOT, "results", res, "realagent.json")
        if not os.path.exists(p):
            sys.exit(f"missing {p}")
        out[name] = {**pick(json.load(open(p))), "raw": raw(res)}
    outp = os.path.join(ROOT, "results", a.out)
    if os.path.exists(outp):
        os.rename(outp, outp[:-5] + f"_old_{int(os.path.getmtime(outp))}.json")
    json.dump(out, open(outp, "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
