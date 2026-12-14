"""Baseline 1: static SBOM + static CBOM for the agent build.

SBOM  : cyclonedx-py over the agent's Python environment (a real SBOM tool).
CBOM  : what static and configuration scanners can state: TLS client groups
        from the OpenSSL configuration, the trust anchor's algorithm, and the
        declared tool registry. No server-side negotiation is visible.
"""
import hashlib
import json
import os
import re
import subprocess
import sys

from cryptography import x509

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "testbed"))
sys.path.insert(0, os.path.dirname(__file__))
from topology import DECLARED_REGISTRY  # noqa: E402
from cbom import static_cbom, validate  # noqa: E402
from correlate import group_class  # noqa: E402


def build(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    sbom_path = os.path.join(out_dir, "agent-sbom.cdx.json")
    subprocess.run([os.path.join(ROOT, ".venv314", "bin", "cyclonedx-py"), "environment", "--of", "JSON", "--sv", "1.6",
                    "-o", sbom_path, os.path.join(ROOT, ".venv314")], check=True, capture_output=True)
    sbom = json.load(open(sbom_path))
    cnf = open(os.path.join(ROOT, "agent", "openssl-agent.cnf")).read()
    groups = re.search(r"^Groups\s*=\s*(.+)$", cnf, re.M).group(1).replace("*", "").split(":")
    ca = x509.load_pem_x509_certificate(open(os.path.join(ROOT, "testbed", "certs", "ca.pem"), "rb").read())
    sig = ca.signature_algorithm_oid._name
    cbom = static_cbom(groups, sig, DECLARED_REGISTRY, sbom_serial=sbom["serialNumber"])
    err = validate(cbom)
    json.dump(cbom, open(os.path.join(out_dir, "agent-static-cbom.cdx.json"), "w"), indent=1)
    classes = {group_class(g) for g in groups}
    # Optimistic reading: a hybrid group is configured first with a key share -> "PQ key establishment configured".
    optimistic = "pq-protected" if group_class(groups[0]) in ("hybrid-pq", "pure-pq") else "exposed"
    # Conservative reading: classical groups are also offered -> any execution may fall back to them.
    conservative = "exposed" if "classical-qv" in classes else "pq-protected"
    digest = hashlib.sha256(json.dumps(sorted((c.get("name"), c.get("version")) for c in sbom.get("components", []))).encode()).hexdigest()
    inv = {"sbom_serial": sbom["serialNumber"], "cbom_serial": cbom["serialNumber"], "sbom_components": len(sbom.get("components", [])),
           "sbom_digest": digest, "groups_offered": groups, "trust_anchor_sig": sig, "declared_services": sorted({u.split("//")[1].split(":")[0].split("/")[0] for u in DECLARED_REGISTRY.values()}),
           "posture_optimistic": optimistic, "posture_conservative": conservative, "cbom_schema_error": err}
    json.dump(inv, open(os.path.join(out_dir, "static_inventory.json"), "w"), indent=1)
    return inv


if __name__ == "__main__":
    print(json.dumps(build(sys.argv[1]), indent=1))
