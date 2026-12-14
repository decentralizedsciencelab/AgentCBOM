"""Classification tables: AgentCBOM's table vs the oracle's independently transcribed IANA table."""
import ast
import os

import oracle
from correlate import group_class
import sensor

MAP = {"pq-hybrid": "hybrid-pq", "pq-pure": "pure-pq", "pq-obsolete": "pq-nonstandard", "quantum-vulnerable": "classical-qv"}


def test_tables_agree_on_every_registered_name():
    t = oracle.GroupTable()
    for g in __import__("json").load(open(os.path.join(os.path.dirname(oracle.__file__), "oracle_data", "iana_tls_groups.json")))["groups"]:
        assert group_class(g["name"]) == MAP[g["category"]], g["name"]
        assert t.category(True, g["name"]) == g["category"]


def test_codepoints_match_ietf_assignments():
    t = oracle.GroupTable()
    expect = {0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
              0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x001D: "x25519", 0x0017: "secp256r1",
              0x6399: "X25519Kyber768Draft00"}
    for v, name in expect.items():
        assert t.by_value[v]["name"] == name
        assert sensor.gname(v) == name  # the passive sensor decodes the same code points


def test_unknown_and_cleartext():
    t = oracle.GroupTable()
    assert t.category(True, "0x9999") == "unknown" and group_class("0x9999") == "unknown"
    assert t.category(False, None) == "cleartext"


def test_oracle_shares_no_code_with_agentcbom():
    src = open(oracle.__file__).read()
    mods = {n.names[0].name.split(".")[0] for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Import)}
    mods |= {n.module.split(".")[0] for n in ast.walk(ast.parse(src)) if isinstance(n, ast.ImportFrom) and n.module}
    assert not mods & {"correlate", "cbom", "sensor", "baselines", "topology", "agentcbom"}
