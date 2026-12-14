import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in ("agentcbom", "testbed", "experiments"):
    sys.path.insert(0, os.path.join(ROOT, p))


def pytest_configure(config):
    config.addinivalue_line("markers", "integration: starts the full local testbed (needs root, free 127.0.x.y ports)")
