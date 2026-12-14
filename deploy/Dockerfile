# Reproduction image for the AgentCBOM synthetic experiments.
#
# Offline-first: the base image comes from deploy/make-offline-base.sh (glibc,
# shell, uv, and the python-build-standalone CPython 3.14.6 and 3.15.2 builds
# used for every reported run), and Python packages are installed from a local
# wheelhouse (deploy/fetch-wheels.sh) with --no-deps, so the image reproduces
# the exact package set recorded in the two lock files.
#
#   sudo deploy/make-offline-base.sh                 # -> agentcbom-base:offline
#   deploy/fetch-wheels.sh                           # -> deploy/wheels/{cp314,cp315}
#   docker build -f deploy/Dockerfile -t agentcbom:repro .
#   docker run --rm --privileged -v "$PWD/results-repro:/opt/agentcbom/results" agentcbom:repro
#
# --privileged is needed only for the port-reuse stress test (it narrows the
# container's ephemeral port range); everything else needs CAP_NET_RAW.
ARG BASE_IMAGE=agentcbom-base:offline
FROM ${BASE_IMAGE}
WORKDIR /opt/agentcbom
COPY deploy/wheels /wheels
COPY . /opt/agentcbom
RUN uv venv -q -p /opt/python/cpython-3.14.6-linux-x86_64-gnu/bin/python3.14 .venv314 \
 && uv venv -q -p /opt/python/cpython-3.15.2-linux-x86_64-gnu/bin/python3.15 .venv315 \
 && uv pip install -q --offline --no-index --no-deps --find-links /wheels/cp314 -p .venv314 -r requirements-agent.lock.txt \
 && uv pip install -q --offline --no-index --no-deps --find-links /wheels/cp315 -p .venv315 -r requirements-servers.lock.txt \
 && rm -rf /wheels
ENV REPS=5 N=300 ONLY=exp1,stress,exp3
CMD ["sh", "deploy/reproduce.sh"]
