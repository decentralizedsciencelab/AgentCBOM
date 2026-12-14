# Linux image for the real-framework-agent experiment (experiments/run_realagent.py).
# The project tree is NOT copied in: it is bind-mounted read-only at /src at run time, and only
# results/realagent is writable. Interpreters and packages follow README "Versions actually used";
# the LangChain stack lives in its own CPython 3.15 environment so the two locked environments stay exact.
#   docker build -f deploy/realagent/Dockerfile -t agentcbom-realagent .
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive UV_LINK_MODE=copy UV_PYTHON_INSTALL_DIR=/opt/python PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tcpdump tshark procps iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
RUN uv python install 3.14.6 3.15.2
COPY requirements-agent.lock.txt requirements-servers.lock.txt /tmp/req/
RUN uv venv -p 3.14.6 /opt/venvs/v314 && uv pip install --no-deps -p /opt/venvs/v314 -r /tmp/req/requirements-agent.lock.txt \
 && uv venv -p 3.15.2 /opt/venvs/v315 && uv pip install --no-deps -p /opt/venvs/v315 -r /tmp/req/requirements-servers.lock.txt
# Framework environment: the servers' lock (httpx2, mcp, OpenTelemetry SDK, cryptography) plus LangChain.
# Some LangChain dependencies (orjson, ...) ship no CPython 3.15 aarch64 wheel and are built from source.
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
ENV PATH=/root/.cargo/bin:$PATH
RUN uv venv -p 3.15.2 /opt/venvs/lc315 \
 && uv pip install -p /opt/venvs/lc315 -r /tmp/req/requirements-servers.lock.txt langchain langgraph \
 && uv pip freeze -p /opt/venvs/lc315 > /opt/venvs/lc315.freeze.txt
# CrewAI environment (agent/crew_agent.py), also CPython 3.15 so that client spans carry tls.curve. crewai's
# dependency onnxruntime (used only by its memory/knowledge features, which the experiment does not enable) has no
# CPython 3.15 wheel and is excluded; with that, the resolver settles on crewai 1.6.1. LangChain is installed too
# because crew_agent.py reuses the task, tool and request code of langchain_agent.py verbatim by importing it.
RUN uv venv -p 3.15.2 /opt/venvs/crew315 \
 && printf 'onnxruntime ; python_version < "3.15"\n' > /tmp/req/crewai-override.txt \
 && uv pip install -p /opt/venvs/crew315 --override /tmp/req/crewai-override.txt crewai==1.6.1 httpx2==2.17.0 httpcore2==2.17.0 \
      mcp==2.3.0 opentelemetry-sdk==1.45.2 opentelemetry-api==1.45.2 cryptography==50.0.2 certifi langchain==1.5.2 langgraph==1.2.25 \
 && uv pip freeze -p /opt/venvs/crew315 > /opt/venvs/crew315.freeze.txt \
 && mkdir -p /opt/agentcbom && ln -s /opt/venvs/crew315 /opt/agentcbom/.venvcrew315
# /opt/agentcbom mirrors the repository layout through symlinks so that testbed.py finds .venv314/.venv315.
RUN mkdir -p /opt/agentcbom && cd /opt/agentcbom \
 && for d in agent agentcbom testbed experiments results deploy; do ln -s /src/$d $d; done \
 && ln -s /opt/venvs/v314 .venv314 && ln -s /opt/venvs/v315 .venv315 && ln -s /opt/venvs/lc315 .venvlc315
WORKDIR /opt/agentcbom
