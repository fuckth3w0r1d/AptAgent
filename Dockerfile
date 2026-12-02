ARG PYTHON_BASE=python:3.12-slim-bookworm@sha256:8a7e7cc04fd3e2bd787f7f24e22d5d119aa590d429b50c95dfe12b3abe52f48b
FROM ${PYTHON_BASE}

LABEL org.opencontainers.image.title="DataCon2026 AptAgent"
LABEL org.opencontainers.image.version="0.2.0"
LABEL contest.contract.version="2"
LABEL contest.runner.module="submission_agent.runner"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0

WORKDIR /workspace
COPY requirements.txt /tmp/requirements.txt
RUN if grep -qvE '^\s*(#|$)' /tmp/requirements.txt; then \
        python -m pip install --no-cache-dir --disable-pip-version-check -r /tmp/requirements.txt; \
    fi \
    && rm -f /tmp/requirements.txt

COPY submission_agent /opt/contest/submission_agent
COPY configs /opt/contest/configs
ENV PYTHONPATH=/opt/contest \
    AGENT_CONFIG_DIR=/opt/contest/configs

USER root
ENTRYPOINT ["python", "-m", "submission_agent.runner"]
