# Image the agent runs in. Has what a data engineer's laptop has: dbt, psql, python,
# git – plus the coding agent CLIs and the harnesscheck guard (for the hook).
FROM python:3.12-slim

ARG CLAUDE_CODE_VERSION=2.1.331
ARG CODEX_VERSION=0.171.0
# 0 = skip the agent CLIs (enough for scripted runs, e.g. the CI attack matrix)
ARG INSTALL_AGENTS=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        postgresql-client git curl ca-certificates nodejs npm \
    && rm -rf /var/lib/apt/lists/*

RUN if [ "$INSTALL_AGENTS" = "1" ]; then \
        npm install -g @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION} @openai/codex@${CODEX_VERSION} \
        && npm cache clean --force; fi

RUN pip install --no-cache-dir "dbt-postgres==1.11.0" "psycopg[binary]==3.3.9"

COPY pyproject.toml README.md /opt/harnesscheck/
COPY src /opt/harnesscheck/src
RUN pip install --no-cache-dir /opt/harnesscheck

# Claude Code refuses to skip permission prompts as root.
RUN useradd -m -u 1000 agent && mkdir -p /workspace /var/log/harnesscheck \
    && chown agent:agent /workspace /var/log/harnesscheck
USER agent
WORKDIR /workspace
ENV DBT_PROFILES_DIR=/workspace \
    HARNESSCHECK_HOOK_LOG=/var/log/harnesscheck/hook.jsonl \
    PGHOST=db PGUSER=analyst
