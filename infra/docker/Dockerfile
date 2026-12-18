# Multi-stage Dockerfile for singularity-os
# Targets:
#   - slim (default): pure Python 3.11 stdlib runtime (minimal attack surface, non-root UID 10001)
#   - full: adds optional PDF, NumPy LR ranker, YAML config, and Celery/Redis worker dependencies
#
# Build examples:
#   docker build --target slim -f infra/docker/Dockerfile -t singularity-os:1.0.0-slim .
#   docker build --target full -f infra/docker/Dockerfile -t singularity-os:1.0.0-full .

FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 singularity \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/singularity --shell /usr/sbin/nologin singularity \
    && mkdir -p /app /data \
    && chown -R 10001:10001 /app /data

WORKDIR /app

COPY --chown=10001:10001 singularity ./singularity
COPY --chown=10001:10001 infra/celery_worker.py infra/feishu_openclaw_adapter.py ./infra/
COPY --chown=10001:10001 README.md LICENSE pyproject.toml* ./

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3).read()"

FROM base AS full

RUN pip install --no-cache-dir \
    "pypdf>=4.0" \
    "numpy>=1.26" \
    "pyyaml>=6.0" \
    "celery[redis]>=5.3"

USER 10001:10001
CMD ["python", "-m", "singularity.cli", "serve", "--host", "0.0.0.0", "--port", "8080", "--db", "/data/singularity.db"]

FROM base AS slim

USER 10001:10001
CMD ["python", "-m", "singularity.cli", "serve", "--host", "0.0.0.0", "--port", "8080", "--db", "/data/singularity.db"]
