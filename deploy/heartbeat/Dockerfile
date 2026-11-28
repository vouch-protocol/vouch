# syntax=docker/dockerfile:1
#
# Vouch Protocol heartbeat validator (`vouch validator`).
#
# Build from the repository root:
#
#   docker build -f deploy/heartbeat/Dockerfile -t vouch-heartbeat .
#
# Run it for one agent:
#
#   docker run --rm -p 8088:8088 -v vouch-heartbeat:/data \
#     ghcr.io/vouch-protocol/heartbeat:0.1.0 \
#     --host 0.0.0.0 --create-identity --agent did:web:agent.example.com
#
# On its first start the validator makes its own signing identity (a did:key)
# in /data and keeps it there, so keep /data on a volume. It accepts heartbeats
# only from the agents named with --agent (or VOUCH_VALIDATOR_AGENTS); with
# none named, only did:key agents. It runs as a non-root user.

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY vouch ./vouch
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[server]"

FROM python:3.12-slim
RUN useradd --uid 10001 --home-dir /data --create-home --shell /usr/sbin/nologin vouch
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels "vouch-protocol[server]" \
    && rm -rf /wheels
USER 10001
ENV HOME=/data PYTHONUNBUFFERED=1
WORKDIR /data
VOLUME /data
EXPOSE 8088
ENTRYPOINT ["vouch", "validator"]
CMD ["--host", "0.0.0.0", "--create-identity"]
