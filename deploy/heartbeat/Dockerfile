# syntax=docker/dockerfile:1
#
# Vouch Protocol heartbeat validator (`vouch validator`).
#
# Build from the repository root:
#
#   docker build -f deploy/heartbeat/Dockerfile -t vouch-heartbeat .
#
# Run it for one agent. The validator reads what it accepts from the
# heartbeat.validator section of its policy file, so name the agent there:
#
#   {"version": 1, "heartbeat": {"validator": {"agents": ["did:web:agent.example.com"]}}}
#
# and mount that file at /etc/vouch/vouch-policy.json (VOUCH_POLICY points there):
#
#   docker run --rm -p 8088:8088 -v vouch-heartbeat:/data \
#     -v "$PWD/vouch-policy.json:/etc/vouch/vouch-policy.json:ro" \
#     ghcr.io/vouch-protocol/heartbeat:4.0.0
#
# On its first start the validator makes its own signing identity (a did:key)
# in /data and keeps it there, so keep /data on a volume. It accepts heartbeats
# only from the agents in heartbeat.validator.agents. With no agent named it
# refuses to start, unless heartbeat.validator.acceptAnyDidKey asks it to take
# any did:key agent, for a local trial. It runs as a non-root user and writes
# only to /data.

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY vouch ./vouch
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[validator]"

FROM python:3.12-slim
RUN useradd --uid 10001 --home-dir /data --create-home --shell /usr/sbin/nologin vouch
# The wheels are mounted for this one step, so they never become an image layer.
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-cache-dir --no-index --find-links /wheels "vouch-protocol[validator]"
USER 10001
ENV HOME=/data VOUCH_POLICY=/etc/vouch/vouch-policy.json PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /data
VOLUME /data
EXPOSE 8088
ENTRYPOINT ["vouch", "validator"]
# The agents to accept are named in the policy file's heartbeat.validator section.
CMD ["--host", "0.0.0.0", "--create-identity"]
