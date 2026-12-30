# syntax=docker/dockerfile:1
#
# Vouch Protocol heartbeat vitals service (`vouch vitals`).
#
# Build from the repository root:
#
#   docker build -f deploy/heartbeat/Dockerfile -t vouch-heartbeat .
#
# Run it for one agent. The vitals service reads what it accepts from the
# heartbeat.vitalsService section of its policy file, so name the agent there:
#
#   {"version": 1, "heartbeat": {"vitalsService": {"agents": ["did:web:agent.example.com"]}}}
#
# and mount the folder it is in at /etc/vouch (VOUCH_POLICY points there). With the
# folder, and not the file alone, `vouch revoke` in it reaches the vitals service:
#
#   mkdir -p vitals service && docker run --rm -p 8088:8088 --user "$(id -u):$(id -g)" \
#     -v "$PWD/vitals:/data" -v "$PWD:/etc/vouch:ro" \
#     ghcr.io/vouch-protocol/heartbeat:4.4.0
#
# It runs as you there, because it uses only a policy that its own user or root
# owns. Without --user it runs as the user 10001.
#
# On its first start the vitals service makes its own signing identity (a did:key)
# in /data and keeps it there, so keep /data on a volume. A container has no OS
# vault, so the image keeps that key with no lock (--no-passphrase), readable
# only by the service's user. To lock it, pass a passphrase from your secret
# store as VOUCH_KEY_PASSPHRASE, and give the same one on every start. To bring
# your own key, mount its file and pass --key <file> in place of --create-identity. It accepts heartbeats
# only from the agents in heartbeat.vitalsService.agents. With no agent named it
# refuses to start, unless heartbeat.vitalsService.acceptAnyDidKey asks it to take
# any did:key agent, for a local trial. It runs as a non-root user and writes
# only to /data.

# The wheel holds the Rust core, so this stage needs a Rust toolchain and a C
# compiler. Neither reaches the final image.
FROM python:3.12-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain 1.96.0
WORKDIR /src
COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY core/vouch-core ./core/vouch-core
COPY core/python ./core/python
COPY vouch ./vouch
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[vitals]"

FROM python:3.12-slim
RUN useradd --uid 10001 --home-dir /data --create-home --shell /usr/sbin/nologin vouch
# The wheels are mounted for this one step, so they never become an image layer.
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-cache-dir --no-index --find-links /wheels "vouch-protocol[vitals]"
USER 10001
ENV HOME=/data VOUCH_POLICY=/etc/vouch/vouch-policy.json PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /data
VOLUME /data
EXPOSE 8088
# --no-passphrase is here, not in CMD, so it stays when you pass your own arguments.
ENTRYPOINT ["vouch", "vitals", "--no-passphrase"]
# The agents to accept are named in the policy file's heartbeat.vitalsService section.
CMD ["--host", "0.0.0.0", "--create-identity"]
