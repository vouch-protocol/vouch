FROM python:3.12-slim

WORKDIR /app

# Install system deps for Pillow and c2pa
RUN apt-get update && apt-get install -y --no-install-recommends \
    libffi-dev \
    libjpeg-dev \
    libpng-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . /app

RUN pip install --no-cache-dir -e ".[media-server]"

# The media server listens on all interfaces only when it has a token. With
# VOUCH_MEDIA_TOKEN set (docker run -e VOUCH_MEDIA_TOKEN=...) it binds
# 0.0.0.0, unless VOUCH_MEDIA_HOST says otherwise. Without a token it stays on
# the container's loopback, the same rule `vouch media serve` applies
# everywhere: it refuses to start on a non-loopback address without a token.
# Pass VOUCH_KEY naming the key it signs with (a mounted key file, for
# example), and mount a policy file at VOUCH_POLICY for its network settings.
ENV VOUCH_MEDIA_PORT=21001

EXPOSE 21001

CMD ["sh", "-c", "if [ -n \"${VOUCH_MEDIA_TOKEN:-}\" ]; then export VOUCH_MEDIA_HOST=\"${VOUCH_MEDIA_HOST:-0.0.0.0}\"; fi; exec vouch media serve"]
