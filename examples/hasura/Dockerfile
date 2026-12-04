FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY pyproject.toml .
RUN pip install --no-cache-dir -e ".[hasura]"

# Copy source, the webhook and its policy
COPY vouch/ vouch/
COPY examples/hasura/webhook.py examples/hasura/vouch-policy.json ./

# Expose webhook port
EXPOSE 3000

# Run webhook server
ENV HOST=0.0.0.0 PORT=3000 VOUCH_POLICY=/app/vouch-policy.json
CMD ["python", "webhook.py"]
