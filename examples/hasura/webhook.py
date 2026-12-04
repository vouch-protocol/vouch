"""The Hasura auth webhook: a guard over the policy file, served at GET /auth."""

import os

from vouch.guard import Guard, load_policy
from vouch.guard.hasura import create_webhook_app

app = create_webhook_app(
    Guard(load_policy()),
    resource=os.getenv("HASURA_URL", "http://localhost:8080/v1/graphql"),
)

if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "3000")))
