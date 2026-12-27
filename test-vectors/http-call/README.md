# Guarding an HTTP request

`vector.json` holds requests as a server received them, and what the Python guard (`RouteGuard`) answered to each. Every SDK with an HTTP guard plays it and must give the same answer. `generate.py` writes the file, and `generate.py --check` says whether it is up to date.

At the top: `action` is what the route asks a credential to name, `target` is the guard's target, and `maxBytes` is the policy's `credential.maxBytes`.

Each case:

| Member | What it is |
|---|---|
| `name` | What the case shows |
| `request.method`, `request.scheme` | The method, and `http` or `https` |
| `request.target` | The path and query as the client sent them |
| `request.headers` | Every header line as a `[name, value]` pair, in order |
| `request.body` | The body as text, or null for none |
| `request.server` | The server's own host and port |
| `sign` | The resource the test signs a fresh credential for |
| `credential` | `header` sends it in `Vouch-Credential`, `twice` sends two copies, anything else sends none |
| `allow` | The resources the policy lets the signer act on |
| `route.resource` | The route's template, or null for the method, URL and body |
| `route.params` | The route's path parameters |
| `route.bindBody` | Whether the default resource binds the body |
| `expect` | `allowed`, and for a refusal `reason`, `detail` and the HTTP `status` |
