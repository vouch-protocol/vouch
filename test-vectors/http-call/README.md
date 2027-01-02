# Guarding an HTTP request

`vector.json` holds requests as a server received them, and what the Python guard (`RouteGuard`) answered to each. Every SDK with an HTTP guard plays it and must give the same answer. `generate.py` writes the file, and `generate.py --check` says whether it is up to date.

At the top: `action` is what the route asks a credential to name, `target` is the guard's target, and `maxBytes` is the policy's `credential.maxBytes`. `peer.spiffeId` is the workload the signer binds itself to, and `peer.bundles` holds the certificate authorities of each trust domain, as PEM, for the cases that check the caller's workload.

Each case:

| Member | What it is |
|---|---|
| `name` | What the case shows |
| `request.method`, `request.scheme` | The method, and `http` or `https` |
| `request.target` | The path and query as the client sent them |
| `request.headers` | Every header line as a `[name, value]` pair, in order |
| `request.body` | The body as text, or null for none. The test puts the credential's JSON text where the body says `@credential@` |
| `request.server` | The server's own host and port |
| `request.routePath` | Only in some cases: the path the router matched, decoded. Without it, the router saw the whole path |
| `request.bodyB64` | Only in some cases of `overPath`: the body's bytes in base64, when they are no text, as a photo is. `body` is then null |
| `request.bodyFails` | Only in some cases: true when the body gives its bytes and then breaks off, before its end |
| `sign` | The resource the test signs a fresh credential for |
| `credential` | `header` sends it in `Vouch-Credential`, `twice` sends two copies, `long` sends `maxBytes` + 1 letters in its place, anything else sends none. A body may carry it too, in `vouchProtocol.credential` |
| `allow` | The resources the policy lets the signer act on |
| `route.resource` | The route's template, or null for the method, URL and body |
| `route.params` | The route's path parameters |
| `route.bindBody` | Whether the default resource binds the body |
| `route.amount` | Only in some cases: where the route reads what the request spends. `total` is a path parameter, or else a member of the JSON body, or a query parameter for a method that carries no body, such as GET. `path:total`, `body:total` and `query:total` name the place outright |
| `route.bodyHasNoAmount` | Only in some cases: true when the route's owner says that its body never holds the amount. A plain name is then a path parameter only |
| `route.bodyCredential` | Only in some cases: true when a route whose signature leaves the body out takes a credential from the body too. The guard then refuses a body it cannot read whole as JSON |
| `amount` | Only in some cases: the amount the credential states |
| `sent` | Only in some cases: how often the same request is sent. `expect` is the last answer, and every answer before it lets the request through |
| `peer` | null for a guard that does not check the caller's workload. Otherwise the signer also signs a binding to `peer.spiffeId` at the top, the guard checks it, and it reads the client certificate with `peer.bundles` |
| `peer.chain` | The client certificate the TLS layer verified, as PEM, leaf first, or null when the client showed none |
| `expect` | `allowed`, for a refusal `reason`, `detail` and the HTTP `status`, and for an allowed request `lookedInBody`, which says whether the guard looked for a credential in the body. A case with `request.bodyFails` says only that the request is refused, as each language has its own words for a body that breaks off |

`overPath` holds more cases of the same shape, for the SDKs whose web frameworks may take a field of the request before the path parameter of the same name. `reads` says which: `form` for ASP.NET Core and Spring, `query` for Spring alone. The other SDKs' frameworks read the path parameter from the path, so their guards do not ask for this.

`templates` says for each `resource` whether a route can be made with it. Where it cannot, making the route fails, or, where nothing makes a route first, every request to it is refused.
