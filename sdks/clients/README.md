# Vouch API clients (auto-generated)

Typed HTTP clients for the Vouch Protocol API (#35), generated from the OpenAPI spec with
[openapi-generator](https://openapi-generator.tech). These talk to the media
server (sign / verify / audio endpoints): `vouch media serve` from the
`vouch-protocol` package (`pip install "vouch-protocol[media-server]"`), on
`127.0.0.1:21001` by default. They are separate from the in-process `core` SDKs
(which do crypto locally with no network), and from the signing sidecar the
browser extension uses (`vouch sidecar`, port 8877).

```
sdks/clients/
  openapi.json    the source spec (exported from the FastAPI app)
  typescript/     typescript-fetch client
  python/         python client (package: vouch_api_client)
  generate.sh     regenerate both from openapi.json
```

## Endpoints covered

`GET /health`, `POST /sign`, `POST /verify`, and the audio service
(`GET /audio/health`, `POST /audio/embed`, `POST /audio/detect`,
`POST /audio/sign`), with typed request/response models for each. The `verify`
response carries `title`, `identity_version` and `unverified_fields` for C2PA
media. A media server needs
`Authorization: Bearer <token>` on every call except the health checks: the token is `VOUCH_MEDIA_TOKEN`, or the one it keeps in `$VOUCH_DIR/media-token`.

## Regenerate

```
./generate.sh                 # downloads openapi-generator, regenerates clients
REFRESH_SPEC=1 ./generate.sh  # also re-exports openapi.json from vouch.servers.media.server first
```

`generate.sh` downloads `openapi-generator-cli.jar` (gitignored) and runs it with
Java. To regenerate for other languages, add a target, for example:

```
java -jar openapi-generator-cli.jar generate -i openapi.json -g go     -o go
java -jar openapi-generator-cli.jar generate -i openapi.json -g csharp -o csharp
```

## Use

TypeScript:

```ts
import { DefaultApi, Configuration } from './typescript/src';
const api = new DefaultApi(new Configuration({ basePath: 'http://127.0.0.1:21001' }));
const res = await api.verifyVerifyPost({ verifyRequest: { /* ... */ } });
```

Python:

```python
from vouch_api_client import ApiClient, Configuration
from vouch_api_client.api.default_api import DefaultApi
api = DefaultApi(ApiClient(Configuration(host="http://127.0.0.1:21001")))
res = api.verify_image_verify_post(verify_request={...})
```
