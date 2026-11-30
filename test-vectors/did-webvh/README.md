# did:webvh v1.0 vectors

Shared cases for did:webvh resolution and creation. The Python reference is
`vouch/did_webvh.py`; every port (TypeScript, Go, Rust) must give the same
answer for every case in `vector.json`.

`generate.py` writes `vector.json` and `example.jsonl`. Keys come from fixed
seeds (Ed25519 seed `n` is the number `n` as 32 big-endian bytes, the same
seeds the did:webvh test suite uses), every time is fixed, and `now` is
pinned to 2026-11-30T00:00:00Z. Each case carries the code it was written to end with
(`intent`); the generator stops if the implementation disagrees. Re-running it
gives no diff.

```bash
python3 test-vectors/did-webvh/generate.py
```

## Layout

`vector.json` has these top-level keys:

- `description`, `module`, `spec_reference`, `version`, `pinned`.
- `defaults`: the default limits (`maxBytes` 1 MiB, `maxEntries` 1000,
  `maxLineBytes` 128 KiB, `maxProofs` 4, `maxUpdateKeys` 32,
  `maxNextKeyHashes` 32), the nesting limit per line (`maxDepth` 64) and how
  far a versionTime may be ahead of `now` (`maxFutureSeconds` 300).
- `parse`: DIDs for `parse_did_webvh` and `did_webvh_to_url`.

  ```json
  {"name": "port-and-path", "intent": "ok", "note": "",
   "did": "did:webvh:QmUy...:example.com%3A3000:dids:issuer",
   "expected": {"scid": "QmUy...", "host": "example.com", "port": 3000,
                "path": ["dids", "issuer"],
                "url": "https://example.com:3000/dids/issuer/did.jsonl"}}
  ```

  A refused DID has `"expected": {"error": {"code": "invalidDid", "text": "..."}}`.

- `logs`: logs for `verify_did_webvh_log`.

  ```json
  {"name": "pre-rotation", "intent": "ok", "note": "...", "source": "vouch",
   "did": "did:webvh:Qm...:example.com",
   "log": "{\"versionId\":\"1-Qm...\",...}\n...",
   "now": "2026-11-30T00:00:00Z",
   "options": {},
   "expected": {"document": {...}, "metadata": {...},
                "versionNumber": 3, "latestVersionId": "3-Qm..."}}
  ```

  The log bytes are `log` encoded as UTF-8, or `log_b64` decoded when the
  bytes are not UTF-8. `options` may hold `versionId`, `versionTime`,
  `versionNumber`, `seenVersionId` and `limits` (any of the `defaults` names;
  the rest keep their defaults). A refused log has
  `"expected": {"error": {"code": "...", "text": "...", "entry": 2}}`, where
  `entry` is the 1-based line, or null when the problem is not in one entry.
  `document` is the selected state exactly as the log holds it.

- `create`: inputs for `create_log` (the Ed25519 key of `seed`, a domain, a
  path and a time) and the DID, log URL and log it must give, byte for byte.

  ```json
  {"name": "example", "seed": 100, "domain": "example.com", "path": [],
   "now": "2026-01-01T00:00:00Z",
   "expected": {"did": "did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com",
                "url": "https://example.com/.well-known/did.jsonl",
                "log": "{\"versionId\":\"1-Qm...\",...}\n"}}
  ```

`example.jsonl` is the log of the first `create` case: one entry that lists
the key of seed 100 as `#key-1` under `assertionMethod`. The docs use it as
their example log.

The error codes are `invalidDid`, `notFound`, `unsupported`, `deactivated`
and `tooLarge` (and, for fetching, `timeout` and `fetchFailed`). The texts
are fixed. When a log has more than one problem, the order of the checks in
the `vouch.did_webvh` module docstring decides which one is reported.

## Logs from the did:webvh test suite

`suite/` holds logs copied unchanged from the did:webvh test suite,
<https://github.com/decentralized-identity/didwebvh-test-suite>, at commit
435139032d93903859fc090cbf2ee2100a2e45ff. Each file is
`vectors/<scenario>/<implementation>/did.jsonl` there, saved as
`<scenario>--<implementation>.jsonl`. Their cases in `vector.json` are named
`suite-<scenario>-<implementation>` and record the source path. The expected
outcomes are this implementation's, under its scope: witnesses, moves and
other method versions are `unsupported`, and the suite's `invalidProof` and
`invalidParameters` codes are `invalidDid` here.

Those files are licensed under the Apache License, Version 2.0:

> Licensed under the Apache License, Version 2.0 (the "License"); you may not
> use these files except in compliance with the License. You may obtain a copy
> of the License at http://www.apache.org/licenses/LICENSE-2.0
>
> Unless required by applicable law or agreed to in writing, software
> distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
> WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
> License for the specific language governing permissions and limitations
> under the License.

Several parse cases come from the same suite's `resolve-did` scripts; their
`note` says so.
