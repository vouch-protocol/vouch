# Signed Media, Envelopes and Tool Checks Reference

You can sign a picture or a sound and check who made it, in every Vouch Protocol SDK: Python, TypeScript, Go, Rust, C++, .NET, Java and Swift (new in 5.0.0 outside Python). The same goes for sealed envelopes, signed routes, the transport manager and signed tools.

Your own code opens the pictures and sound and connects to the network. Vouch Protocol signs and checks the bytes you give it.

## Sign a picture and check it

The signed record is a short text you keep beside the file. Pass `publicKey` when you check, to name the signer you expect.

In Python and in the Rust core, the record has two signatures, Ed25519 and ML-DSA, and a check needs both. A `did:key` names the Ed25519 key alone, so give the ML-DSA key too. A `did:web` document lists both, and the check reads them there. If the check says `post_quantum_required`, the record was made with an older version: read it with `require_post_quantum=False`, or `vouch media verify photo.jpg --no-require-post-quantum`. A signer with no ML-DSA key is refused: run `vouch init --add-post-quantum-key`, or sign with `post_quantum=False`.

### Python

```python
# pip install "vouch-protocol[media]"
from vouch.profiles.media.native import sign_image_native, verify_image_native

signed = sign_image_native("photo.jpg", signer, signer.get_did(), "Ana")   # signer: a vouch.Signer
print(verify_image_native(signed.output_path, public_key=signer).is_valid)

# Someone else has your DID and your ML-DSA key ("vouch whoami --mldsa-key" prints it).
ml_key = signer.public_key_mldsa_multikey()
print(verify_image_native(signed.output_path, mldsa_public_key=ml_key).is_valid)
```

### TypeScript

```typescript
import { signImageNative, verifyImageNative } from '@vouch-protocol-official/sdk';

const { record } = signImageNative(data, seed, { did, displayName: 'Ana' });   // seed: your 32-byte private key
console.log(verifyImageNative(data, record).valid);
```

### Go

```go
// import "github.com/vouch-protocol/vouch/go-sidecar/media"
signed, err := media.SignImageNative(data, seed, media.Members{"did": did, "displayName": "Ana"})
answer, err := media.VerifyImageNative(data, signed["record"].(string), nil, media.Host{})
// answer["valid"]
```

### Rust

```rust
use vouch_core::sdk::{sign_image_native_with, verify_image_native, MediaHost};
use vouch_core::serde_json::json;

let signed = sign_image_native_with(&data, &agent, json!({"displayName": "Ana"}))?;   // agent: an AgentIdentity
let record = signed["record"].as_str().unwrap_or_default();
let keys = json!({"mldsaPublicKey": agent.public_key_mldsa_multikey()});
let answer = verify_image_native(&data, record, keys, &MediaHost::default())?;
// answer["valid"]
```

### C++

```cpp
#include "vouch_media.hpp"

vouch::Json members = vouch::Json::object();
members.set("did", vouch::Json::text(did));
members.set("displayName", vouch::Json::text("Ana"));
auto signed_file = vouch::media::sign_image_native(data, seed, members);
auto answer = vouch::media::verify_image_native(data, signed_file.at("record").as_text());
// answer.at("valid").as_boolean()
```

### .NET

```csharp
var signed = VouchMedia.SignImageNative(data, seed, new JsonObject { ["did"] = did, ["displayName"] = "Ana" });
var answer = VouchMedia.VerifyImageNative(data, (string)signed["record"]!);
// answer["valid"]
```

### Java

```java
var signed = VouchMedia.signImageNative(data, seed, Map.of("did", did, "displayName", "Ana"));
var answer = VouchMedia.verifyImageNative(data, (String) signed.get("record"));
// answer.get("valid")
```

### Swift

```swift
let signed = try VouchMedia.signImageNative(data, seed: seed, members: ["did": did, "displayName": "Ana"])
let answer = try VouchMedia.verifyImageNative(data, record: signed["record"] as! String)
// answer["valid"]
```

## Names per language

| Language | Sign a file | Check it | Transport manager |
|---|---|---|---|
| Python | `vouch.profiles.media.native.sign_image_native` | `verify_image_native` | `vouch.profiles.transport.manager.TransportManager` |
| TypeScript | `signImageNative` | `verifyImageNative` | `TransportManager` |
| Go | `media.SignImageNative` | `media.VerifyImageNative` | `transport.TransportManager` |
| Rust | `sdk::sign_image_native` | `sdk::verify_image_native` | `sdk::TransportManager` |
| C++ | `vouch::media::sign_image_native` | `vouch::media::verify_image_native` | `vouch::transport::TransportManager` |
| .NET | `VouchMedia.SignImageNative` | `VouchMedia.VerifyImageNative` | `TransportManager` |
| Java | `VouchMedia.signImageNative` | `VouchMedia.verifyImageNative` | `VouchTransport.TransportManager` |
| Swift | `VouchMedia.signImageNative` | `VouchMedia.verifyImageNative` | `TransportManager` |

## More things you can do

| What you want to do | Names (TypeScript spelling) |
|---|---|
| Sign what made an AI output, and check it | `signInferenceProvenance`, `verifyInferenceProvenance`, `checkReplay` |
| Say who wrote which line of a file | `observeAttribution`, `recordAttributionEdit`, `finalizeAttribution`, `verifyAttributionManifest`, `blameAttribution` |
| Mark a sound, and find the mark | `embedWatermark`, `detectWatermark` |
| Work with C2PA manifests and usage rules | `mediaManifest`, `manifestStore`, `c2paStep`, `covenant`, `checkCovenantCompliance` |
| Seal a credential in an envelope | `buildEnvelope`, `openEnvelope` |
| Sign and check where an agent can be reached | `buildRouteRecord`, `verifyRouteRecord`, `acceptRouteRecord` |
| Sign a tool and check it before calling it | `signTool`, `checkTool`, `approveTool`, `toolDigest` |
| Find private keys in a text | `scanText` |

Each language spells these its own way. For example `embedWatermark` is `embed_watermark` in Rust and C++, `EmbedWatermark` in Go and .NET, and `embedWatermark` in Java and Swift. TypeScript, Go, Rust, C++, .NET, Java and Swift take the same member names (such as `did`, `seedB64` and `record`) and give the same answers. Python has these under `vouch.profiles.media`, `vouch.profiles.transport` and `vouch.tools`.

## Envelopes, signed routes and signed tools

- An envelope carries a credential with a seal that shows it arrived whole. The proof inside the credential says who sent it, so check it with your usual verify call.
- A route record is where an agent can be reached, signed by the agent. Use `acceptRouteRecord` with the DID you are looking for.
- A signed tool carries its publisher's proof over its name, description and input schema. Check it before you call it. To sign the calls an agent makes, use `signTools`.
- The transport manager tries your transports in order and uses the first one that reaches the peer. You write the transports, so your code does the connecting.

In these examples, `credentialJson` is the signed credential as JSON text.

### Python

```python
from vouch.profiles.transport import build_envelope, build_route_record
from vouch.profiles.transport.envelope import VouchEnvelope
from vouch.tools.tool_registry import sign_tool, verify_tool

envelope = build_envelope(from_did=did, to_did=peer_did, payload=credential)
opened = VouchEnvelope.from_wire(envelope.to_wire())          # checks the seal

route = build_route_record(did=did, endpoint="https://a.example/inbox", private_key=private_key)
print(route.verify())

tool = sign_tool(signer, {"name": "read", "description": "Reads."})
print(verify_tool(tool, signer))
```

### TypeScript

```typescript
import { buildEnvelope, openEnvelope, buildRouteRecord, verifyRouteRecord,
  signTool, checkTool } from '@vouch-protocol-official/sdk';

const { wire } = buildEnvelope({ from: did, to: peerDid, payload: JSON.stringify(credential) });
const opened = openEnvelope(wire);                              // checks the seal

const { record } = buildRouteRecord({ seedB64, did, endpoint: 'https://a.example/inbox' });
console.log(verifyRouteRecord({ record }).valid);

const { tool } = signTool({ seedB64, did, tool: JSON.stringify({ name: 'read', description: 'Reads.' }) });
console.log(checkTool({ tool, publishers: { [did]: did } }).allowed);
```

### Go

```go
// import ".../go-sidecar/transport" and ".../go-sidecar/tools"
built, err := transport.BuildEnvelope(transport.Members{"from": did, "to": peerDid, "payload": credentialJson})
opened, err := transport.OpenEnvelope(built["wire"].(string))

route, err := transport.BuildRouteRecord(transport.Members{"seedB64": seedB64, "did": did, "endpoint": "https://a.example/inbox"})
checked, err := transport.VerifyRouteRecord(transport.Members{"record": route["record"]})

signed, err := tools.SignTool(tools.Members{"seedB64": seedB64, "did": did, "tool": toolJSON})
answer, err := tools.CheckTool(tools.Members{"tool": signed["tool"], "publishers": map[string]string{did: did}})
```

### Rust

```rust
use vouch_core::sdk;
use vouch_core::serde_json::json;

let built = sdk::build_envelope(json!({"from": did, "to": peer_did, "payload": credential_json}))?;
let opened = sdk::open_envelope(built["wire"].as_str().unwrap_or_default())?;

let route = sdk::build_route_record(json!({"seedB64": seed_b64, "did": did, "endpoint": "https://a.example/inbox"}))?;
let checked = sdk::verify_route_record(json!({"record": route["record"]}))?;

let signed = sdk::sign_tool(json!({"seedB64": seed_b64, "did": did, "tool": tool_json}))?;
let answer = sdk::check_tool(json!({"tool": signed["tool"], "publishers": {did: did}}))?;
```

### C++

```cpp
// #include "vouch_media.hpp"; each call takes a vouch::Json object of members
auto built = vouch::transport::build_envelope(envelope_members);   // from, to, payload
auto opened = vouch::transport::open_envelope(built.at("wire").as_text());
auto route = vouch::transport::build_route_record(route_members);  // seedB64, did, endpoint
auto checked = vouch::transport::verify_route_record(check_members);  // record
auto signed_tool = vouch::tools::sign_tool(tool_members);          // seedB64, did, tool
auto answer = vouch::tools::check_tool(publisher_members);         // tool, publishers
```

### .NET

```csharp
var built = VouchTransport.BuildEnvelope(new JsonObject { ["from"] = did, ["to"] = peerDid, ["payload"] = credentialJson });
var opened = VouchTransport.OpenEnvelope((string)built["wire"]!);

var route = VouchTransport.BuildRouteRecord(new JsonObject { ["seedB64"] = seedB64, ["did"] = did, ["endpoint"] = "https://a.example/inbox" });
var checkedRoute = VouchTransport.VerifyRouteRecord(new JsonObject { ["record"] = (string)route["record"]! });

var signed = VouchTools.SignTool(new JsonObject { ["seedB64"] = seedB64, ["did"] = did, ["tool"] = toolJson });
var answer = VouchTools.CheckTool(new JsonObject { ["tool"] = (string)signed["tool"]!, ["publishers"] = new JsonObject { [did] = did } });
```

### Java

```java
var built = VouchTransport.buildEnvelope(Map.of("from", did, "to", peerDid, "payload", credentialJson));
var opened = VouchTransport.openEnvelope((String) built.get("wire"));

var route = VouchTransport.buildRouteRecord(Map.of("seedB64", seedB64, "did", did, "endpoint", "https://a.example/inbox"));
var checked = VouchTransport.verifyRouteRecord(Map.of("record", route.get("record")));

var signed = VouchTools.signTool(Map.of("seedB64", seedB64, "did", did, "tool", toolJson));
var answer = VouchTools.checkTool(Map.of("tool", signed.get("tool"), "publishers", Map.of(did, did)));
```

### Swift

```swift
let built = try VouchTransport.buildEnvelope(["from": did, "to": peerDid, "payload": credentialJson])
let opened = try VouchTransport.openEnvelope(built["wire"] as! String)

let route = try VouchTransport.buildRouteRecord(["seedB64": seedB64, "did": did, "endpoint": "https://a.example/inbox"])
let checked = try VouchTransport.verifyRouteRecord(["record": route["record"]!])

let signed = try VouchTools.signTool(["seedB64": seedB64, "did": did, "tool": toolJSON])
let answer = try VouchTools.checkTool(["tool": signed["tool"]!, "publishers": [did: did]])
```

## See also

`transport.md` for reaching an agent by DID, and `language-sdks.md` for what each SDK includes.
