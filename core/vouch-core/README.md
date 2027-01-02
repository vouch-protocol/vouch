# vouch-core

The Rust core of Vouch Protocol: an identity that signs, a guard that decides
whether a call may run, and the primitives that every other language SDK uses.
Apache-2.0.

**Reference:** [docs.rs/vouch-core](https://docs.rs/vouch-core). The policy file
and the refusal reasons are in the
[developer reference](https://vouch-protocol.org/reference/).

## Install

The SDK (`vouch_core::sdk`) is behind the `sdk` feature. It is new in
5.0.0, and so is every example on this page that uses it.

```toml
vouch-core = { version = "5", features = ["sdk"] }
serde_json = "1"
```

## Sign, verify, hand on a permission and guard a call

```rust
use serde_json::{json, Value};
use vouch_core::multikey;
use vouch_core::sdk::{AgentIdentity, Call, Guard, Rules, SignOptions};

/// An identity's two public keys, as a policy file pins them.
fn pins(who: &AgentIdentity) -> Result<Value, Box<dyn std::error::Error>> {
    let mldsa = who.mldsa_public_key().ok_or("no ML-DSA key")?;
    Ok(json!({
        "ed25519": multikey::encode_ed25519_public(&who.public_key())?,
        "mldsa": multikey::encode_mldsa_public(&mldsa)?,
    }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Sign: an identity signs what it wants to do. It holds an Ed25519
    //    key and an ML-DSA-44 key, and signs with both.
    let boss = AgentIdentity::create()?;
    let credential = boss.sign("read_customer", "crm", "customers/7")?;

    // 2. Verify: anyone who trusts the boss's keys can check it. A did:key
    //    names only the Ed25519 key, so the ML-DSA key is given too.
    let mut reader = AgentIdentity::create()?;
    reader.trust(boss.did(), &boss.public_key(), boss.mldsa_public_key().as_deref())?;
    assert!(reader.verify(&credential).valid);

    // 3. Hand on a permission: the helper may read customers, nothing else.
    //    Its line holds its DID and its ML-DSA key, so nobody pins that key.
    let helper = AgentIdentity::create()?;
    let grant = boss.delegate(&helper.agent_line()?, "read_customer", "crm", "customers")?;
    let helper_credential = helper.sign_with(
        "read_customer",
        "crm",
        "customers/9",
        SignOptions { parent_credential: Some(&grant), ..Default::default() },
    )?;

    // 4. Guard a call: the server trusts the boss, so it accepts the helper.
    //    The policy pins the boss's ML-DSA key, and no other.
    let policy = json!({"version": 1, "target": "crm", "trust": {
        "roots": [boss.did()],
        "keys": {boss.did(): pins(&boss)?},
    }});
    let rules = Rules::from_json(&policy.to_string())?;
    let gate = Guard::new(rules.allow("read_customer", "customers/**")?)?;
    let call = Call::new("read_customer", "customers/9");
    let row = gate.run(&helper_credential, &call, || "customer 9")?;
    assert_eq!(row, "customer 9");

    // A credential works once. `help` says what the caller can do next.
    let no = gate.check(&helper_credential, &call);
    assert!(!no.allowed);
    println!("{:?} {:?}", no.reason, no.help);
    Ok(())
}
```

## Why a call was refused, how long a grant may last, and rules with exceptions

A refused decision says why in `reason`, and which check said no in `detail`.
`credential.maxGrantLifetime` in the policy limits how long any grant in the
chain may last. A rule's `except` list leaves part of what it allows out.

```rust
use serde_json::{json, Value};
use vouch_core::multikey;
use vouch_core::sdk::{AgentIdentity, Call, DelegateOptions, Guard, RuleOptions, Rules, SignOptions};

/// An identity's two public keys, as a policy file pins them.
fn pins(who: &AgentIdentity) -> Result<Value, Box<dyn std::error::Error>> {
    let mldsa = who.mldsa_public_key().ok_or("no ML-DSA key")?;
    Ok(json!({
        "ed25519": multikey::encode_ed25519_public(&who.public_key())?,
        "mldsa": multikey::encode_mldsa_public(&mldsa)?,
    }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let boss = AgentIdentity::create()?;
    let helper = AgentIdentity::create()?;

    // Grants may last one hour at most here.
    let policy = json!({"version": 1, "target": "crm",
        "trust": {"roots": [boss.did()],
                  "keys": {boss.did(): pins(&boss)?}},
        "credential": {"maxGrantLifetime": "1h"}});
    let options = RuleOptions { except: &["customers/vip/**"], ..Default::default() };
    let rules = Rules::from_json(&policy.to_string())?
        .allow_with("read_customer", "customers/**", options)?;
    let gate = Guard::new(rules)?;

    // A grant for one day is longer than this server accepts.
    let long = boss.delegate_with(
        &helper.agent_line()?,
        "read_customer",
        "crm",
        "customers",
        DelegateOptions { valid_seconds: Some(86_400), ..Default::default() },
    )?;
    let signed = |resource: &str, grant: &str| {
        helper.sign_with(
            "read_customer",
            "crm",
            resource,
            SignOptions { parent_credential: Some(grant), ..Default::default() },
        )
    };
    let no = gate.check(&signed("customers/7", &long)?, &Call::new("read_customer", "customers/7"));
    assert!(!no.allowed);
    println!("{:?}: {:?}", no.reason, no.detail);

    // A short grant passes, except for what the rule leaves out.
    let short = boss.delegate(&helper.agent_line()?, "read_customer", "crm", "customers")?;
    let call = Call::new("read_customer", "customers/7");
    assert!(gate.check(&signed("customers/7", &short)?, &call).allowed);
    let vip = Call::new("read_customer", "customers/vip/1");
    assert!(!gate.check(&signed("customers/vip/1", &short)?, &vip).allowed);
    Ok(())
}
```

## Identities and keys

```rust
use vouch_core::sdk::AgentIdentity;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A did:web identity for your own domain.
    let shop = AgentIdentity::create_for_domain("shop.example.com")?;
    assert_eq!(shop.did(), "did:web:shop.example.com");

    // Save it in your Vouch Protocol folder, locked with a password, and open
    // it again. VOUCH_KEY_PASSPHRASE unlocks it. The folder is ~/.vouch, or
    // the one VOUCH_DIR names: this example keeps to a folder of its own.
    let folder = std::env::temp_dir().join(format!("vouch-example-{}", std::process::id()));
    std::env::set_var("VOUCH_DIR", &folder);
    shop.save(Some("a long passphrase"), None)?;
    std::env::set_var("VOUCH_KEY_PASSPHRASE", "a long passphrase");
    let again = AgentIdentity::load_saved(Some(shop.did()))?;

    // With None, load_saved uses what VOUCH_KEY names: a key, a file or a DID.
    assert_eq!(again.did(), shop.did());
    std::fs::remove_dir_all(&folder)?;
    Ok(())
}
```

A key can stay in a cloud key service or a security module. You give a function
that signs the bytes. Such an identity holds no ML-DSA key here, so it signs
with its Ed25519 key alone, and only when told to. A verifier takes that only
when it opts out of the post-quantum default.

```rust
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::multikey;
use vouch_core::sdk::{AgentIdentity, SignOptions, VerifyOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key_service = Ed25519KeyPair::generate()?; // stands in for your service
    let public_key = multikey::encode_ed25519_public(&key_service.public_key())?;

    let agent = AgentIdentity::from_backend(
        "did:web:shop.example.com",
        &public_key,
        move |bytes| Ok(key_service.sign(bytes).to_vec()),
    )?;
    assert!(agent.sign("pay", "bank", "accounts/7").is_err());

    let classical = SignOptions { post_quantum: false, ..Default::default() };
    let credential = agent.sign_with("pay", "bank", "accounts/7", classical)?;
    let opt_out = VerifyOptions { require_post_quantum: false, ..Default::default() };
    assert!(agent.verify_with(&credential, &opt_out).valid);
    Ok(())
}
```

## Say how much, and hand on a smaller permission

```rust
use vouch_core::sdk::{AgentIdentity, DelegateOptions, SignOptions, VerifyOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let boss = AgentIdentity::create()?;
    let helper = AgentIdentity::create()?;

    // The helper may pay from this account, at most 50 each time.
    let grant = boss.delegate_with(
        helper.did(),
        "pay",
        "bank",
        "accounts/7",
        DelegateOptions { max_spend: Some(50.0), ..Default::default() },
    )?;
    let credential = helper.sign_with(
        "pay",
        "bank",
        "accounts/7",
        SignOptions { amount: Some(20.0), parent_credential: Some(&grant), ..Default::default() },
    )?;

    // A third party accepts the helper because its permission starts at the boss.
    // It is given both keys of each, as a did:key names only the Ed25519 key.
    let mut server = AgentIdentity::create()?;
    server.trust(helper.did(), &helper.public_key(), helper.mldsa_public_key().as_deref())?;
    server.trust(boss.did(), &boss.public_key(), boss.mldsa_public_key().as_deref())?;
    let options = VerifyOptions { trusted_root: vec![boss.did()], ..Default::default() };
    let outcome = server.verify_with(&credential, &options);
    assert!(outcome.valid, "{:?}", outcome.reason);
    println!("{}", outcome.passport.unwrap());
    Ok(())
}
```

## Read a credential, and sign any JSON document

`data_integrity::sign` adds the proof to the document. `build_proof` gives you
the proof alone.

```rust
use serde_json::{json, Value};
use vouch_core::data_integrity::{self, verify_proof, BuildProofOptions};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::sdk::AgentIdentity;
use vouch_core::{decision, jcs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // What a credential says. `passport` reads it and does not verify it.
    let agent = AgentIdentity::create()?;
    let credential: Value = serde_json::from_str(&agent.sign("read", "crm", "customers/7")?)?;
    let read = decision::passport(&credential, &[]);
    assert_eq!(read["intent"]["resource"], "customers/7");

    // Is it well formed? This checks the shape only, never trust.
    let shape = decision::structure_only_json(&json!({
        "credential": credential.to_string(),
        "now": credential["validFrom"],
    }))?;
    assert!(shape["problem"].is_null(), "{}", shape["problem"]);

    // One signature on any JSON document.
    let key = Ed25519KeyPair::generate()?;
    let signed = data_integrity::sign(
        &json!({"note": "shipped", "order": 7}),
        &key.seed(),
        &BuildProofOptions {
            verification_method: format!("{}#key-1", key.did_key()),
            proof_purpose: "assertionMethod".into(),
            created: "2026-07-01T00:00:00Z".into(),
        },
    )?;
    assert!(verify_proof(&signed, &key.public_key())?);

    // The bytes that were signed, the same in every language.
    assert_eq!(jcs::canonicalize_to_string(&json!({"b": 1, "a": 2})), r#"{"a":2,"b":1}"#);
    Ok(())
}
```

`credentials::sign_vouch_credential`, `credentials::sign_sub_grant` and
`issuance::issue_credential` build and sign credentials when you want to set
every field yourself. `AgentIdentity` uses them.

## Check a credential from the command line (`verify_credential`)

Reads a signed Vouch Protocol credential JSON file, verifies it against a required trusted issuer DID, and prints the issuer the credential names, the DID you trusted, the verification result and any refusal reason:

```sh
cargo run --example verify_credential -- credential.json <issuer DID>
```

For example:

```sh
cargo run --example verify_credential -- credential.json did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
```

### Example output (valid)

```text
issuer:  did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
trusted: did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
valid:   true
```

### Example output (refused after tampering one character)

```text
issuer:  did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
trusted: did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
valid:   false
reason:  the signature does not verify
```

### Example output (refused for untrusted issuer)

```text
issuer:  did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
trusted: did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH
valid:   false
reason:  the issuer is not one of the trusted keys
```

## Guard tool calls

A guard says yes only when a rule allows the call. It takes an MCP
`tools/call`, a tool call from the OpenAI API, an A2A agent card and a Hasura
request. An agent card that lists the Vouch Protocol A2A extension
(`agent_card::A2A_EXTENSION_URI`) has its credential in that entry: see
[the guide](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md).

```rust
use serde_json::{json, Value};
use vouch_core::multikey;
use vouch_core::sdk::{AgentIdentity, Guard, HasuraWebhook, Rules, ToolOptions};

fn main() -> Result<(), vouch_core::sdk::BoxError> {
    let agent = AgentIdentity::create()?;
    // A did:key names only the Ed25519 key, so the policy pins the ML-DSA key.
    let mldsa = agent.mldsa_public_key().ok_or("no ML-DSA key")?;
    let policy = json!({"version": 1, "target": "crm", "trust": {
        "roots": [agent.did()],
        "keys": {agent.did(): {
            "ed25519": multikey::encode_ed25519_public(&agent.public_key())?,
            "mldsa": multikey::encode_mldsa_public(&mldsa)?,
        }},
    }});
    let rules = || -> Result<Rules, vouch_core::sdk::PolicyError> {
        Rules::from_json(&policy.to_string())?.allow("read_customer", "customers/**")
    };
    let gate = Guard::new(rules()?)?;
    let tool = || ToolOptions { resource: Some("customers/{id}"), ..Default::default() };

    // MCP: the credential travels in `_meta`.
    let params = json!({
        "name": "read_customer",
        "arguments": {"id": 7},
        "_meta": {"com.vouch-protocol/credential":
            agent.sign("read_customer", "crm", "customers/7")?},
    });
    assert!(gate.check_tool_call_with(&params.to_string(), tool()).allowed);

    // OpenAI: the credential comes beside the call.
    let call = json!({"type": "function", "id": "call_1",
        "function": {"name": "read_customer", "arguments": "{\"id\": 8}"}});
    let credential = agent.sign("read_customer", "crm", "customers/8")?;
    let decision =
        gate.check_openai_tool_call(&call.to_string(), &credential, Some("customers/{id}"), None);
    assert!(decision.allowed, "{:?}", decision.reason);
    assert_eq!(decision.arguments.unwrap()["id"], 8);

    // A2A: give the card's text as you got it. This one carries no credential.
    assert!(!gate.check_agent_card(r#"{"name": "Billing agent"}"#, false).allowed);

    // Hasura: serve `authenticate` as your auth webhook.
    let hook = HasuraWebhook::new(Guard::new(rules()?)?, "https://db.example.com/v1/graphql", Value::Null)?;
    assert_eq!(hook.authenticate(&[]).status, 401);
    Ok(())
}
```

## The policy file, rules alone and stopping an agent

```rust
use vouch_core::sdk::{AgentIdentity, Guard, Policy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let boss = AgentIdentity::create()?;
    let folder = std::env::temp_dir().join(format!("vouch-policy-{}", std::process::id()));
    std::fs::create_dir_all(&folder)?;
    let file = folder.join("vouch-policy.json");
    std::fs::write(
        &file,
        format!(
            r#"{{"version": 1, "target": "crm", "trust": {{"roots": ["{}"]}},
                "rules": [{{"did": "*", "allow": [
                    {{"action": "read_customer", "resource": "customers/**"}}]}}]}}"#,
            boss.did()
        ),
    )?;

    // load() reads VOUCH_POLICY or ./vouch-policy.json. load_file takes a path.
    let policy = Policy::load_file(&file)?;
    let answer = policy.check_rules(boss.did(), "read_customer", "crm", "customers/7", None);
    assert!(answer.allow);

    // Stop an agent at this server, and let it in again.
    let gate = Guard::new(policy)?;
    let done = gate.revoke("did:web:rogue.example")?;
    println!("{}", done.message);
    assert_eq!(gate.revoked()?.len(), 1);
    gate.unrevoke("did:web:rogue.example")?;

    // What to say after a no.
    let help = vouch_core::help::help_for("credential already used", None);
    assert!(help.is_some());
    Ok(())
}
```

A script with no guard uses `sdk::revoke`, `sdk::unrevoke` and `sdk::revoked`
with the policy file's path.

## More checks on a guard

`GuardOptions` adds facts a guard must ask for. Each is a function of yours.
An error from it refuses the call.

```rust
use std::sync::Arc;
use vouch_core::sdk::{
    telemetry, AuthorityEpochs, Guard, GuardOptions, MemoryReplayStore, RevocationRegistry, Rules,
    SpiffeBindings,
};

fn main() -> Result<(), vouch_core::sdk::BoxError> {
    // A list of revoked DIDs. Write your own RevocationStore to share it.
    let registry = Arc::new(RevocationRegistry::new());
    registry.revoke("did:web:rogue.example", None)?;
    let listed = registry.clone();

    // Cancel every grant given before an authority's latest epoch.
    let authority = "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH";
    let epochs = Arc::new(AuthorityEpochs::new(&serde_json::json!([authority]))?);

    let options = GuardOptions::new()
        .replay_store(MemoryReplayStore::with_capacity(10_000))
        .revocation_registry(move |did| listed.is_revoked(did))
        .authority_epochs(epochs)
        // The workload a credential is tied to. The file is the one `vouch bind` writes.
        .spiffe(SpiffeBindings::from_file("bindings.json"))
        // Ask for a live session, and whether the authority still stands.
        .last_pulse(|_did| Ok(Some("2026-07-01T00:00:00Z".into())))
        .authority_source(|_did| Ok(serde_json::json!({"status": "active"})))
        // One span for each decision, to put on your tracer.
        .on_span(&[], |span| println!("{}", span["name"]));
    let rules = Rules::new("crm").trusted_root(authority).allow("read_customer", "customers/**")?;
    let _gate = Guard::with_options(rules, options)?;

    // One span for each sign, verify and live pass check, such as for OpenTelemetry.
    telemetry::enable(|span| println!("{}", span["name"]));
    telemetry::disable();
    Ok(())
}
```

## Sign an agent card

Give the card as the text you will serve. Every address in it must be the
agent's own. An error says which one is not.

```rust
use vouch_core::sdk::AgentIdentity;

fn main() -> vouch_core::Result<()> {
    let agent = AgentIdentity::create_for_domain("agents.example.com")?;
    let card = r#"{"name": "Billing agent", "url": "https://agents.example.com/a2a"}"#;
    let signed = agent.sign_agent_card(card)?;
    assert!(signed.contains("vouchCredential"));
    Ok(())
}
```

## Check an HTTP request (new in 5.1.0)

This runs on your server, before the handler. The request must bring a
credential in the `Vouch-Credential` header that names this action and this
exact request. It gives the same answers as the Python and TypeScript guards,
and the refusal to send back (401, 403, 413 or 503).

```rust
use serde_json::json;
use vouch_core::multikey;
use vouch_core::sdk::{AgentIdentity, Guard, HttpCall, HttpGuard, HttpRoute, Rules};

fn main() -> Result<(), vouch_core::sdk::BoxError> {
    let agent = AgentIdentity::create()?;
    // A did:key names only the Ed25519 key, so the policy pins the ML-DSA key.
    let mldsa = agent.mldsa_public_key().ok_or("no ML-DSA key")?;
    let policy = json!({"version": 1, "target": "api", "trust": {
        "roots": [agent.did()],
        "keys": {agent.did(): {
            "ed25519": multikey::encode_ed25519_public(&agent.public_key())?,
            "mldsa": multikey::encode_mldsa_public(&mldsa)?,
        }},
    }});
    let gate = Guard::new(Rules::from_json(&policy.to_string())?.allow("read", "**")?)?;

    let credential = agent.sign("read", "api", "GET https://api.example/items")?;
    let call = HttpCall {
        method: "GET",
        scheme: "https",
        target: "/items", // the path and query as the client sent them
        headers: vec![
            ("Host".into(), "api.example".into()),
            ("Vouch-Credential".into(), credential),
        ],
        body: Some(b""),
        // peer_certificate: Some(&chain), // the client certificate your TLS layer checked
        ..Default::default()
    };
    let d = HttpGuard::new(&gate).check(&call, &HttpRoute::new("read"));
    assert!(d.allowed(), "{}", d.body); // on a no, answer d.status with d.body
    Ok(())
}
```

To hold a spending cap to what a request spends, name the amount and say where
it is:

```rust
use vouch_core::sdk::HttpRoute;

// POST /pay/5: the path says it.
let mut pay = HttpRoute::new("pay");
pay.amount = Some("path:total");
pay.params.insert("total".into(), "5".into()); // what your router matched
// POST /charge with {"total": 5}: the JSON body says it.
let mut charge = HttpRoute::new("charge");
charge.amount = Some("body:total");
```

A few things to know:

- Many servers stop a header at 8 KB, and a credential can be larger. So a
  request with a JSON body can carry it there, as `{"vouchProtocol":
  {"credential": {...}}, ...}`, with `livePass` and `sessionProof` beside it
  (new in 5.1.0). The credential then names the URL and `#sha256:` with the
  SHA-256 of the other members in canonical form (RFC 8785). A request that
  uses the body and a header is refused.
- On a route with its own `resource` or with `bind_body` off, the signature does
  not cover the body. So the guard does not look in it, and `looked_in_body` in
  the answer is false: use nothing from `vouchProtocol` there. Set
  `body_credential = true` to take a credential from the body there too. The
  guard then refuses a body it cannot read whole as JSON.
- `target` is the whole path the client asked for. In a nested axum router, take
  it from `OriginalUri`. A credential for `/x` does not open `/admin/x`.
- `path:total` is a path parameter in `route.params`, and `body:total` is a
  member of the JSON body. Write the place your
  handler reads. Plain `total` works too, and the guard then looks in the path,
  then in the JSON body, or in the query on a `GET`. When it reads the amount
  outside the path, it logs once what to write.
  For the query, write `query:total`, and read it from the query and nowhere
  else. A request that also says the amount somewhere else, or under a
  name such as `Total`, `[total]` or `order.total`, is refused.
- Beside an amount in the URL, a body the guard cannot look into, such as an
  upload, is refused. Set `route.body_has_no_amount = true` when the handler
  never takes the amount from the body.
- On a route with an amount, the query and a form may each have at most 500
  parts, and a `GET` has no body. Some servers read no further than that.
- `body` is `Some(b"")` for a request with no body. `None` says that you could
  not read it, and the request is refused.
- `HttpRoute::new("read").resource("reports/{name}")?` names what the route acts
  on. A resource such as `files/{path...}` could not work, and gives an error.

To read the caller's workload from its mTLS client certificate, build the
guard with `GuardOptions::peer_certificate` and set `peer_certificate` on the
`HttpCall` to the chain your TLS layer verified, in DER, leaf first. The guard
then reads the caller's SPIFFE ID from that certificate and from nothing else.

## Sign the calls your agent makes

```rust
use serde_json::{json, Value};
use vouch_core::sdk::{sign_tools, AgentIdentity, McpSession, SignToolsOptions};
use vouch_core::sdk::calls::{CallOptions, Tool};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let agent = AgentIdentity::create()?;

    // Your own functions: each run is signed first.
    let read: Tool = Box::new(|args: &Value, _credential: &str| Ok(args["id"].clone()));
    let tools = sign_tools(
        &agent,
        vec![("read_report", read)],
        SignToolsOptions { target: Some("reports-api"), ..Default::default() },
    );
    assert_eq!(tools["read_report"].run(&json!({"id": 3}))?, json!(3));

    // A tool on a guarded MCP server. The two functions are your MCP client.
    let mut session = McpSession::new(
        |_cursor| {
            Ok(json!({"tools": [{"name": "read_customer",
                "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}},
                "_meta": {"com.vouch-protocol/intent":
                    {"resource": "customers/{id}"}}}]})
            .to_string())
        },
        |request| {
            assert!(request.meta.contains("com.vouch-protocol/credential"));
            Ok(r#"{"content": []}"#.to_string())
        },
    );
    let options = CallOptions { target: Some("crm"), ..Default::default() };
    agent.call_with(&mut session, "read_customer", r#"{"id": 7}"#, &options)?;
    Ok(())
}
```

### A helper with wrapped tools (new in 5.1.0)

A job card is one grant an owner signs for a whole job. The agent that holds it can make helpers, and a helper's wrapped tools are signed under that card. Each call says exactly which arguments it is for:

```rust
use serde_json::{json, Value};
use vouch_core::sdk::calls::{CallError, Tool};
use vouch_core::sdk::{sign_tools, AgentIdentity, Guard, HelperOptions, SignToolsOptions};

/// `card` is the job card the owner gave `lead`.
fn look_up_one(lead: &AgentIdentity, card: &str, guard: &Guard) -> Result<Value, CallError> {
    let under = HelperOptions { parent_credential: Some(card), ..Default::default() };
    let helper = lead.helper(&["crm_lookup"], under).map_err(|e| CallError::Failed(e.into()))?;
    let look_up: Tool = Box::new(|args: &Value, _credential: &str| Ok(args["customer_id"].clone()));
    let options = SignToolsOptions { guard: Some(guard), ..Default::default() };
    let tools = sign_tools(&helper, vec![("crm_lookup", look_up)], options);
    tools["crm_lookup"].run(&json!({"customer_id": "C1"}))
}
```

`helper.call(&mut session, "crm_lookup", arguments)` does the same for a tool on a guarded MCP server.

A call the card does not allow, or outside the helper's own grant, is not signed and does not run. Each call carries both signatures, Ed25519 and ML-DSA. A helper's do too: its grant names its ML-DSA key. `post_quantum: false` signs with Ed25519 alone. A grant you pass in (`parent_credential`) is used first, then the one the helper holds, then the one `VOUCH_GRANT` names. With `guard`, the guard checks and counts each call before the function runs. Leave it out when the tool's server has a guard of its own, or the call is counted twice. A tool with a guard inside another one with a guard: the same guard checks and counts the call once, and two different guards both check it, so the tool runs only when both say yes. Guards that share a job store count the call once, and guards with a store each count it in each. This holds for a call made on the same thread. A tool that calls another one on a new thread makes a new call, which is counted again.

A card counted at a vitals service (`countedAt.vitals`) needs a live session. Start it at that service, and each MCP call under the card sends its job pass and session proof by itself, and so does a wrapped tool with a `guard`: `helper.start_heartbeats_at("http://127.0.0.1:8088", Default::default())?`. `job_pass` and `session_proof` give the two for a call you send yourself. New in 5.1.0.

The tool runs with exactly the arguments that were signed. When a server lists what a tool takes, a call with an argument the tool does not take is refused. When the card's line goes by an argument, a tool that takes any argument gets only the ones it lists. One that lists none gets the ones that line names. A function you give a `guard` here is such a tool. A lead keeps the job card it made a helper under, and its wrapped tools and MCP calls sign the calls the card names under it. Its other tool calls are signed as before, as ordinary calls. A replica of a helper signs under the card too. The tools of a replica with no card sign ordinary calls: pass its grant as `parent_credential` to sign them under it. Handing on a part of the card (`delegate`) gives back the whole chain, for the other agent to sign with. When a call the guard counted then fails, the error or the log says that it still counts.

## Fetch safely, and sign through the sidecar

`safe_fetch_json` gets a status list over https from public addresses only.
Give `Network::tls` your own TLS function, because this crate adds no TLS
library. `SidecarClient` asks the signing sidecar to sign, so the key stays
out of your program.

```rust
use vouch_core::sdk::{safe_fetch_json, Network, SidecarClient};

fn main() {
    // An address on this machine is refused.
    assert!(safe_fetch_json("https://127.0.0.1/status.json", &Network::new()).is_err());

    // With no sidecar on this port, signing fails with an error.
    let sidecar = SidecarClient::new().url("http://127.0.0.1:1");
    let intent = r#"{"action":"read","target":"crm","resource":"customers/7"}"#;
    assert!(sidecar.sign(intent).is_err());
}
```

`safe_fetch_did_document` and `safe_fetch_did_log` do the same for DID
documents and did:webvh logs.

## Cancelled credentials and roots of trust

```rust
use serde_json::{json, Map};
use vouch_core::data_integrity::{self, BuildProofOptions};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::pq::{MlDsaKeyPair, MlDsaLevel};
use vouch_core::sdk::{build_status_list_credential, build_status_list_entry, StatusList};
use vouch_core::{root_of_trust, status_list};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = Ed25519KeyPair::generate()?;
    let did = issuer.did_key();
    let now = "2026-07-01T00:00:00Z";

    // Make a list, cancel entry 7, sign it, and check a credential against it.
    let url = "https://issuer.example.com/status/1";
    let mut list = StatusList::new(url, "revocation")?;
    list.revoke(7)?;
    let unsigned = build_status_list_credential(&did, &list, None, 3600, now)?;
    let signed = data_integrity::sign(&unsigned, &issuer.seed(), &BuildProofOptions {
        verification_method: format!("{did}#key-1"),
        proof_purpose: "assertionMethod".into(),
        created: now.into(),
    })?;
    let credential = json!({
        "issuer": did,
        "credentialStatus": build_status_list_entry(url, 7, "revocation", None)?,
    });
    let mut lists = Map::new();
    lists.insert(url.into(), signed);
    let check = status_list::check_credential_status(
        &credential, &lists, Some(&issuer.public_key()), None, now, 30)?;
    assert_eq!(check.reason, "revoked");

    // Follow an agent's identity back to the organization behind it. Each
    // link carries both proofs, Ed25519 and ML-DSA. A did:key names only its
    // Ed25519 key, so the verifier pins each issuer's ML-DSA key.
    let (root, bank, agent) = (
        Ed25519KeyPair::generate()?,
        Ed25519KeyPair::generate()?,
        Ed25519KeyPair::generate()?,
    );
    let (root_ml, bank_ml) = (
        MlDsaKeyPair::generate(MlDsaLevel::L44)?,
        MlDsaKeyPair::generate(MlDsaLevel::L44)?,
    );
    let recognized = root_of_trust::build_recognized_issuer(
        &root.seed(), &bank.did_key(), None, 3600, now, now, None, "urn:uuid:1", Some(&root_ml))?;
    let identity = root_of_trust::build_agent_identity_credential(
        &bank.seed(), &agent.did_key(), &json!({"owner": "Acme"}),
        3600, now, now, None, "urn:uuid:2", Some(&bank_ml))?;
    let pins = root_of_trust::TrustPostQuantum {
        mldsa_keys: [(root.did_key(), root_ml.public_key()), (bank.did_key(), bank_ml.public_key())]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let result = root_of_trust::verify_identity_chain(
        &identity, &recognized, &root.did_key(), None, None, "issueAgentIdentity", now, 30, &pins);
    assert!(result.ok, "{:?}", result.reason);
    Ok(())
}
```

## Chains of grants and fleets of devices

```rust
use std::collections::BTreeMap;
use serde_json::Value;
use vouch_core::attenuation::{validate_chain, VerifierBudget};
use vouch_core::fleet::{verify_delegated_chain, FleetOptions};
use vouch_core::sdk::{AgentIdentity, DelegateOptions, SignOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The fleet and its device sign with both proofs, Ed25519 and ML-DSA.
    let fleet = AgentIdentity::create()?;
    let device = AgentIdentity::create()?;
    let grant = fleet.delegate_with(device.did(), "read", "depot", "shelves", DelegateOptions::default())?;
    let action = device.sign_with(
        "read", "depot", "shelves/3",
        SignOptions { parent_credential: Some(&grant), ..Default::default() },
    )?;

    // Offline: the chain of the grant and the action, under the fleet's key.
    // A did:key names only its Ed25519 key, so the ML-DSA keys are pinned.
    let chain: Vec<Value> = vec![serde_json::from_str(&grant)?, serde_json::from_str(&action)?];
    let roots = BTreeMap::from([(fleet.did().to_string(), fleet.public_key().to_vec())]);
    let mldsa: BTreeMap<String, Vec<u8>> = [&fleet, &device]
        .iter()
        .filter_map(|who| Some((who.did().to_string(), who.mldsa_public_key()?)))
        .collect();
    let now = chain[1]["validFrom"].as_str().unwrap_or_default();
    let revoked: Vec<String> = Vec::new(); // the device DIDs you cancelled
    let result = verify_delegated_chain(&chain, &FleetOptions {
        trusted_root: &roots, revoked: &revoked, now_iso: now, clock_skew_seconds: 30,
        require_action: Some("read"), require_target: None, require_resource: None,
        check_status: false, status_lists: None, max_depth: None,
        mldsa_keys: Some(&mldsa), require_post_quantum: true,
    });
    assert!(result.ok, "{:?}", result.reason);

    // Each link in a delegation chain must be no wider than the one before.
    let link = |from: &str, to: &str, resource: &str| serde_json::json!({
        "issuer": from, "subject": to,
        "intent": {"action": "read", "target": "depot", "resource": resource},
        "validFrom": "2026-07-01T09:00:00Z", "validUntil": "2026-07-01T12:00:00Z",
    });
    let links = [
        link("did:web:a.example", "did:web:b.example", "https://depot/shelves"),
        link("did:web:b.example", "did:web:c.example", "https://depot"),
    ];
    let budget = VerifierBudget { max_depth: None, max_cumulative_ttl_seconds: None };
    let wider = validate_chain(&links, None, &[], &budget, "2026-07-01T10:00:00Z", 30);
    assert!(wider.is_err()); // the second link asks for more than the first
    assert!(validate_chain(&links[..1], None, &[], &budget, "2026-07-01T10:00:00Z", 30).is_ok());
    Ok(())
}
```

## Keys, DIDs and times

```rust
use vouch_core::keys::{self, Ed25519KeyPair};
use vouch_core::{did_webvh, multikey, time};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = Ed25519KeyPair::generate()?;

    // A public key as one short text, and back.
    let text = multikey::encode_ed25519_public(&key.public_key())?;
    assert_eq!(multikey::decode(&text)?.raw_key, key.public_key());

    // A public key as a DID, and back.
    let did = keys::ed25519_to_did_key(&key.public_key())?;
    assert_eq!(keys::did_key_to_ed25519(&did)?, key.public_key());

    // A time, read the one way every language reads it.
    assert_eq!(time::parse_protocol_time_ns("1970-01-01T00:00:01Z")?, 1_000_000_000);

    // The whole history of a did:webvh identity, from its did.jsonl file.
    // This one is the example in this repository.
    let log = std::fs::read("../../test-vectors/did-webvh/example.jsonl")?;
    let did = "did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com";
    let now = time::parse_protocol_time_ns("2026-07-01T00:00:00Z")?;
    let resolved = did_webvh::verify_log(did, &log, now, &did_webvh::VerifyOptions::new());
    assert!(resolved.is_ok());
    Ok(())
}
```

## Post-quantum, group signing and recovery

```rust
use std::collections::BTreeMap;
use serde_json::json;
use vouch_core::hybrid::{sign_dual, verify_dual};
use vouch_core::keys::{self, Ed25519KeyPair};
use vouch_core::slh::{self, SlhDsa128KeyPair};
use vouch_core::pq::{MlDsaKeyPair, MlDsaLevel};
use vouch_core::{recovery, threshold};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An ML-DSA-44 signature next to the Ed25519 one.
    let ed = Ed25519KeyPair::generate()?;
    let mldsa = MlDsaKeyPair::generate(MlDsaLevel::L44)?;
    let did = ed.did_key();
    let signed = sign_dual(&json!({"issuer": did}), &ed.seed(), &mldsa,
        &format!("{did}#key-1"), &format!("{did}#key-2"), "2026-07-01T00:00:00Z")?;
    assert!(verify_dual(&signed, &ed.public_key(), &mldsa.public_key())?);

    // SLH-DSA-SHA2-128s, a second kind of post-quantum signature.
    let slh_key = SlhDsa128KeyPair::generate()?;
    let signature = slh_key.sign(b"hello")?;
    assert!(slh::verify(&slh_key.public_key(), b"hello", &signature)?);

    // Any 2 of 3 members make one normal Ed25519 signature.
    let group = threshold::generate_key(2, 3)?;
    let members = &group.shares[..2];
    let rounds = members.iter().map(threshold::commit).collect::<Result<Vec<_>, _>>()?;
    let commitments: BTreeMap<_, _> = members.iter().zip(&rounds)
        .map(|(m, r)| (m.identifier.clone(), r.commitments.clone())).collect();
    let mut shares = BTreeMap::new();
    for (m, r) in members.iter().zip(&rounds) {
        let share = threshold::sign_share(b"pay 7", m, &r.nonces, &commitments)?;
        shares.insert(m.identifier.clone(), share);
    }
    let sig = threshold::aggregate(b"pay 7", &commitments, &shares, &group.group_public_key)?;
    assert!(keys::verify(&group.group_public_key.verifying_key, b"pay 7", &sig)?);

    // Split an identity between 3 people. Any 2 bring it back.
    let parts = recovery::split_identity(&ed.seed(), 2, 3)?;
    let back = recovery::recover_identity(&parts[1..], Some(&did))?;
    assert_eq!(back.did, did);
    Ok(())
}
```

## Records you can check later

```rust
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use vouch_core::multikey::encode_mldsa_public;
use vouch_core::pq::{MlDsaKeyPair, MlDsaLevel};
use vouch_core::sdk::{
    build_capability, commit_intent, commit_outcome, verify_capability, verify_commitment,
    verify_intent, AuditEntry, AuditTrail,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A log where a changed or missing line shows.
    let path = std::env::temp_dir().join(format!("vouch-audit-{}.jsonl", std::process::id()));
    let mut trail = AuditTrail::open(path.to_str().unwrap_or_default(), None)?;
    trail.append(AuditEntry { action: "pay".into(), resource: Some("invoice-7".into()),
        ..Default::default() })?;
    assert_eq!(trail.verify(None)?["ok"], true);

    // Each of these takes one JSON object. The signer holds its two keys.
    let did = "did:web:agent.example";
    let ml = MlDsaKeyPair::generate(MlDsaLevel::L44)?;
    let signer = json!({"did": did, "verificationMethod": format!("{did}#key-1"),
        "created": "2026-07-01T00:00:00Z", "seed": "FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=",
        "mldsaSecretKey": STANDARD.encode(ml.secret_key().as_slice()),
        "mldsaPublicKey": STANDARD.encode(ml.public_key())});
    let mldsa = encode_mldsa_public(&ml.public_key())?;
    let key = "1UIH2hlJd9z0atv+wrwudbUtWopCGE/t/cAAJPDj6No=";

    // Say what you expect before an action.
    let committed = commit_outcome(&json!({"signer": signer, "claim": {"price": 10},
        "settlement": {"method": "oracle", "resolutionCriteria": "close"}}))?;
    let checked = verify_commitment(
        &json!({"commitment": committed["document"], "publicKey": key, "mldsaPublicKey": mldsa}))?;
    assert_eq!(checked["ok"], true);

    // A permission with limits, and a check against them.
    let link = build_capability(&json!({"signer": signer, "to": "did:web:helper.example",
        "attenuation": json!({"action": ["pay"]}).to_string(),
        "caveats": [{"id": "c1", "type": "value_ceiling",
                     "params": {"field": "amount", "max": 100}}],
        "validFrom": "2026-07-01T00:00:00Z", "now": "2026-07-01T00:00:00Z"}))?;
    let ask = json!({"chain": [link["document"]], "rootIssuer": did,
        "context": json!({"action": "pay", "amount": 50}).to_string(),
        "now": "2026-07-01T00:10:00Z"});
    let public_key = json!({"ed25519": "z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs",
        "mldsa": mldsa}).to_string();
    let verdict = verify_capability(&ask, |_| Ok(Some(public_key.clone().into())), |_| Ok(false))?;
    assert_eq!(verdict["ok"], true);

    // Announce a big action and make it wait, so a person can stop it.
    let waiting = commit_intent(&json!({"signer": signer,
        "intent": {"action": "wire", "target": "bank", "resource": "accounts/7"},
        "reversibilityClass": "irreversible-financial", "minSeconds": 3600,
        "opensAt": "2026-07-01T00:00:00Z"}))?;
    let state = verify_intent(
        &json!({"credential": waiting["document"], "publicKey": key, "mldsaPublicKey": mldsa}))?;
    assert_eq!(state["ok"], true, "{state}");
    Ok(())
}
```

## Reasons, sessions and authority

```rust
use serde_json::{json, Value};
use vouch_core::authority_state::{self, BuildAuthorityStateOptions};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::record_proof::{ProofRule, SecondProof};
use vouch_core::{lineage, live_pass, reasoning, time};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = Ed25519KeyPair::generate()?;
    let did = key.did_key();
    let method = format!("{did}#key-1");
    let now = "2026-07-01T00:00:00Z";

    // Seal the reason for an action when you sign it.
    let intent = json!({"action": "pay", "target": "bank", "resource": "accounts/7"});
    let anchor = reasoning::evidence_anchor(
        "invoice approved", "urn:invoice:7", Some(&json!({"approved": true})), None, "tool_result")?;
    let why = reasoning::build_justification(&intent, &[anchor], None)?;
    // It carries two proofs, Ed25519 and ML-DSA-44, and the check needs both.
    let ml = vouch_core::pq::MlDsaKeyPair::generate(vouch_core::pq::MlDsaLevel::L44)?;
    let sealed = reasoning::sign_reasoned_action(&key.seed(), Some(&ml), &did, &method, &intent,
        &why, now, "urn:uuid:3", &reasoning::SignReasonedActionOptions::default())?;
    let ml_public = ml.public_key();
    let rule = reasoning::ReasonedActionRule { mldsa_public: Some(&ml_public), ..Default::default() };
    let problem = reasoning::check_reasoned_action_with(&sealed, &key.public_key(), None, false,
        None, rule)?;
    assert_eq!(problem, None);

    // An authority says whether it still stands.
    let state = authority_state::sign_authority_state_with(
        &BuildAuthorityStateOptions {
            issuer_did: did.clone(), credential_id: "urn:uuid:4".into(), authority_epoch: 1,
            status: "active".into(), valid_from: now.into(),
            valid_until: "2026-07-02T00:00:00Z".into(), subject_did: None,
        },
        &key.seed(), &method, Some(&ml), now,
    )?;
    let checked = authority_state::verify_with(
        &state, &key.public_key(), ProofRule::both(&ml_public), now, 30)?;
    assert!(checked.proof_valid);

    // The next two read the shared test vectors in this repository.
    // A live pass: proof that a session was just checked.
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(
        "../../test-vectors/trust-wrappers/vector.json")?)?;
    let case = &vectors["livePass"]["cases"][0];
    let at = time::parse_protocol_time_ns(case["now"].as_str().unwrap_or_default())? / 1000;
    // It was made with 5.0.0, so it has one signature. A newer one has two: use
    // SecondProof::Required, and give both keys as {"ed25519": .., "mldsa": ..}.
    let live = live_pass::verify_live_pass_with(&case["livePass"], Some(&case["key"]),
        SecondProof::Skipped, at, 30, false, None)?;
    assert_eq!(live, Ok(()));

    // Proof that one key signed two different versions of a session.
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(
        "../../test-vectors/heartbeat-equivocation/vector.json")?)?;
    let public_key = vectors["ed25519"]["public_key_b64"].as_str().unwrap_or_default();
    let verdict = lineage::verify_equivocation_proof_text_key_with(
        &vectors["cases"][0]["proof"], public_key, SecondProof::Skipped.with_key(None));
    assert!(verdict.valid, "{}", verdict.reason);
    Ok(())
}
```

## Robots, media and messages

```rust
use serde_json::json;
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::robotics::{self, MintRobotIdentity};
use vouch_core::sdk::{
    build_envelope, sign_image_native_with, verify_image_native, AgentIdentity, BoxError,
    MediaHost, Transport, TransportManager,
};

struct Http;
impl Transport for Http {
    fn name(&self) -> &str { "http" }
    fn can_route(&self, _did: &str) -> bool { true }
    fn resolve(&self, _did: &str) -> Result<Option<String>, BoxError> {
        Ok(Some("https://b.example/inbox".into()))
    }
    fn send(&self, _wire: &str, _to: &str) -> Result<serde_json::Value, BoxError> {
        Ok(json!("delivered")) // send the wire text with your own client
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A robot's identity, tied to its hardware.
    let robot = Ed25519KeyPair::generate()?;
    let chip = Ed25519KeyPair::generate()?;
    let identity = robotics::mint_robot_identity(&robot.seed(), &MintRobotIdentity {
        robot_did: "did:web:arm-7.example.com".into(),
        make: "Acme".into(), model: "Arm".into(), serial: "7".into(), owner: None,
        root_kind: "TPM".into(), root_public_multibase: chip.public_multikey(),
        attestation: chip.sign(&robot.public_key()).to_vec(), lifecycle: None,
        valid_from: "2026-07-01T00:00:00Z".into(), valid_until: None,
    })?;
    assert!(identity["proof"].is_object());

    // Sign a picture, and check who made it.
    let agent = AgentIdentity::create()?;
    let picture = b"picture bytes";
    let signed = sign_image_native_with(picture, &agent, json!({"displayName": "Ana"}))?;
    let record = signed["record"].as_str().unwrap_or_default();
    let keys = json!({"mldsaPublicKey": agent.public_key_mldsa_multikey()});
    let checked = verify_image_native(picture, record, keys, &MediaHost::default())?;
    assert_eq!(checked["valid"], true);

    // Send a message to an agent by its DID, whatever the route.
    let wire = build_envelope(json!({"from": "did:web:a.example", "to": "did:web:b.example",
        "payload": r#"{"issuer":"did:web:a.example"}"#}))?;
    let manager = TransportManager::new(vec![Box::new(Http)])?;
    let delivered = manager.dispatch(wire["wire"].as_str().unwrap_or_default())?;
    assert_eq!(delivered.transport, "http");
    Ok(())
}
```

The `robotics` module also holds limits, the black box, handshakes and offline
checks. `sdk` also signs inference provenance, attribution and tool listings.

## Gemini Robotics tool calls

A guard checks each robot tool call that Gemini Robotics-ER 2 asks for before the tool runs: it must fit the robot's signed grant, work area and limits. A refused call never reaches the hardware, and the model gets the reason in plain words.

```rust
use std::sync::Arc;

use serde_json::json;
use vouch_core::sdk::{
    issue_robot_grant, AgentIdentity, BoxError, RobotGrantOptions, RobotTool, RobotTools,
    RobotToolsOptions,
};

fn main() -> Result<(), BoxError> {
    let operator = AgentIdentity::create()?;
    let robot = AgentIdentity::create()?;

    // The operator signs what this robot may do, once.
    let grant = issue_robot_grant(
        &operator,
        &RobotGrantOptions {
            robot: robot.did().into(),
            tools: vec!["move_arm".into()],
            area: json!({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}),
            limits: Some(json!({"maxForceN": 20, "maxSpeedMps": 0.5})),
            valid_seconds: 3600,
            ..Default::default()
        },
    )?;

    let move_arm = RobotTool::new(
        json!({"name": "move_arm",
               "parameters": {"x": "number", "y": "number", "z": "number", "speed_mps": "number"},
               "robotTool": {"force": 0}}),
        |_call| Ok(json!("moved")),
    );

    let mut options = RobotToolsOptions::default();
    options.near_humans = Some(Arc::new(|| Ok(Some(false))));
    // The record sink: each decision line, before the tool runs.
    options.on_record = Some(Arc::new(|line: &str| {
        println!("{line}");
        Ok(())
    }));

    // The operator's pin: both public keys. A did:key holds its Ed25519 key
    // after "did:key:".
    let ed25519 = operator.did().trim_start_matches("did:key:");
    let mldsa = operator.mldsa_public_key().ok_or("the operator has no ML-DSA key")?;
    let mldsa = vouch_core::multikey::encode_mldsa_public(&mldsa)?;
    let trust = json!({operator.did(): {"ed25519": ed25519, "mldsa": mldsa}});
    let tools = RobotTools::new(vec![move_arm], &robot, grant, trust, options)?;

    let response = tools.call("move_arm", &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}), None);
    println!("{response}"); // {"output":"moved"}
    Ok(())
}
```

- The record sink is `on_record`. It gets each decision line before the tool runs. If it fails, the call is refused.
- `declarations()` gives the Gemini function declarations to hand to the model.
- The guard's copy of the robot's seed is wiped when the guard is dropped.
- A work area with shift windows needs `utc_offset_minutes`, your local time's offset from UTC in minutes.
- Every grant, signed call, approval and hand-over carries two proofs, Ed25519 and ML-DSA-44, and both must hold. So each entry in the trust map, `approvers`, `peers` and `stop_authorities` is a pin: `{"ed25519": key, "mldsa": Multikey}`.
- An identity made with `AgentIdentity::create` or `load_saved` holds its ML-DSA key, and the guard signs with it. For one made with `AgentIdentity::load`, give the key pair in `mldsa_key`.
- `post_quantum: false` is the opt-out, and it is logged: the robot signs with Ed25519 alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof. `RobotGrantOptions` has the same `post_quantum`.
- An emergency stop counts with its Ed25519 proof alone.
- Give `check_motor_command` the robot's pin in `MotorCommand { robot_key, .. }`. Its ML-DSA key is not in its DID, so a did:key robot needs it too.

The full guide, with approvals, stops, image points and hand-off tools, is [Gemini Robotics-ER 2 with Vouch Protocol](https://github.com/vouch-protocol/vouch/blob/main/docs/integrations/gemini-robotics.md).
