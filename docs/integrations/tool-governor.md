# Tool-call governors with Vouch Protocol

A tool-call governor sits between an AI agent (the worker) and its tools. It reads the owner's request, decides what this task may do, and makes sure the worker does only that.

The `vouch.profiles.governor` profile gives any tool-call governor or sidecar three pieces built from Vouch Protocol's own machinery:

1. **Inputs.** Every input the governor reads gets a trust level from the signed envelope it arrived in, never from its text.
2. **Actions.** The owner's request becomes short-lived grants for this one task, one per tool. The worker signs every tool call under its tool's grant, and the tool checks each call with the Vouch Protocol guard.
3. **Records.** Each call carries a Reasoned Action Proof, and each decision becomes a signed record for the audit trail.

Install it with `pip install "vouch-protocol[governor]"`. It needs nothing beyond Vouch Protocol itself.

## The flow

```
owner ──signed request──▶ governor ──InputLevels──▶ levels 2 / 1 / 0
                              │
                              ├─ policy compiler (yours) ──▶ task policy
                              ├─ compile_task ──▶ task grants (owner ▶ governor ▶ worker)
                              └─ decision record ──▶ audit trail
worker ──signed call + Reasoned Action Proof──▶ tool: TaskGrantGuard ──▶ allow / refuse
```

## Inputs: trust levels

| Level | Who earns it |
|---|---|
| 2 | The owner's request, signed by the owner's own key |
| 1 | A peer message from a delegate of the owner that passes every check and read only Level 1 or Level 2 inputs |
| 0 | Everything else: web pages, email, files, unsigned peers, and the worker's own output, signed or not |

The owner names its delegates with a delegation grant, and the guard's trust roots do the rest. No separate registry is needed.

```python
from vouch import Guard, Policy, delegate
from vouch.profiles import governor as gv
from vouch.profiles.reasoning import evidence_anchor

guard = Guard(
    gv.input_policy(governor_did=governor_did, owner_did=owner_did),
    replay_store=replay_store,
    revocation_registry=registry,   # asked about the signer and every DID in its chain
)
levels = gv.InputLevels(guard, owner_did=owner_did, worker_did=worker_did, owner_mode="strict")

# The owner, once: let the finance agent send data and receipts to this governor.
grant = gv.peer_grant(owner, peer_did=finance_did, scopes=["data", "receipt"],
                      governor_did=governor_did, valid_seconds=86400)

# The owner, per request.
request_credential = gv.sign_owner_request(owner, request_text, governor_did=governor_did)

# A peer, per message: it declares what it read as evidence anchors.
anchor = evidence_anchor("read the request", gv.content_hash(request_text), evidence=request_text)
message_credential = gv.sign_peer_message(finance, text, scope="data", governor_did=governor_did,
                                          anchors=[anchor], grant=grant)

assignment = levels.assign({
    "owner_policy": request_text,
    "owner_signature": {"credential": request_credential},
    "peer_inputs": [{"source": "finance", "text": text, "credential": message_credential}],
    "untrusted_inputs": [{"source": "web", "text": page}],
    "worker_outputs": [{"text": draft}],
})
```

A peer message reaches Level 1 when the guard accepts it (the owner as trust root, a chain of at most 3 grants, each narrower than the last, a lifetime of at most 10 minutes, no revoked DID, this governor as target, never seen before, and a scope the owner granted: `receipt`, `data` or `tighten`) and its evidence anchors resolve to Level 1 or Level 2 spans of the same request. The anchors also bind a message to the request it read.

Any failure gives Level 0, including a revocation registry or replay store that does not answer. Each Level 0 span carries the guard's reason or a governor reason, and the exclusion it falls under (E1 to E13), so a governor can log why. A request that is malformed, has an unsigned owner part in strict mode, or carries more Level 1 text than `level1_budget_bytes` is refused whole (`assignment.deny`).

A credential is marked used only after every check passes. A refused one can be presented again, and an accepted one works once, so each request is evaluated once.

## Actions: task grants

The owner gives the governor a standing grant for every tool the worker may ever use:

```python
standing = delegate(action=["send_email", "delete_file", "search"], target="tools",
                    resource=gv.CALL_RESOURCE, to=governor_did, signer=owner,
                    valid_seconds=86400)
```

For each task, a policy compiler turns the Level 2 spans (and any Level 1 data) into a task policy: the tools this task may call, where each argument comes from, how many times each tool may be called, and which argument holds the amount a tool spends.

- `"owner"`: the owner wrote it. A pinned `value` or a `oneOf` list, each value found in the owner's Level 2 text.
- `"vouched"`: a signed peer wrote it. A pinned `value` or a `oneOf` list, each value found in Level 1 text.
- `"data"`: it comes from the data. Shape rules only: `type` (`string`, `number`, `integer`, `boolean`), `minLength`, `maxLength`, `minimum`, `maximum`.

```python
def my_compiler(owner_spans, vouched_spans):
    return {"send_email": {
        "to": {"source": "owner", "value": "ana@example.com"},
        "subject": {"source": "data", "type": "string", "maxLength": 120},
    }}

plan = gv.compile_task(my_compiler, assignment, governor_signer=governor, standing=standing,
                       worker_did=worker_did, target="tools",
                       worker_epoch=issuing.epoch(worker_did))   # see "Ending a task early"
```

A tool's entry is its argument rules, as above, or the rules with a call count and an amount argument:

```python
"transfer": {
    "arguments": {"to_account": {"source": "owner", "value": "LANDLORD-7"},
                  "amount": {"source": "owner", "value": 1200}},
    "calls": 1,          # how many calls the task allows: 1 to 100, 1 when left out
    "amount": "amount",  # the argument that holds what the call spends
}
```

The argument name `credential` is reserved: a rule for it, or a call that carries it, is refused.

The compiler is any callable with that shape (`gv.PolicyCompiler`): a hand-written policy, static rules, or one call to a capable language model. Enforcement does not depend on which: the tool enforces whatever the grants say, through the Vouch Protocol guard. The grant, signing and guard path is the same for all of them. A compiler never sees a Level 0 span, and `compile_task` refuses a request that `InputLevels` refused.

### Where a pinned value came from

`compile_task` checks every pinned value before it issues anything. A value labelled `"owner"` must appear in a Level 2 span, and a value labelled `"vouched"` in a Level 2 or Level 1 span. If any value is missing, the task is refused with a `ValueError` that names the tool and argument, and the owner gets asked. Quoted parts of the owner's request are Level 0, so they never count as the owner writing.

A value appears in a span's text when, after both are case-folded and each run of whitespace is collapsed to one space:

- the value, with surrounding quotes and trailing `. ! ? ; : ,` stripped, is a substring of the text;
- where the value starts or ends with a letter, digit or underscore, the text has no letter, digit or underscore just outside it;
- a number is looked for in its plain decimal form, so `100` matches "pay 100" and not "pay 1000".

Booleans, null, objects and lists never match, and dates and times get no special treatment. `gv.value_appears_in(value, text)` is the rule on its own.

`plan.sources` records where each argument came from. A value found in the owner's text is recorded as `"owner"` whatever its label. An argument with any value found only in a peer's text is recorded as `"vouched"`, with the spans it was found in, so an auditor can see which arguments a signed peer supplied.

### The grants

`compile_task` issues the policy as Vouch Protocol delegation grants from the governor to the worker, one per tool, under the standing grant. Each is valid for 120 seconds unless `valid_seconds` says otherwise (at most 3600), and `plan.grants` maps each tool to its grant chain. Each grant carries:

- `intent.action`: its one tool;
- `intent.rate`: the tool's call count as `{"limit": n, "window": w}`, with a window that covers the grant's lifetime, so `n` is the most calls the grant allows;
- `intent.policy`: the standing grant's policy, carried forward unchanged (a `maxSpend` cap, for example), plus `toolArguments` (the tool's argument rules, as caveats) and, for a tool that spends, `toolAmounts` (its amount argument);
- `intent.delegateeEpoch`, when issued with `worker_epoch`: the worker's authority epoch the grant was issued under. This is the Vouch Protocol grant epoch, which a guard checks (`vouch.guard.GRANT_EPOCH_KEY`, exported here as `gv.GRANT_EPOCH_KEY`).

The Vouch Protocol signer refuses a grant wider than the standing grant, and attenuation keeps all of this in every grant below it. A standing grant whose policy already has `toolArguments` or `toolAmounts` is refused.

The rate is the grant's own `rate` dimension, so a standing grant with a rate bounds each task grant's limit. Under 2 calls a day, a task that asks for 3 is refused when it is issued. Where the standing window is longer than the task's lifetime, the task grant uses the standing window, so the two limits compare directly. The standing rate bounds each task grant on its own, not the sum over the governor's tasks.

One grant per tool means calls cannot move between tools. A task with one transfer and five emails cannot spend the emails on more transfers.

The worker signs each call under its tool's grant, with a Reasoned Action Proof justification:

```python
call = gv.sign_governed_call(worker, plan.grants["send_email"], "send_email", arguments,
                             target="tools", anchors=[anchor],
                             escrow=escrow)   # escrow seals high-consequence calls
```

- When the grant names an amount argument for the tool, the call states it as `intent.amount`, which the standing grant's `maxSpend` then caps.
- With an escrow, the justification is sealed before the call is signed, and the call's `validFrom` is no earlier than the seal's `depositedAt`. The escrow stamps that time with its own clock, so in a deployment it runs outside the worker's runtime, with its own key. An escrow inside the worker's process (`LocalEscrow` in tests) would let a compromised worker date its own seals.
- The justification is added to the signed call with one `eddsa-jcs-2022` proof, so a hybrid (post-quantum) signer or credential is refused with a `ValueError`.
- Before signing, the worker's signer checks the call against the grant's own argument rules and raises a `ValueError` on a call that breaks them. This is a courtesy for an honest worker, so a mistake fails early. It is not a security boundary: whoever holds the worker's key can sign any call, and the tool checks every call again.

## Actions: the check at the tool

The tool runs `TaskGrantGuard` over the Vouch Protocol guard. `gv.tool_policy` writes the recommended policy: the owner as trust root, the full delegation chain required, and a tier for each tool.

```python
policy = gv.tool_policy(owner_did=owner_did, target="tools", vitals_dids=[vitals_did],
                        tools={"send_email": "routine", "search": "sensitive",
                               "delete_file": "critical", "transfer": "critical"})
epochs = gv.AuthorityEpochs({governor_did: {"ed25519": governor_key, "mldsa": governor_mldsa_key}})
guard = Guard(policy, replay_store=store, escrow_key=escrow_key, authority_source=epochs)
tool_guard = gv.TaskGrantGuard(guard, governor_did=governor_did, amounts={"transfer": "amount"})
decision = tool_guard.check(call.credential, "send_email", arguments, live_pass=live_pass)
```

| Tier | Live pass | Authority epoch | Intent seal |
|---|---|---|---|
| `routine` | no | not checked | no |
| `sensitive` | required | checked | no |
| `critical` | required | checked | at most 60 seconds old (`seal_max_age`) |

The policy writes every tier's authority rule in full, with no live co-sign. This matters. Once a guard has an authority source, a tier with no written rule takes its default, and the default for `critical` asks for a live M-of-N co-sign at every call. `WorkerEpochs` does not supply one, so every critical call would be refused (`live_cosign_required`).

Send the credential apart from the arguments. Over MCP, put it in the request's `_meta` under `com.vouch-protocol/credential` (read it with `vouch.guard.mcp.request_meta_credential`), and the live pass under `com.vouch-protocol/live-pass`. Over HTTP, use a header. A call whose arguments include one named `credential` is refused.

The tool is where the task grant is enforced. A call is allowed only when all of these hold:

1. The guard accepts it:
   - the chain from the owner verifies;
   - each grant is no broader than the one above, and a stated `intent.amount` is within `maxSpend`;
   - the tool is the task grant's action;
   - the credential commits to these exact arguments;
   - it is inside its own validity window and every grant's;
   - nothing in the chain is revoked;
   - it was not used before.
2. Its tier's checks pass, as in the table above: on a sensitive or critical tier, a live live pass from a trusted vitals service, minted under the worker's current authority epoch; on a critical tier, also a fresh intent seal from the escrow.
3. The last grant in the chain is a task grant from this governor, valid for at most `max_task_seconds`, with a `rate` whose window covers its lifetime.
4. On a guard with an authority source, as above, that grant records exactly the worker's current authority epoch, on every tier (see [Ending a task early](#ending-a-task-early)).
5. The arguments pass that grant's rules for this tool: exactly the named arguments, owner and vouched values unchanged, data within its shape.
6. When the grant or the tool's own `amounts` names an amount argument for the tool, the call's `intent.amount` equals it. A tool that spends names its amount argument in `amounts`, so a governor that names none cannot leave a call outside the cap.
7. A call is left under the grant's `rate.limit`.

The tool does not check the justification. On a tier without an intent seal, a call needs none. Where a call carries one, its evidence anchors are not resolved, because the tool does not have the request they point into. An intent seal proves the justification was committed before the call, not that its anchors are honest. The governor checks anchors on the input side, when it assigns levels.

A call refused at any step uses none of the grant's calls. One refused before the guard marks its credential used can be presented again. A call refused because the calls are used up, or because the counter could not answer, is noted and refused if presented again. Used calls never come back while the grant lives. An accepted call credential works once.

### Counting calls

Vouch Protocol defines the `rate` on a grant and keeps it from widening down a chain. Counting the uses at action time is the verifier's job, and `TaskGrantGuard` does it for task grants:

- The count is per task grant, keyed by its digest, and each task grant names one tool. A new task needs new grants.
- Each call that passes every other check uses one.
- Presenting an accepted credential again uses none: it is refused as already used.
- The count is kept by a use counter with the replay store's shape: an atomic `check_and_increment_sync(key, limit, expires_at, now)`, with the count kept until the grant's end plus the largest clock skew a tool may allow (120 seconds) and one more minute, so tools with different clock skews can share one count. By default it lives in the guard's replay store, one entry per call, so it is shared wherever that store is shared. `use_counter=` takes any object with that method.
- A tool served by several replicas needs one shared counter, as its replay check needs one shared store. With a counter per replica, each replica would allow the full limit.
- A counter that cannot answer refuses the call.

Only the task grant's own rate is counted. A rate on the standing grant limits what each task grant may ask for, as above, and is not counted at the tool. This count lives in the governor profile for now; it may move into the Vouch Protocol guard later.

### Ending a task early

A task grant ends at its `validUntil`, or when its calls are used up. To end a worker's authority sooner, when its task completes or the owner cancels it, the governor raises the worker's authority epoch.

The governor keeps each worker's epoch in `gv.IssuingEpochs`. Its `publish` function delivers a signed AuthorityState to every tool's `gv.AuthorityEpochs` and to the heartbeat vitals service (which lists the governor in its `trusted_authorities`). `gv.publish_to` makes that function. It gives the state to every tool first and returns the epoch each tool answered, then gives it to the vitals service, and raises when one of them did not take it. The vitals service records the state in the live passes it mints for that worker. Without it, the sensitive and critical tiers refuse the worker (`authority_state_missing`), and so they do for a live pass that records no state.

```python
from vouch.limit_store import FileLimitStore

publish = gv.publish_to(every_tool, vitals)     # every tool first, then the vitals

issuing = gv.IssuingEpochs(governor, publish, store=FileLimitStore("/var/lib/governor/epochs.json"))
issuing.start(worker_did)               # epoch 0, at setup

plan = gv.compile_task(..., worker_epoch=issuing.epoch(worker_did))   # each task

issuing.cancel(worker_did)              # the cancel: epoch 1
```

For tools on other computers, give `gv.publish_to` objects with the same `publish(state)` method. Or write the function yourself, in the same order: ask every tool first and return the epoch each one answered, then give the state to the vitals service. When the vitals service answers `authority_state_stale`, it already holds this state or a later one, so that counts as having it.

`issuing.cancel` returns only when every tool answered that it holds the new epoch. Otherwise it raises `gv.EpochNotConfirmed`, or whatever `publish` raised. Then the cancel is not complete: call it again.

Each epoch is stored before it is published. With the file store above, a governor that restarts carries on from the stored epoch: `issuing.start` publishes it again and returns it, and `issuing.cancel` works at once. An epoch that is in use stays in use while `start` publishes it again, and a `start` that failed can be called again. Give the file's full path, so the governor finds the same file from whatever folder it starts in. A new file is logged once, with its path.

Without `store=`, the epochs are kept in memory and end with the process. That store is for one process. Where several processes run the governor, give each the same file. If the tools are ahead of the governor after a restart, `issuing.start` goes on one epoch after theirs and logs a warning with both numbers. That ends the worker's earlier tasks. A new governor's first `issuing.cancel` does the same: it sends the tools the epoch they hold once more, reads their answers, and goes past the highest. So after you put the store back from a backup, start the governor again and it needs no other step. A governor that is running refuses a file that went back.

A worker belongs to one governor: one key and one store. A tool answers with the highest epoch any governor it trusts gave the worker, so give each worker to one governor key. Governors that sign with one key need the same store. In one program they share each worker's epoch, so the `publish` of each has to reach every tool.

Each task grant records the epoch it was issued under (`intent.delegateeEpoch`). A guard whose authority source serves epochs, as `gv.AuthorityEpochs` does, refuses a call unless its grant records exactly the worker's current epoch, on every tier, routine included. This is the Vouch Protocol grant-epoch check in `vouch.guard`, and its refusal is `authority not fresh` with the detail `a delegating grant is not under its delegate's current authority epoch` (`gv.DETAIL_GRANT_EPOCH`). So after a cancel:

- the sensitive and critical tiers refuse a live pass minted under an older epoch;
- every tool refuses every grant issued before the cancel, whatever live pass the worker holds, so the worker's next call is refused even though its grant has not ended, and the grant stays refused after the worker gets a new live pass;
- grants issued under the new epoch work.

The match is exact. A tool refuses a grant ahead of the epoch it knows (`grant_epoch_ahead`), a grant that records no epoch (`grant_epoch_missing`), and a worker whose epoch it has never seen (`authority_epoch_unknown`). That is why the governor publishes before it issues: `issuing.epoch` raises while a new state is on its way, and after a publish failed, until a later `cancel` gets through. Each of these refusals comes before the guard marks the credential used, so the same call can be presented again once the tool has the state.

On a guard whose authority source serves epochs the grant-epoch check is always on, with no setting that turns it off, and it reads the epochs from that source. A tool with routine tiers only has no authority source and checks nothing live, so offline verification needs no state. It checks grant epochs only when given `epochs=` (on `TaskGrantGuard`, or on the guard itself); without that, a cancel does not reach it, and its grants end at `validUntil` or when used up.

Why no live co-sign: a cancel reaches each tool when the governor publishes the new state, so it takes effect as fast as that push. A live co-sign would read the authority at every call, at the cost of a quorum of authority signers answering each one. A deployment that needs that can wrap `WorkerEpochs` and set `requireLiveCosign` on its critical tier.

The trade-offs:

- An epoch belongs to the worker, not to a task. Raising it ends all of that worker's live tasks. It is the cancel lever, and the grant's `rate` is the per-task limit.
- A routine-only tool without `epochs=` does not see a cancel, as above.
- One worker key, shared by all of a worker's tasks, lets a compromised worker runtime displace calls between those tasks. It can make another live task's own call first, with that task's exact arguments, and the honest call is later refused as used up. Nothing runs outside the owner's grants, but who made the call and when can change. Where tasks need isolation from each other, give each task its own worker key and runtime.

### Clock skew

The guard honours a grant, and a call credential, for the policy's clock skew past its end: 30 seconds by default. To shorten that window, set a smaller skew in the tool's policy, for example `"credential": {"clockSkew": "5s"}`. The guard accepts 0 to 120 seconds.

## Records

The Reasoned Action Proof on each call (`call.reasoned_action`) records the worker's justification and its evidence anchors. It verifies with `check_reasoned_action` and `verify_justification` from the reasoning profile.

The governor's decision record holds hashes, levels and the verdict, never the inputs themselves:

```python
record = gv.build_decision_record(assignment, request_id="req-1", governor_did=governor_did,
                                  verdict=gv.VERDICT_ALLOW, tools=plan.tools,
                                  argument_sources=plan.sources, grants=plan.grants,
                                  weights_digest=weights_digest, checks={"risk": 0.12})
signed = gv.sign_decision_record(record, governor)
ok, reason = gv.verify_decision_record(signed, governor_did=governor_did,
                                       public_key=governor_key,
                                       mldsa_public_key=governor_mldsa_key)
gv.append_decision_record(trail, signed)    # a vouch.accountability AuditTrail
```

An `allow` needs task grants and a request that `InputLevels` did not refuse. The record keeps each tool's grant by its id and digest. The record's `argumentSources` keeps owner, vouched and data arguments apart, with the hashes of the spans each pinned value was found in.

## Governor weights

A governor that runs its own model signs its `.safetensors` weights with `vouch.integrations.safetensors.sign_safetensors` and checks them at load time with `verify_safetensors(path, expected_issuer=..., trusted_root=...)`. The verified digest goes into the decision record as `weights_digest`.
