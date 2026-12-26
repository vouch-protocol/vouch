# Guard decision vectors

What a Vouch Protocol guard says to a call, the same in every language. The
Python guard (`vouch/guard/_engine.py`) made both files:

```
PYTHONPATH=. python test-vectors/guard-decision/generate.py          # write them
PYTHONPATH=. python test-vectors/guard-decision/generate.py --check  # are they up to date?
```

The keys and the clock are fixed, so a run changes nothing unless the guard has
changed.

| Language | Command |
|---|---|
| Python | `pytest tests/test_guard_decision_vector.py` |
| TypeScript | `cd packages/sdk-ts && npx vitest run tests/guard-decision-vector.test.ts` |
| Go | `cd go-sidecar && go test ./policy/ -run Vector` |

## vector.json

Each entry of `cases` stands alone.

| Member | What it is |
|---|---|
| `name` | What the case shows. |
| `step` | The step that decides, by its number in `steps`. 10 means allowed. |
| `beats` | A later step (or a later check in the same step) that would refuse the call too. The answer must be the one of `step`. |
| `languages`, `why` | The languages the case is for, and why not the others. Without them it is for every language. Report a case you leave out, with its `why`. |
| `policy` | The policy file's text. |
| `credential` | The credential as it was received: text, or null when none came. |
| `call` | The call: `action`, `resource`, and when given `target`, `tier`, `amount`, `consume` (true when left out), `sessionVoucher`, `resourceAsSent`, `resourceError`, `peerSpiffeId`. `resource` is null when it could not be made: `resourceError` says why. |
| `now` | The time. |
| `revokedList` | The text of this server's own revoked list. Null: there is none. Empty: it cannot be read. |
| `can` | What this host can be asked for. A thing it cannot be asked for counts as one that could not be fetched. |
| `answers` | What the host says when it is asked. See below. |
| `store` | What the replay store says: `first` (not used before), `used`, or `error` (it does not answer). |
| `escrowKey` | The key this guard checks seals with, when it has one. |
| `authorityStates` | The authorities' own signed words, the same as in `answers.epochs`, for an SDK that keeps them itself. |
| `spiffe` | The SPIFFE bindings this guard has, when it checks them. |
| `expect` | The whole decision. See below. |
| `replay` | What the replay store was asked to mark, or null when it was not asked. A refusal before step 9 never asks it. `expiresAt` is the credential's `validUntil` and 120 seconds, the largest clock skew a guard may allow. It is the same whatever the policy's own `clockSkew` is, since several guards may share one store. |
| `seen` | The `did:webvh` versions the host is told to keep, by DID, for the life of the process. Empty when no log was accepted. A log that says its DID was given up is refused, and its version is kept all the same. |
| `asked` | Everything the host was asked for, by kind, in the order the Python guard asks. |
| `freeNote` | True when `note` is in the words of the language itself. Do not compare `note` and `log` then. |

`answers` has these kinds. A null means that it could not be fetched.

| Kind | By | The answer |
|---|---|---|
| `documents` | DID | the DID document of a `did:web` |
| `logs` | DID | `{"text": the did:webvh log, "seen": version}`. `seen` is the newest version of this DID that the host has accepted before, or null |
| `statusLists` | URL | the signed status list, or `{"kept": true, "list": the list}` for one the host had kept from before |
| `freshStatusLists` | URL | a kept list, fetched again. It is asked for when the kept one cannot be used, and `can` does not name it |
| `authority` | DID | the authority facts: `lastSeenEpoch`, `currentStatus`, `liveCosignOk`, `state`, `trustedAuthorities`, `voucherEpoch`, `equivocations`, `equivocationKeys`. `lastSeenEpoch` is a number, or `{"by": {...}}` as in `epochs` |
| `lastPulse` | DID | `{"at": time}`, and `{"at": null}` when there was no pulse |
| `epochs` | DID | `{"by": {authority DID: number}}`: what each authority said. The highest one counts, without those from an authority on this server's own revoked list. A host that names no authority says `{"epoch": number}`, and `{"epoch": null}` when it knows none |

`expect` has these members.

| Member | What it is |
|---|---|
| `allowed` | True or false. |
| `reason`, `detail` | Fixed words, null when there are none. `detail` may show a short value from the credential. |
| `issuer` | Who signed it, when that can be shown. |
| `ruleId` | The rule that allowed it. |
| `tier` | The freshness tier the call was held to, by the name it was given. Null when the answer came before step 8. The Python, TypeScript and Go decisions do not have this member. |
| `note` | A word for the server's own log. It is never for the caller. |
| `code` | The refusal code, null when there is none. |
| `log` | The one line for the log, with no space at its end. |
| `passport` | The verified credential, as the core gives it. Null when it was not verified. |

A decision's `help` (what the caller can do next) is not in the vectors. It
comes from the shared table (test-vectors/refusal-help): a test checks the
help a guard gives against that table, for the decision's reason and detail.

`start` has policies a guard is made with, or not: `error` is what the Python
guard says, one line for each problem, and null when it is made.

`reasons` and `details` list every fixed text a guard can give. Each has at least
one case, but for the few under `reasonsElsewhere` and `detailsElsewhere`, with
the reason why.

`waiting` names what some SDKs do not do yet: the member, the languages, and the
branch that brings it. A runner of one of these languages does not compare that
member, and reports the test for it as left out, with the reason. It is empty
when every SDK does everything. `replay.expiresAt` is the end the Python guard
itself gave its store, so a runner compares it with the end its own guard gives.

Step 7 looks at the verified credential in the same way as steps 3, 4 and 5 look
at the claimed one. The two are the same text, so no case can end there.

## steps.json

For a guard that is asked again and again, and says each time what it needs next.
`cases` cuts cases of `vector.json` (by the name in `case`) into rounds. `answers`
is all that the host has so far, and `reply` is what the guard says to it:

- `{"next":"fetch","fetch":{kind: [names]}}`: ask the host for these, then come again.
- `{"next":"mark","replay":{"key","expiresAt"},"seen":{},"ifFirst":D,"ifUsed":D,"ifFailed":D}`:
  ask the replay store, and take the decision that fits its answer.
- `{"next":"done","decision":D,"seen":{}}`: this is the decision.

`seen` is always there: keep each version in it, also when the call is refused.

Keys are asked for one after another, from the root down: a DID is not looked up
before the grant that names it has verified. Then all status lists are asked for
in one round, and in the next one those kept lists that cannot be used. Then
`authority`, `lastPulse` and `epochs` are asked for in one round, and `lastPulse`
only for a tier that sets `intentSealMaxAge`.

A long chain of grants takes many rounds: one for each key that is fetched, and
then up to three more. Nothing is asked for twice.

`ifFailed` has no note, since only the host knows what went wrong.

A test of the rounds alone needs no core: hand out each `reply` in turn, and check
that the guard asks with the `answers` of the next round and ends with the
decision in `vector.json`.

`badReplies` are texts that a guard must never take for a yes. Hand each one out
as the first reply to "a good credential": the call is refused with `notUsable`,
and nothing runs. A guard also gives up on a core that goes on asking: after
`maxRounds` rounds the call is refused in the same way.
