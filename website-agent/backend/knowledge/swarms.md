# Swarms of Agents and Job Cards Reference

Approve the job once. Every helper stays inside it.

One prompt can start one agent, and that agent can start dozens of helpers. A job card is one grant the owner signs for a whole job. It says what the agent is free to do, what it may do only so many times, and what it must ask the owner about first. The agent and every helper it creates work under that one card, and share one set of limits.

Job cards come in the next release. Specification: Section 9.2.1 of the W3C CG report (job cards, the counter and the job refusal codes).

## How it works, in order

1. The owner runs `vouch job "<prompt>" --tools tools.json -- <command>`.
2. Vouch Protocol turns the prompt and the tool list into a suggested card. No AI model is used, so the same prompt and tools give the same card every time.
3. The owner reads the card and says Yes, Change or No. Change opens the card's text (YAML) in the owner's editor. Only a yes signs the card, with the owner's key.
4. `vouch job` makes a fresh identity for the agent, in memory, and starts the command with it and the card, in `VOUCH_KEY`, `VOUCH_DID` and `VOUCH_GRANT`. The agent's code stays the same: `sign_tools` signs each call under the card by itself.
5. Each helper the agent makes gets its own identity and a grant under the card. A helper gets the same card or less, never more.
6. Every call goes through a guard, a small check in front of each tool. The guard checks the call against the card, then counts it in one place for the whole family: a folder on this computer, or one vitals service when the tools sit on several servers.
7. When something goes past the card, that one kind of action stops, and the rest of the work carries on.

## The three groups

- **Free to do:** allowed, and not counted. Example: run the tests.
- **Limited:** allowed up to a number, for the whole family. Example: 20 different customers, or 1 email, only to asha@acme.com.
- **Ask me first:** each call waits for the owner's yes. Example: deploy, delete, pay.

Anything that is not on the card is refused.

A limited line counts one of three things: calls (`max`), different values of one argument (`max` with `different`), or a total of one argument (`total`). A line can also pin an argument: `within` (a folder), `value` (one exact value) or `oneOf` (a short list).

A call that leaves out an argument a line rules on is refused (`job_outside`). The tool would run with its own default for it, which nobody checked, so no looser line for the same tool takes over either. A call with two arguments whose names differ only in letter case is refused too.

"20 different customers" counts customers, not calls. Looking up the same customer twice uses one slot. A signed call counts once, even when it is sent twice.

## The card screen

This is what `vouch job` shows before anything starts:

```text
JOB CARD    ends in 1 hour
"Fix the login bug and email Asha when done"

For:        this agent (did:key:z6Mk...ktH)
Shared by:  this agent and every helper it creates

FREE TO DO
  read files           read_file        in acme-app/
  edit files           edit_file        in acme-app/
  run tests            run_tests

LIMITED
  look up customers    crm_lookup       20 different customers
  send email           send_email       1, only to asha@acme.com

ASK ME FIRST
  deploy               deploy
  delete files         delete_file
  spend money          pay

Everything else is refused.
Counted at: this computer
Fence: on (Linux)
Note: test code the agent writes runs as you. Vouch Protocol checks tool calls, not that code.
```

When the fence is off, the screen says so: "Fence: off. Your agent's own code could reach anything you can." When the owner's key has no passphrase: "Your key is not locked. An agent that reads it can sign as you."

The same card as text, the way the owner edits it:

```yaml
job: Fix the login bug and email Asha when done
ends_in: 1h
target: acme-dev
free:
  - read_file: { path: acme-app/ }
  - edit_file: { path: acme-app/ }
  - run_tests
limited:
  - crm_lookup: { different: customer_id, max: 20 }
  - send_email: { max: 1, to: asha@acme.com }
ask_first:
  - deploy
  - delete_file
  - pay
```

A card lasts from 1 minute to 24 hours. The default is 1 hour.

## Start a job from the terminal

```bash
echo '[{"name":"crm_lookup","arguments":["customer_id"]},{"name":"send_email","arguments":["to","body"]},{"name":"deploy","arguments":["env"]}]' > tools.json
echo '[{"name":"Asha","values":{"email":"asha@acme.com"}}]' > contacts.json
vouch job "Look up 20 customers and email Asha when done" --tools tools.json --contacts contacts.json --target acme-dev -- python agent.py
```

- `--tools FILE`: the agent's tools, as a JSON list of names, or of objects with `name`, `arguments` and an optional `label`. The card names these exact tools.
- `--contacts FILE`: people the prompt may name, as a JSON list of `{name, values}`. A send tool is pinned to their exact address.
- `--workspace DIR`: for a coding job. File tools stay inside this folder, and on Linux the agent runs inside the fence there.
- `--target TARGET`: the name your guard uses as its target.
- `--unlocked-owner-key`: only where the agent cannot be fenced and your key has no passphrase. The card then says so.

While the job runs:

- `vouch job` shows each job, its counts and the requests waiting for the owner.
- `vouch job approve 3` says yes to request 3. It shows the exact call first, and always asks.
- `vouch revoke ~/.vouch/jobs/<job>/card.json` stops the job. Every call under the card is refused from then on, free ones too. Where a server policy is present, the card's grant also goes on that server's revoked list. When the job counts at a vitals service, add `--vitals <url>`.

## The owner's key is never the agent's key

The owner and the agent are two programs, so the agent can never sign as the owner.

- On Linux with Landlock, the agent runs inside a fence that can't reach the owner's key or the counts.
- On other systems, the owner's key needs a passphrase, typed each time `vouch job` signs. `VOUCH_KEY_PASSPHRASE` is not read there, because an agent running as you could read it too.
- A key saved without a passphrase is refused. So is a key whose lock is kept in the computer's own vault, which is what `vouch init` does by default: the agent runs as you, so it could open the vault too.
- To make a key locked with a passphrase, run `VOUCH_VAULT=none VOUCH_DIR=<a new folder> vouch init` and choose a passphrase when asked. Then put the same `VOUCH_DIR=<that folder>` in front of `vouch job`.
- Or pass `--unlocked-owner-key`, and the card says so.

## The tool side

Each tool sits behind a guard that trusts the owner and takes calls under a job card:

```python
from vouch import Guard
from vouch.guard import require
from vouch.policy import Rules

rules = Rules(target="acme-dev", roots=[owner.did])  # owner.did is your DID
for action in ("crm_lookup", "send_email", "deploy"):
    rules = rules.allow(action, resource="job:*/*")
guard = Guard(rules)


@require(guard, action="crm_lookup")
def crm_lookup(customer_id: str) -> str:
    ...
```

The guard's own rules still come first, and the card can only narrow what they allow. The guard then counts each call at the job's counter: a folder under `~/.vouch/jobs/` that every guard on the computer shares. Pass `job_store=MemoryJobStore()` to count in one process instead. A call refused for any other reason uses no slot and no yes.

A store in memory forgets everything when its process ends: the counts, the stops and the yeses. A yes signed before a restart is no yes after it, so the agent asks again. Apply the owner's stop files again when the process starts. The folder store keeps all of this across restarts.

A call under a card signs the resource `job:<card id>/sha256:<hex>`, where the hex is the SHA-256 of the JCS form of the call's arguments. So the arguments are under the agent's own signature.

## Helpers

A helper is a fresh identity and a grant with fewer actions:

```python
helper = AgentIdentity(persist=False)
grant = agent.delegate(to=helper.did, action=["crm_lookup"], parent_credential=[card])
```

The helper signs with its own key, so you can see which one did what. Its grant comes from the card, so it shares the card's limits. Twenty helpers get 20 customer look-ups between them, never 20 each.

There is no built-in cap on how many helpers an agent makes. A cap pushes people to share keys instead. A card may only be the first grant of a chain, so no helper can write a card of its own.

## When a limit is reached, or a call must wait

The refusal says what to do next:

```text
Stopped: 20 of 20 customers used. Ask the owner for more. Request 1 is waiting for the owner.
Waiting: 'deploy' needs the owner's yes first. Ask the owner. Request 4 is waiting for the owner.
```

The counter files the request by itself. The owner's yes covers that one call, by the agent that asked, and lasts at most 15 minutes. The counter checks the yes again each time it would use it: the owner, the card, the request, the call, the caller and the time.

The job refusal codes:

| Code | Reason | What it means |
|---|---|---|
| `job_outside` | outside the job card | The call is not on the job card the owner approved. |
| `job_full` | job limit reached | A limited line of the job card has used up its number, for the whole family of agents. |
| `job_ask` | needs the owner's approval | The job card says this action needs the owner's yes first. |
| `job_stopped` | job stopped | The owner stopped the job. |
| `job_already_used` | call already counted | This signed call was counted once already. |
| `job_no_card` | no job card | The call names a job, and no job card is in its chain. |
| `job_card_misplaced` | job card in the wrong place | A job card sits somewhere other than the first grant of the chain. |
| `job_arguments_mismatch` | arguments do not match the credential | The call's arguments are not the ones its credential signed. |
| `job_wrong_store` | job counted elsewhere | The server counts the job in another place than the one the card names. |
| `job_store_unavailable` | job counter unavailable | The job's counter could not be read or written, or this guard has none for the card. |

## Jobs on several servers

When the tools sit on different servers, every guard counts at one vitals service, so the whole family still shares one set of limits. This comes in the next release, for guards in Python and TypeScript and for mcp-guard.

1. Start the counter with `vouch vitals --counter`. It prints a store id, and the card names that store. It counts only cards signed by an owner it trusts (`--trusted-authority`). When it listens beyond this machine, set `VOUCH_VITALS_COUNT_TOKEN` there, and each guard sends the same token.
2. Give each guard a `VitalsJobStore` for that vitals service, as its `job_store`.

Then:

- **One count.** Each guard sends every call under the card to the counter. The counter checks the call again, counts it and signs its answer. Twenty helpers on five servers still get 20 look-ups between them. One call shown at two servers takes one slot.
- **One stop.** `vouch revoke card.json --vitals <url>` sends your signed stop to the counter. Every server refuses the job's next call, free ones too, because every call under the card asks the counter first.
- **A last look.** Just before the tool runs, the guard asks the counter once more. A stop that landed after the count still refuses the call.
- **A yes is used once.** `vouch job approve 3 --vitals <url> --card card.json` keeps your yes at the counter. The call uses it once, at whichever server it comes to.
- **No counter, no call.** When the counter can't be reached, or takes more than 2 seconds to answer, every call under the card is refused, free ones too. Nothing runs uncounted.

How long a stop takes: as long as your stop takes to reach the counter. Each server's next call after that is refused. A call that already passed its last look runs to the end.

A slot can be used up by a call that never ran. If the counter took the slot and then its answer was lost or came too late, or the last look refused the call, the slot stays used. So a limit of 20 can let fewer than 20 calls run, and never more.

Reports from guards, and pausing one helper or the whole family until you say go on, come later.

## Devices that count on their own

A card can give a robot, a board or a laptop with no network its own share of a limit. For example, 20 customer look-ups split 7, 7 and 6: each device counts its part, and the total never goes past 20. You write the devices and their shares in the card's text when you choose Change, by name. The screen then says, for example, "Drone A may use 4 of the 10 customers, Drone B 6".

When a device needs your yes, the request and your signed yes travel as files:

1. `vouch job --export 7` on the device writes request 7 to a file.
2. `vouch job approve --file <request file>` on your computer shows the exact call, asks, and writes your signed yes, with no connection needed.
3. `vouch job --import <yes file>` back on the device keeps the yes. The next try of that exact call goes through, once.

The yes works only on that device, and lasts until the card ends.

One signed call shown at two devices that count on their own can run at both. Each device counts it in its own share, so the card's limit still holds.

`vouch revoke <card file>` also writes a signed stop file for these devices. `vouch revoke <stop file>` on a device stops the one card the file names, there, and no other card. The device checks your signature on the stop, and that it counts that card, before it stops anything: a stop file from anyone else stops nothing.

## If you run a service

When the person taps Yes on your own page, sign the card in your code.

Python:

```python
card = owner.job_card(
    "Look up 20 customers and email Asha",
    to=agent.did, tools=[crm_lookup, send_email], target="acme-dev",
    approve=lambda screen, body: show_and_ask(screen),
)
```

TypeScript:

```ts
const card = await owner.jobCard('Look up 20 customers', {
  to: agent.did,
  tools: [{ name: 'crm_lookup', arguments: ['customer_id'] }],
  target: 'acme-dev',
  store,
  approve: (screen) => showAndAsk(screen),
});
```

Only `approve` returning true signs the card. With no terminal and no `approve`, nothing is signed, and the message says to run `vouch job`. Your own model may suggest a card (`suggest=`); the core puts back anything it loosened, such as a pinned value that is not in your text or a risky tool made free.

## A short example with real output

```python
from vouch import AgentIdentity, Guard, current_credential, sign_tools
from vouch.guard import Refused, require
from vouch.job import MemoryJobStore
from vouch.policy import Rules

owner, lead, helper = (AgentIdentity(persist=False) for _ in range(3))
store = MemoryJobStore()  # the counter for this job

rules = Rules(target="acme-dev", roots=[owner.did]).allow("crm_lookup", resource="job:*/*")
guard = Guard(rules, job_store=store, audit=False)


@require(guard, action="crm_lookup")
def lookup(customer_id: str) -> str:
    return "found " + customer_id


def crm_lookup(customer_id: str) -> str:
    return lookup(customer_id=customer_id, credential=current_credential())


card = owner.job_card("Look up 2 customers", to=lead.did, tools=[crm_lookup],
                      target="acme-dev", approve=lambda screen, body: True, store=store)

grant = lead.delegate(to=helper.did, action=["crm_lookup"], parent_credential=[card])
[by_lead] = sign_tools([crm_lookup], signer=lead.signer, parent_credential=[card])
[by_helper] = sign_tools([crm_lookup], signer=helper.signer, parent_credential=[card, grant])

for tool, customer in [(by_lead, "C1"), (by_helper, "C2"), (by_helper, "C3")]:
    try:
        print(customer, tool(customer_id=customer))
    except Refused as e:
        print(customer, e.decision.detail)
```

It prints:

```text
C1 found C1
C2 found C2
C3 Stopped: 2 of 2 customers used. Ask the owner for more. Request 1 is waiting for the owner.
```

## Long sessions

An agent that works for an hour needs a way to stay trusted for an hour, and a way to be stopped in the middle.

The agent checks in with a checker every so often. This is its heartbeat. Each time, the checker gives it a live pass: a short note that says "still allowed", good for a couple of minutes. A guard that asks for a live pass refuses an agent that has none.

A heartbeat shows the agent is alive and still allowed. It does not show the agent is behaving. Guards decide that, one call at a time. A heartbeat carries facts only: how many calls, how many tokens, which resources, and when the last call was. Nothing in it scores how the agent behaves.

If an agent goes quiet, its pass runs out on its own. If the owner suspends it, the checker stops giving it new passes. A pass it already has lasts up to 2 minutes. If the checker can't be reached, no new pass comes, so a guard that asks for one refuses once the last one runs out.

To stop the job in the middle, revoke its card. On several servers, the stop goes to the job's counter and reaches every server at its next call.

## Which languages

Job cards work in all eight languages. Owners sign cards with the `vouch job` command, or in code with `job_card` in Python (`AgentIdentity.job_card`) and C++, `jobCard` in TypeScript, Java and Swift, `JobCard` in Go and .NET, and `job::issue` in Rust. The owner signs a yes to one waiting call, and a stop of the whole card, from code too: `sign_job_approval` and `sign_job_stop` in Python, `signJobApproval` and `signJobStop` in TypeScript, Java and Swift, and `SignJobApproval` and `SignJobStop` in Go and .NET. Every guard, in every language, checks and counts calls under a card. With no store named, it counts in the folder under `~/.vouch/jobs` that `vouch job` and every guard on the computer share. Every rule lives in the Rust core (`job_rules`), so every language reads a card the same way. The shared test vectors are in `test-vectors/job/`. Counting at a vitals service, for guards on several servers, is in Python and TypeScript, and in mcp-guard.

## What this does not cover

- Bad work inside the limits. Tests and people must catch it.
- Any route without a guard, such as a password the agent found, files on its own computer, or code it writes and runs. Only calls that pass a guard are checked.
- Harm built from small allowed steps. Limits make it smaller. They do not stop it.
- Whatever happened before the stop. Work done stays done.
- An agent on the same computer that can reach the counter when the fence is off. It runs as you, so it could change the counts. Use the fence.
- A call that never ran can still use up a slot: the counter took it, then its answer was lost or the last look refused the call. A limit of 20 can let fewer than 20 calls run, never more.
- A call already under way when you stop the job. It finishes. Every call after it asks the counter, free ones too, and is refused.

## Where to learn more

- Concept pages: https://vouch-protocol.org/concepts/swarms/ and https://vouch-protocol.org/concepts/long-sessions/
- Help guide: https://vouch-protocol.org/help/#job-cards
- Demo in the browser: https://vouch-protocol.org/demos/job-card/
