# Job card vectors

A job card is one grant the owner signs for a whole job. It says what the agent, and every helper it makes, is free to do, may do only so many times, and must ask about first. These files pin down the bytes, so every language makes and reads the same cards.

| File | What it proves |
|---|---|
| `wire.json` | `job.issue` turns a card body, ids, a time and two DIDs into exactly this intent and window. `job.callResource` gives `job:<card id>/sha256:<hex>` for each set of arguments. `job.callDigest` gives this digest. `job.check` on each stored credential and call gives exactly the stored answer, with the same counter keys, value digests and card digest. |
| `suggest.json` | `job.suggest` turns each prompt and tool list into exactly this card body, these reasons and this YAML text. No model and no random number: the same input gives the same bytes. |
| `counter.json` | The job counter, played step by step: a lead, its helper and the helper's own helper call under one card. Each step holds the core's job check, the call's arguments, what a memory counter answers and the guard's words. 20 different customers fill the line (`c1` is not `C1`), a repeat takes no slot, a full line files one request per call, one signed call counts once, the owner's yes lets one deploy go once, and a stop refuses everything. The end holds the counts, the requests and the family tree. `scripts/gen_job_counter_vectors.py` writes it. |
| `text.json` | `job.toText` writes exactly this YAML for each body, and `job.fromText` reads it back to the same body. Each text under `refused` is refused, naming the line where one is given. |

The Rust core makes every answer. Python, TypeScript (through WebAssembly) and the other SDKs call the same rules, and their tests read these files.
