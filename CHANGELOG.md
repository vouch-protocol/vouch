# Changelog

All notable changes to Vouch Protocol will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The Java SDK is on Maven Central. Add `implementation("io.github.vouch-protocol:vouch-core:5.1.1")` to your Gradle build, or the matching Maven dependency. It works on Linux (glibc 2.34 or newer on x86-64, 2.39 on arm64), macOS and Windows without building anything. It needs Java 21 or later.
- **An agent can no longer hold private data, untrusted input and a way out all at once.** A grant can now label what it lets an agent reach: `private_data` for data that must not leak, `untrusted_input` for content you do not control, and `exfiltration` for a way to send data out. These are the same three names `vouch trifecta` uses. The kernel counts which of the three the agent and its sub-agents have touched in one run. Any two pass. The step that would add the third is refused, and `vouch run` says which label it was and what to change.
  - For example, an agent reads your customer file, then fetches a web page. When it then tries to send anything to the web, the kernel says no.
  - It works in any order, and from any process of the agent, and it cannot be reset during the run.
  - Without labels, a grant works exactly as before, and its rule fingerprint stays the same.
  - A network entry for a host name, or for port 53 (name lookups), always counts as `untrusted_input` and `exfiltration`. Other names can share a host's address, and name lookups carry data both ways.
  - Once any entry in a grant chain has labels, every file entry that allows write, in every grant of the chain, must list `labels` too. Write `[]` for none. In such a chain, name lookups and host names must keep both network labels too.
  - No link may be made in a labeled place. No link, folder or file with a second name (a hard link) may be moved into or within one. Copy it in instead.
  - A labeled folder that already holds a file with a second name is refused before the agent starts. The message names the file and gives the command that fixes it. A mount that shows the folder at a second path is refused only when the grant reaches that other place with fewer labels. The message then says to label a folder with no second path or narrow the grant. A link in the folder that leads outside it is never refused: what is read through it counts the labels of the place it leads to. Such links get a one-line warning, and the run starts, so a Python `.venv` link or a dotfile link is fine. If a file gets a second name during the run, it can no longer be opened under its labeled name.
  - File labels need BPF LSM in the kernel. Without it, `vouch run` refuses to start. With `--kernel-optional` it runs with the breaker off, and says so.
  - `vouch run --breaker-start` says what the agent's input and output already carry. By default it is worked out from them: a terminal counts as nothing, and a pipe or a socket counts. A file, folder or device handed in, as in `vouch run ... < /data/customers.csv`, also counts the labels the grant gives its path, the same as if the agent had opened it. One that can't be tied to one path, such as a deleted file or one with a second name, or that lies on a path the grant doesn't reach, counts as `private_data`. A shell here-string or here-document (`<<<` or `<<`) often comes in as a deleted file, so it counts as `private_data` too, and `vouch run` says so and names the `--breaker-start` override. `vouch run` names each stream and what it counted, and `--breaker-start none` says they carry nothing.

### Changed

- **Heartbeats, live passes and job counts carry two signatures by default.** So do job pass requests, session proofs and reports of refused calls. Both signatures are checked, with a key the checker already knows. For example, tell your vitals service an agent's second key with `vouch vitals --mldsa-key DID=KEY`, and give it in Python with `Vitals(identity, agent_keys=[agent])`.
  - **This is in every language.** For example, `vitals.trustAgent(agent.agentLine)` in TypeScript, `vitals.TrustAgent(line)` in Go and .NET, and `vitals.trust_agent(line)` in C++. The line is what `vouch whoami --keys` prints. To sign with one key, say `postQuantum: false`.
  - **If you run a vitals service,** add `--mldsa-key DID=KEY` for each `did:key` agent, or pin the key in your policy's `trust.keys`. The agent prints it with `vouch whoami --mldsa-key`. A `did:web` agent needs nothing: its DID document has both keys. The service prints its own two keys when it starts, as `DID=KEY`.
  - **If your guard asks for live passes,** pin both keys of the vitals service in `trust.keys`. If it counts job cards there, let the card say the key: make the card with `vitals_did="DID=KEY"`, the line `vouch vitals` prints. A guard that pins both of the owner's keys then needs nothing more. Or give the key to the store: `VitalsJobStore.of(url, card, mldsa_key="u...")`.
  - **If you stop or approve jobs from the terminal,** name the service with both keys: `vouch revoke card.json --vitals URL --vitals-did DID=KEY`. A card that names the key needs no `--vitals-did`.
  - **If one side still runs 5.1.1 or older,** say so on the newer side, because those versions can't read two signatures on heartbeats and live passes. A newer agent uses `start_heartbeats(..., post_quantum=False)`. A newer service uses `vouch vitals --no-require-post-quantum` for older agents and `--no-post-quantum-passes` for older guards.
  - **In Go and in the signing sidecar, too.** A Go agent's heartbeats and the live passes of a Go vitals service carry both signatures. Give the service each agent's line: `signer.NewVitals(identity, signer.WithAgentKeys(line))`, or `vitals.TrustAgent(line)` later. A Go guard checks both signatures on live passes, job passes, session proofs and count answers, and signs its reports of refused calls with both keys. Give the store the service's key with `VitalsJobStore`'s `MLDSAKey`, or pin it in `trust.keys`. For one signature, say so: `HeartbeatOptions{PostQuantum: signer.Bool(false)}`, `WithVitalsSetting("postQuantum", false)` and `LivePassOptions{RequirePostQuantum: signer.Bool(false)}`. The sidecar signs its heartbeats as `signing.hybrid` says, and checks a live pass with the `mldsa` key pinned for its vitals service.
  - **Messages are bigger.** A first heartbeat grows from about 0.9 KB to 4.4 KB. A call under a job card, with its job pass and session proof, is about 26 KB. Send it in the JSON body, or raise the header limit of your server.
- **A call under a job card needs the agent's second key, even when you pin the owner's two keys.** In 5.1.0 and 5.1.1 the guard checked the Ed25519 signature alone of a helper whose card named no second key.
  - Make helpers and job cards again after you update. The guard refuses a call from a helper that was made with 5.0.0, or under a card for a DID alone, and its log says what to make again.
  - An agent with a `did:web` or `did:webvh` name publishes its keys in a DID document: when your server cannot get that document, the call is refused, unless you pin both of the agent's keys. An answer that is not the agent's own document is always refused, also when both keys are pinned. A `did:webvh` log that fails its checks, or that says the DID is deactivated, is refused in the same way.
  - Make the card for the agent itself: `owner.job_card(..., to=agent)`. From another computer, give it the line that `vouch whoami --keys` prints. A card for a DID alone names no second key.
- **The C function `vouch_verify_equivocation_proof` takes the agent's ML-DSA key.** It now has a third argument, the key as a Multikey (`u...`), before `err_out`. Pass `NULL` when you do not have it: the proof then does not hold, and the reason says what is missing. Before, there was no way to give the key, so a proof with both signatures never held through this function. The C++, .NET and Java wrappers pass it for you.
- **The freeze check and the unfreeze now come back signed with both keys, like every other answer to the owner.** Update the vitals service and the `vouch` that runs `vouch job unfreeze` together: a 5.1.1 service can't answer a newer `vouch job unfreeze`. An answer with one signature, or one that was changed, is refused.
- A robot now reads a peer message only when its signed time is in UTC with a `Z` and at most three digits after the seconds, for example `2027-01-15T08:00:00Z`. A time like `2027-01-15T08:00:00+00:00` is refused. Every Vouch Protocol SDK already sends times in the accepted form.

### Fixed

- Kotlin code that uses the generated binding now finds the native library by itself. You no longer need to set `uniffi.component.vouch_core.libraryOverride`.
- **`vouch onboard` runs the heartbeat image of this release.** The Kubernetes file it writes named the 4.4.0 image, which refuses heartbeats with two signatures. It now names `ghcr.io/vouch-protocol/heartbeat:5.1.0`.
- **An agent's heartbeats use the vitals key its job card names.** A card made with `vitals_did="DID=KEY"` names the service's second key beside its DID. `start_heartbeats(card=...)` in Python now takes that key, so the service's signed note that a job is paused counts with both signatures. `StartHeartbeatsAt` in Go, C++, .NET, Java and Swift gives it to the store it makes. A key you also pass that differs is refused.
- **A server started with `--dev` signs with both keys.** The throwaway key of `vouch vitals --dev --did did:web:localhost` had no ML-DSA key, so the service could not start now that live passes carry two signatures. It now makes both keys for the run.
- **A very long heartbeat no longer hides a copied key.** A vitals service keeps the first heartbeat of each session, so it can prove that two programs use one key. One longer than 4,096 bytes was silently not kept, and then a copied key went unproven. The limit is now 12,288 bytes. Past it the key is still frozen, and the log names the agent and the size. For example: `the opening of a session of did:key:z6Mk... is 18234 bytes`.
- **A heartbeat every 250 ms no longer lapses a session early.** The vitals service wrote down when each heartbeat came in whole seconds, so a session could look up to a second older than it was. With a 250 ms interval and `maxMissed` 3, a beat 300 ms after the last one could lapse the session. The vitals service now keeps that time to the microsecond, in every language. A heartbeat still gives its time in whole seconds. A C++ agent's clock now reads to the millisecond, as the other languages already did, so the time in its session proofs can have a fraction too.
- **A slow disk no longer holds up other agents' heartbeats.** When a vitals service froze an agent's job passes, or lifted a freeze, it signed and saved that line while every other heartbeat waited. Now the freeze holds at once, and other heartbeats are answered while its line is saved. It is still on disk before the answer goes back. If the agent shows two holders again while the owner's word to lift the freeze is being saved, the new freeze holds after the lift, and it is saved after it. If the lift cannot be saved, the new freeze holds in place of the old one.
- **A live pass's second signature is checked when you know the key, even if you take one signature.** With `require_post_quantum=False` and the vitals service's ML-DSA key given, a pass with a broken ML-DSA signature was taken on its Ed25519 signature. Now it is refused, the same rule as every other signed record. A pass with the Ed25519 signature alone is still taken. A pass whose signatures are not one of each per service, or whose ML-DSA signature names someone who did not issue it, is refused as malformed.
- **A vitals service starts even if a freeze was never saved before it was lifted.** With a full disk an older version could save the lift of a freeze but not the freeze. That log stopped the service from starting. Now the service starts, the lift counts for nothing, anything still frozen stays frozen, and the log says how to lift it. A lift now saves its freeze first, so this no longer happens.
- **A guard no longer changes the job store you give it.** It wrote the vitals service's ML-DSA key from its policy into your `VitalsJobStore`, so a second guard with another policy could use that key. Now it uses a copy, and your store stays as it was.
- A robot now accepts a peer message from a sender whose clock is a little ahead (up to 5 seconds), as intended. Before, it could refuse an honest message when the two clocks landed in different seconds.

## [5.1.1] - 2027-01-02

Package numbers: PyPI `vouch-protocol` 5.1.1, npm `@vouch-protocol-official/sdk` 6.1.1 and `core-wasm` 5.1.1, crates.io `vouch-core` and `vouch-core-uniffi` 5.1.1, NuGet `VouchProtocol.Core` 5.1.1, Swift 5.1.1, Java 5.1.1 (built from source) and the Go sidecar 1.1.1. The other packages did not change, so their numbers stay the same.

### Check before you update

- In Go, `json.Marshal` of an identity now leaves out the seed (the secret key), so save your keys in a key file.
- In TypeScript, `JSON.stringify` and `{...agent}` copies now hide secret keys, so save your keys in a key file.
- If you pin keys, a chain of grants must now start at your `trusted_root`, so ask for the first grant to come from your root.
- Signed CrewAI tools can't be restored from a checkpoint, so make the tool again and sign it again after you load.
- Signed AutoGen tools can't be saved with `dump_component()`, so save the tool before you sign it, and sign it again after you load it.
- In Go, `RecoveredIdentity` is now the same type as `Identity`, so update code that treats them as two types.

### If you sign or check credentials

- **Pinned keys now work the same way in every language.** A pinned key only says which key belongs to a DID (an ID for an agent or a company). It does not let that DID start a chain of grants. The chain must start at the root you pass as `trusted_root`. For example, a grant from `did:web:partner.example` is refused when you only pinned its key. The same grant from your root passes. Such a chain is refused with the reason `action_chain_untrusted_root`. Go now also finds a `did:web` agent whose key you pinned, like the other languages.
- **A key you pin for an identity's own DID now counts.** Before, an ML-DSA key (the quantum-safe key) given to `trust` for your own DID was not used. Now a credential from that DID needs its signature. If the identity holds its own ML-DSA key, that one is used first. This is fixed in Swift, .NET, Java, C++ and Rust.
- **You can check another agent's credential without pasting a long key.** The agent runs `vouch whoami --keys > agent.txt` and sends you the file. You run `vouch verify credential.json --trust agent.txt`. The file names the agent and both of its keys. The refusal message now shows you this command. A file for another agent does not pass the check. A file with a changed key does not pass either.
- **Printing an identity no longer shows secret keys.** This covers Swift, Go, TypeScript and Python, including logs and crash reports. In Swift it covers identities, key pairs and the robot guard. In Go it covers identities, signers, settings and the robot guard. In TypeScript it covers `AgentIdentity` and `Signer`. In Python it covers `KeyPair` and `KeyConfig`. You can still sign with the keys and save them.
- **Go never writes the seed as JSON.** This is true for `Identity` and `RecoveredIdentity`. Save the seed in a key file.
- **A task grant loses a call only when the call is allowed.** Before, a call that was refused at the last step still used up one call. You got fewer calls than you gave. This is fixed in Python, TypeScript, Go, Rust, C++, .NET, Java and Swift.
- **The browser build now checks the type of every argument.** A yes or no setting must be `true`, `false` or left out. A count or a level must be a whole number. Anything else is refused, with the same message as in other languages. For example, `reasoningVerifyIntentFreshness` refuses `"critical"` as the level. `thresholdGenerateKey(70000, 3)` tells you which counts it takes.

### If you run agents with job cards

The vitals service below is the server that counts a job's calls and lets the owner stop it.

- **`vouch job` now shows which calls its card checks.** A guard in front of each tool does the checking. When the agent stops, you see what the guards counted. You are also told if no call reached a guard. For example, wrap your tools with `sign_tools(tools, guard=guard)`. A third look-up is then refused when the card allows "2 different customers".
- **You can stop a job by its id.** Run `vouch revoke st_...` with the id that `vouch job` prints. Before, that id was refused, so you had to find the card file. If the job is not on this computer, you get a clear error.
- **A Python agent in a virtual environment now starts under `vouch job` on Linux.** You don't need the `--rx` flag for it any more. The agent can read and run the Python folders it needs. It can never write to them. A virtual environment inside the agent's work folder is not opened this way, because the agent could change it. Use `--rx` for that, and for other tools.
- **Owner commands now wait for a busy vitals service.** This covers pause, resume, approve, unfreeze and `vouch revoke CARD --vitals URL`. They now wait up to 30 seconds, not 2. If no answer comes, you are told the change may have been made. You also get a command to check it.
- **A dropped connection now says the change may have happened.** "Could not be reached" now appears only when nothing was sent: the connection was refused or the address does not exist.
- **`vouch job pause` now prints the pause id before it sends the pause.** If no answer comes back, you can resume with that id and not pause twice. You can also check with `vouch job inbox`, which only reads.
- **Job calls are no longer refused just because the disk is slow.** A call now waits while the call ahead of it is still writing. It gives up after 10 seconds if the call ahead does nothing. It gives up after one minute if the same call ahead keeps the line that long. Before, a call was refused at 10 seconds even when the call ahead was still writing.
- **A guard set to wait longer now gets the whole wait.** A guard that hears nothing sends the same call once more. Before, that second try waited at most 10 seconds, so a slow machine could refuse the call and still use up its slot. Now it can wait up to 30 seconds. For example, `VitalsJobStore.of(url, card, timeout=15)` waits up to 15 seconds on each try.
- **The "job counter unavailable" message is now honest about counting.** It says the call may have used one slot. Check with `vouch job watch`.
- **A flood of repeated requests can't block the vitals service.** Each caller can have only a few repeated requests waiting. The service holds only a few dozen in all. The rest are turned away at once.
- **A busy program no longer keeps others out of a shared limit file.** The others now check for their turn much more often.
- **A sudden power cut no longer loses new job log files.**

### If you use a framework integration

- **Signed OpenAI Agents tools keep their approval step and their argument checks.** If `sign_tools()` does not know how a tool runs, it signs nothing and tells you what to do. Sign the function first: `function_tool(signed_tool(fn))`.
- **A signed CrewAI tool can't be restored from a checkpoint.** CrewAI would bring it back without its signer, or with the wrong one. Restoring it is now refused, with a clear error. Make the tool again and sign it again. Tools you did not sign restore as before.
- **A signed AutoGen `FunctionTool` can't be saved.** AutoGen would load it back unsigned. `dump_component()` now refuses and tells you why. This also covers tools made from `@signed` functions, and agents that hold such a tool. Save the tool before you sign it.

### Sidecar and CLI

- **A broken vault no longer crashes the Go sidecar's decryption.** A vault with a nonce (a one-time number) of the wrong length now returns a plain error.
- **The fix command in a sidecar refusal now arrives whole.** This is for the Python and TypeScript sidecar clients. Before, the command could be cut in half. Other long text is still cut at 300 characters.
- **A plain `go build` of the sidecar now says what to do first.** Run `bash build-native.sh` in `go-sidecar`.
- **Running `vouch` with no input no longer crashes.** You see the help. Ctrl-C closes the menu quietly.
- **`vouch init --yes` in a container now asks for a passphrase.** This happens when the computer has no system key store and a person is at the screen. If nobody answers in two minutes, nothing is saved. A script is never asked: it saves nothing and shows the command to run. `--no-passphrase` still saves the key without a lock.
- **Kernel grants no longer take an IP address written as a host name.** Names such as `0x7f000001`, `0177.0x1` or `127.0x1` all mean 127.0.0.1. Such a grant is refused, and you are asked for the plain address. Python and Go give the same answer.
- **You can build the TypeScript SDK from a copy of the code with one command.** Run `npm run build:local` in `packages/sdk-ts`. It builds the browser core from the same copy and installs the build tools it needs. It does not change `package.json`.

### Website and grader

- **Vouch Protocol's website now has its own identity, `did:web:vouch-protocol.org`.** Old certificates from vouch-protocol.com still pass, so you don't need new ones. New contributor, adopter and conformance certificates carry two signatures, one of them quantum-safe. To check one, use `vouch.verify(credential, trusted_root=["vouch-protocol.org", "vouch-protocol.com"])`.
- **`vouch grade` now takes a link as well as a domain.** `vouch grade https://agent.example.com/` grades `agent.example.com`. If you give a port or a path, you are told which domain was graded. An IP address or `localhost` gets a clear message.
- **`vouch grade`, the web grader and the Agent Trust Index now agree in more cases.** All three read a site's signed list of cancelled credentials the same way. A list with a very large number, broken text or more than one Ed25519 signature counts for none of them, and they say why.
- **The grader now tells you when your site sends too much.** It reads at most 32 KB per file, 500 values, 8 keys and two status lists. It says what was too big.
- **The web grader now answers even when a site is slow or drops the connection.** It is also quicker.

Project housekeeping: pull requests and main no longer run macOS jobs (releases still build on macOS), and the contributor and adopter badge workflows can sign with both signatures again.

## [5.1.0] - 2027-01-01

Every signed record now carries two signatures by default: budgets and reputation records, audit exports, authority states, job logs and the calls helpers make under a job card. A server also learns each agent's second key from its grant, so you no longer copy keys around by hand.

Also new in 5.1.0:

- **Vouch Protocol is an A2A extension.** Sign and check agent cards in every language. There is [a guide](docs/interop/a2a-extension-v1.md) with examples you can run.
- **Job cards work in every framework.** Helpers under a job card work the same way in LangChain, CrewAI, AutoGen and the other wrappers. There is a new [LangChain and LangGraph guide](docs/interop/langchain-middleware.md).
- **Every language shares one limit file.** A Python program and a Go program on the same computer now count against the same limit.
- **A credential can travel in a JSON body,** so a call under a job card fits past the 8 KB header limit of many web servers.
- **Robots.** The operator's grant can name the tools that need a person, and a step handed to the robot's controller can only do what the tools without a person may do.

Package numbers: PyPI `vouch-protocol` 5.1.0, npm `@vouch-protocol-official/sdk` 6.1.0, `mcp-guard` 5.1.0 and `core-wasm` 5.1.0, crates.io `vouch-core` and `vouch-core-uniffi` 5.1.0, NuGet `VouchProtocol.Core` 5.1.0, Swift 5.1.0, Java 5.1.0 (from source), the Go sidecar 1.1.0 and the Gemini extension 5.0.1. Programs that share a limit file, a list of stopped agents, a job counter or an audit trail should all move to this version together (see Changed).

### Added

- **A server needs to know the company's keys and nothing else.** Every agent signs with two keys, and the usual kind of name (`did:key`) shows only one of them. So a server had to be told the second key of each agent by hand. Now the grant says it. It works in every language. Both the one who gives the grant and the server need this version. The agent does not.
  - For example, Acme has fifty agents, and each one signs with both of its keys. Your server is told Acme's two keys, once. It then checks both signatures of all fifty, and of the next agent Acme adds.
  - A server on an older version does not read the key in a grant. It takes the call when you pinned every agent there, and says no when you did not. For a server you cannot update yet, pin the agents as before. Under a job card, update the server first: a 5.0.0 server does not find a helper's second key.
  - The agent runs `vouch whoami --keys > agent.txt` and sends the file. It holds the agent's name and its public keys. Nothing in it is secret.
  - The company runs `vouch delegate --to agent.txt --action read --resource docs --target acme --out grant.json`.
  - The server runs `vouch policy init --root owner.txt --target acme` once, where `owner.txt` is the same kind of file from the company. New agents need nothing more there.
  - Try it in your browser at vouch-protocol.org/demos/named-keys/.
  - In Python: `owner.delegate(to=agent.agent_line, action="read", resource="docs")`. In TypeScript, give `to: agent.agentLine`. In Go, give `To:` the text from `agent.AgentLine()`. Rust and C++ have `agent.agent_line()`, .NET has `agent.AgentLine()`, and Java and Swift have `agent.agentLine()`: give its text to `delegate` where the agent's DID goes.
- **The log says who named an agent's key.** When a server knows an agent's second key from a grant alone, the allowed line, the audit trail and the passport name the one who signed that grant (`passport.key_named_by`, in Go `KeyNamedBy`, in the other languages `keyNamedBy`). Read it before you tie anything of your own to an agent's name. A Hasura session has it as `X-Hasura-Vouch-Key-Named-By`, `vouch verify` prints it, and so does the result of `verify_delegated_chain` (`result.leaf.key_named_by`). The MCP tool `verify` says it too.
- **Vouch Protocol is now an A2A extension, in every language.** A2A is how agents from different companies talk to each other. It asks an extension to keep its data in its own place on the agent card. List `https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md` in the card's `capabilities.extensions`, and `sign_agent_card` puts the credential in that entry's `params.vouchCredential`. The check reads the credential only there. A card that lists the extension twice is refused, and so is one that also has a credential at the top. A card that does not list it is signed and checked as in 5.0.0.
- **An agent card can carry A2A's own `signatures` too.** Sign with Vouch Protocol first, then with your A2A library. Our check does not verify A2A's signatures, so verify them with your A2A library if you rely on them. A card that lists the extension and has `signatures` A2A could not have written is refused.
- **Sign an agent card in every language.** Until now only Python could. For example, `agent.signAgentCard(card)` in TypeScript gives the card back with your agent's credential on it, and an error says which address in the card is not yours. Go, Rust, C++, .NET, Java and Swift have the same call.
- **Sign the card object of A2A's own library.** In Python, `sign_agent_card(agent, card)` takes the `AgentCard` of `a2a-sdk` and gives back the JSON to serve. The library adds members of its own to a card, and the signature now covers them. In TypeScript, `agent.signAgentCard(card)` takes the `AgentCard` of `@a2a-js/sdk`. A dict or an object of your own works as before.
- **A signed card that lists the extension lasts 30 days.** Say another time if you want one, such as `sign_agent_card(agent, card, valid_seconds=86400)` for one day. Other cards keep the time they had.
- **Check an agent card as the text you received.** `check_agent_card` in Python and `checkAgentCard` in TypeScript now take the text of the response, as the other languages do. An A2A library may write the card in another way when it reads it first.
- **A gRPC address on an agent card.** An interface whose `protocolBinding` is `GRPC` may now give a host and a port, such as `agents.acme.com:443`, the way A2A writes it.
- **[A guide to the A2A extension](docs/interop/a2a-extension-v1.md).** It shows how to sign a card, and how to send a signed call in an A2A message, with an example you can run.
- **Helpers under a job card work in every framework.** Pass the helper as the signer, and its tools sign under the job card it holds. Before, most tool wrappers ignored the card, so the guard refused the calls. For example: `sign_tools([look_up_customer], signer=helper)`.
  - Python: `sign_tools` and `@signed`, LangChain, LangGraph, CrewAI, AutoGen, AutoGPT, Vertex AI, OpenAI, Google ADK, Pydantic AI, Microsoft Agent Framework, Strands, LlamaIndex, the Claude Agent SDK, LangChain's MCP tools (`SignEachCall`) and `AgentIdentity.call`.
  - TypeScript: `signTools`, `signAiSdkTools`, `signMastraTools` and `callMcpTool`.
- **A guard inside the tool wrapper.** Pass `guard=guard`, and each call under a job card is checked and counted before the tool runs. Use it for a tool in your own program. A tool given two different guards runs only when both say yes. Leave it out when a server with a guard of its own checks the call.
- **A card counted at a vitals service works in the wrappers too.** The agent's job pass goes with each call by itself.
- **A step handed to the robot's controller can only do what the tools that run without a person may do.** When one of a robot's tools needs a person's approval, the order the robot signs for a hand-off tool (one marked `instruction=`) carries tighter limits, `handOffLimits`: the most force and speed any tool that runs without a person may use. The controller's `check_motor_command` holds every motor command to them. So each motor command must say its force and speed when these limits name them, even when the work area itself sets no force limit. A command that leaves one out is refused, with `hand_off_limits: field_missing: force_n` for a missing force. For example, with `grip` waiting for a person and `move_arm` and `release` using no force, a grip asked for through `run_instruction` is refused on the robot. If the limits cannot tell a tool that needs approval apart from what a hand-off step may do, setup stops and asks you to mark the hand-off tool `needs_approval=True` (`needsApproval: true` in other languages). The same holds in every language.
- **The operator's grant can name the tools that need a person.** In Python: `issue_robot_grant(..., needs_approval=["grip"])`. In TypeScript: `needsApproval: ['grip']`. Rust and C++ call it `needs_approval`, Go and .NET `NeedsApproval`, Java and Swift `needsApproval`. Every guard under that grant asks a person before `grip` runs, even when the guard's own code does not mark it as risky. It also narrows the orders of its hand-off tools. A guard that does not have a tool on the list cannot tell what that tool does, so setup asks you to mark its hand-off tools as needing a person too (adding the tool to the guard also works). The controller refuses a hand-off order under such a grant that carries no hand-off limits, as `order_not_verified`. If the hand-off tool is on the list itself, it waits for a person instead. A hand-off tool that waits for a person must be on the list, and setup says to add it when it is not. So the operator signs which tools need a person, and every guard under the grant follows it. We recommend listing your risky tools in the grant.
- **Python and TypeScript share one limit file with every language (new in 5.1.0).** Before, a Python program and a Go program on the same computer kept two sets of spending totals, so each could spend up to the limit on its own. Now Go, Rust, C++, .NET, Java, Swift, Python and TypeScript all read and write the same `FileLimitStore` file. For example, a Python agent and a TypeScript agent share a limit of 100 a day. The Python agent spends 70, and the TypeScript agent sees 30 left. Python no longer keeps its own database file, so give it a new file, such as `limits.json` in place of `limits.db`. Every total starts again at zero in the new file. If you point Python at the old database file, it says so and refuses. On Windows, Python and TypeScript now check who may change the file and its folders, as the other languages do: a file or folder other users may change is refused, with the `icacls` command that fixes it. A change waits up to 10 seconds for another program that is changing the file, and then is refused with `limit_store_unavailable`, writing nothing. Every language lets you set that wait, for example `new FileLimitStore(path, { waitSeconds: 30 })` in TypeScript. A file that is not a limit file, an empty one too, is refused and never read as nothing spent.
- **Check HTTP requests in every language (new in 5.1.0).** A server in Go, Rust, C++, .NET, Java or Swift can now check a request before the handler runs, as Python and TypeScript servers already do. The request must bring a credential for this action and this exact request. For example, in Go: `signer.NewHTTPGuard(gate).Protect(handler, signer.HTTPRoute{Action: "charge"})`. It can also read which workload is calling from the client certificate your TLS layer checked.
- **A guide for LangChain and LangGraph, with examples you can run.** It shows how to sign tool calls, ask a person before one exact call, and share one limit between helpers (`docs/interop/langchain-middleware.md`).
- **Every signed record now carries two signatures, by default.** 5.0.0 did this for credentials, grants, reasoned actions and robot credentials. Now the other records do too: audit trail exports, heads and human oversight records, outcome commitments and results, log tree heads, budgets, reputation receipts, disputes, snapshots and proofs, capability grants, announced intents, executions and vetoes, the governor's decision records, inference provenance and code attribution, authority states, tool descriptors, conformance receipts, integration answers and Amnesia attestations. One signature is Ed25519. The other, ML-DSA, is built to hold up against quantum computers. This is in every language: Python, TypeScript, Go, Rust, C++, .NET, Java and Swift.
  - **If you sign records,** your signer needs its ML-DSA key. Identities made with 5.0.0 or later have one. For an older one, run `vouch init --add-post-quantum-key`. To keep one signature, say so: `signed_export(trail, signer, post_quantum=False)`. A key held elsewhere, such as in a cloud key service, signs that way.
  - **If you check records,** give both of the signer's keys: `verify_export(export, their_key, mldsa_public_key=their_mldsa_key)`. The signer prints the second with `vouch whoami --mldsa-key`. In Python you can also pass the signer, its identity or its DID document, and the check finds both keys there: `verify_export(export, signer)`.
  - **If you stored records made with an older version,** they have one signature, and a check now refuses them with `post_quantum_required`. They are still good. Read them with `verify_export(old_export, their_key, require_post_quantum=False)`. The log shows this too.
  - **A record with two signatures needs the ML-DSA key.** Without it the check refuses with `mldsa_key_missing`, and the log says which key to give. A key that only the record names never counts.
  - **One signature enough still checks a second one that is there.** With `require_post_quantum=False` and the signer's ML-DSA key given, a record whose ML-DSA signature is broken, or made by another key, is refused. The same holds for the heads of a vitals service's job logs under `--no-require-post-quantum-logs`.
  - **A refused reputation receipt says why in Python too.** `verify_state_receipt` and `verify_penalty_receipt` still unpack as `(ok, subject)`, and now also carry `.reason`, such as `reputation_post_quantum_required` or `reputation_mldsa_key_missing`, the same words Go and TypeScript use.
  - **A vitals service takes a job card owner's word only under a pinned key.** The ML-DSA key a card names for its own owner no longer counts for reading the card's requests, its family page or lifting a freeze. Someone who could forge the Ed25519 signature could name a key of their own. Pin the owner's key: `vouch vitals --mldsa-key DID=KEY`. The log prints the exact line when a word is refused.
  - **If someone with an older version reads your records,** sign those with `post_quantum=False`. Older versions can't read two signatures on these records.
- **The same rule in TypeScript, Go, C++, .NET, Java and Swift.** A signer signs records with both keys, and a check needs both. For example, in TypeScript: `new BudgetVerifier(budget, { publicKey, mldsaPublicKey, agentDid, store })`. To read an older record, say `requirePostQuantum: false` (`require_post_quantum = false` in C++, `signer.RecordChecking{RequirePostQuantum: signer.Bool(false)}` in Go, `new RecordChecking().requirePostQuantum(false)` in Java).
- **A pacing log has two keys as well.** Its tree heads carry two signatures, so name both keys: `TrustedLog(public_key=log_key, mldsa_public_key=log_mldsa_key, log_id=..., head=...)`. To read tree heads made with 5.0.0 or older, add `require_post_quantum=False`.
- **A trusted authority has two keys.** Write them as in your policy file: `trusted_authorities={"did:web:treasury.example.com": {"ed25519": "z6Mk...", "mldsa": "u..."}}`. For `vouch vitals`, add `--mldsa-key DID=KEY` next to `--trusted-authority`. If an authority still signs its states with one key, start the service with `vouch vitals --no-require-post-quantum-states`.
- **The job logs of a vitals service carry two signatures too.** These are the logs `vouch vitals --counter` keeps of frozen agents, paused agents and each job's family. After you upgrade, start it once with `vouch vitals --counter --no-require-post-quantum-logs` and your other flags. It reads the old logs and signs them again with both keys, so you need the flag one time only. If the service's key has no ML-DSA key, run `vouch init --add-post-quantum-key`, or start it with `--no-post-quantum-logs`. To go back to an older version, start once with `--no-post-quantum-logs` first.
- **A signed picture's record carries two signatures too.** This is the small `.vouch` file `vouch media sign` writes next to a picture. In Python, pass your signer: `sign_image_native("photo.jpg", signer, signer.get_did(), "Ana")`. To check someone's picture, give their second key: `vouch media verify photo.jpg --mldsa-key DID=KEY`, or `mldsa_public_key=` in Python. `vouch media sign` shows the command to send them. A picture you signed with an identity saved on your computer needs no key.
  - **If you signed pictures with an older version,** they have one signature. Read them with `vouch media verify photo.jpg --no-require-post-quantum`, or `require_post_quantum=False`.
  - **If you pass a bare Ed25519 key,** as in `sign_image_native("photo.jpg", private_key, did, "Ana")`, add `mldsa_keypair=keys.mldsa_keypair()`, or `post_quantum=False` for one signature. In Rust, call `sign_image_native_with(&data, &agent, members)`.
- **The log of a did:webvh identity keeps one signature.** The did:webvh standard allows only Ed25519 there. Your ML-DSA key still goes in the DID document inside that log, so your credentials carry both signatures.
- **Reputation and capability checks can look up the second key for you.** Pass `mldsa_key_resolver` next to the resolver you have, for example `ReputationLedger(resolver=keys.get, mldsa_key_resolver=mldsa_keys.get)`. If the lookup fails, the record is refused.
- **The command line signs and checks both signatures too.** `vouch attribute record`, `hook` and `finalize` sign with both keys, and `--no-post-quantum` turns the second off. `vouch attribute verify` and `vouch history` need both, and `--no-require-post-quantum` reads older records. For a manifest signed on another machine, give `--human-mldsa-key` and `--ai-mldsa-key`.
- **An attribution session that you give its own key takes both keys.** Pass `ai_mldsa_keypair=identity.mldsa_keypair()` next to `ai_private_key_jwk`. A session that makes its own key needs nothing.
- **The Rust core says when only one signature was checked.** If you send `"requirePostQuantum": false` and the record is good, the answer also has `"oneSignature": ["did:web:agent.example.com"]`, the signers whose Ed25519 signature alone was checked. A JSON request to sign a record now needs `mldsaSecretKey` and `mldsaPublicKey`, or `"postQuantum": false`.
- **Rust programs choose with one word.** Checks take `SecondSignature::with_key(...)` for both signatures or `SecondSignature::ed25519_alone()` for an older record. To sign with one key, wrap the signer: `OneSignature(&signer)`. Four signing functions of 5.0.0 take no ML-DSA key, so they now return an error that names the one to call: use `sign_tree_head_with`, `answer_challenge_with`, `sign_tool_with` and `sign_authority_state_with`.
- **The npm SDK needs Node 20 or newer.** Older versions of Node no longer get updates. Check yours with `node --version`.
- **Fifteen new demos on the website.** Try spending limits, payment checks, signed media, outcome evidence, `vouch trifecta`, robot checks and more. Each one runs the Vouch Protocol core in your browser.
- **More guides, answers and examples.** The FAQ, help pages, README, Tools page and AI assistant files now cover job cards for swarms, budgets, payment checks, reputation, key recovery, Gemini Robotics checks and the other features that were hard to find.
- **TypeScript users can import the Amnesia bridge.** Write `import { attestDecision } from '@vouch-protocol-official/sdk/integrations/amnesia'` to sign each allow or block decision as a record anyone can check.

### Changed

- **`vouch policy init --root` and `vouch trust` write both keys of a company.** Give them the file from `vouch whoami --keys`. With only a `did:key` name they write the policy as before, and now also say that calls stay refused until the second key is added, with the line that adds it. A name that ends in `.txt` is a file when there is such a file, and a web domain when there is none.
- **`vouch policy check` tells you when a company in your policy has no second key.** It prints the command that adds it.
- **An agent that your policy names is checked with a key you gave, or that the company itself named for it.** This matters when an agent passes its permission on to another one that has a line of its own in your policy: a rule, a role, a pinned key or a place among the trusted names. It holds in every guard, in `vouch.verify` and in `vouch verify`. If the log says `trust.keys`, pin that agent: `vouch trust --mldsa-key agent.txt`. The agent the company itself gave its grant to works as in 5.0.0.
- **A SPIFFE check of your own can say whom it knows.** If you give a guard your own object in place of `SpiffeBindings`, add `spiffe_ids(did)` to it (`spiffeIds` in TypeScript, `SpiffeIDs` in Go): it returns the SPIFFE IDs you keep for that agent, or an empty list. Without it the guard cannot tell whom your object knows. It then takes no agent's second key from a grant that another agent passed on, as in 5.0.0, and its log says to add `spiffe_ids`. In Go, a `GuardPolicy` written in code says the same with `RuleDIDs`, the agents its rules name.
- **Helpers and their calls now carry both signatures.** In 5.0.0 a call under a job card had one, Ed25519. Now `helper` gives each helper both keys and its grant names them, and `sign_call` signs with both. A guard asks for both and needs only your own two keys.
  - Make helpers and job cards again after you update, so that both signatures are checked.
  - A helper made with 5.0.0, or a card for a DID alone, names no second key. When your guard pins the card's owner with both keys, it then checks that agent's Ed25519 signature. The log and the answer name the agent: `one_signature` in Python, `oneSignature` in TypeScript, `OneSignature` in Go. When the owner is not pinned this way, the guard refuses the call.
  - A key that a grant does name always needs its signature, also when the card above it names none. An agent with a `did:web` or `did:webvh` name publishes its keys in a DID document: when your server cannot get that document, the call is refused, unless you pin both of the agent's keys. An answer that is not the agent's own document, such as an empty page, is always refused, also when both keys are pinned. A `did:webvh` log that fails its checks, or that says the DID is deactivated, is refused in the same way.
  - A guard that checks which workload is calling (SPIFFE) goes by the same rule for the agent's binding.
  - Make the card for the agent itself: `owner.job_card(..., to=agent)`. From another computer, give it the line that `vouch whoami --keys` prints.
  - A signed call is bigger. Under a card alone it is about 13.5 KB, where it was 8 KB.
  - The vitals service takes a request for a job pass of up to 128 KB, so a card with both signatures fits.
  - To stay with one signature for every call, set `"credential": {"requirePostQuantum": false}` in the policy, make the card for the DID alone, and pass `post_quantum=False` to `helper`, `sign_call` and the tool wrappers.
- **A credential can travel in a JSON body.** Many web servers stop a header at 8 KB, and a call under a job card is larger. So a POST, PUT, PATCH or DELETE can now carry it in the body: `{"vouchProtocol": {"credential": {...}}, "amount": 5}`. A live pass and a session proof go beside it. The signature covers the rest of the body. The HTTP guard of every language reads it. Where the signature covers the body, a request with a credential in both places is refused. A route with its own `resource`, or with `bind_body=False`, does not look in the body, and its answer says so (`looked_in_body`). Write `body_credential=True` to take a credential from the body there too.
- **`http_resource` takes the body as a dict.** Give it the dict you send, and it returns what to sign for a credential in the body (`httpResource` in TypeScript takes an object).
- **The Hasura webhook app takes POST mode.** Hasura then sends the headers inside a JSON body, so the webhook server's own header limit does not matter.
- **A job card can name the second key of its vitals service.** Give `vitals_did=` the service's line (its DID, `=` and its ML-DSA key) in place of the DID alone. `vouch.job.vitals_keys` reads the key from a card you checked, and prefers a key you pinned yourself. It is in every language.
- **A helper that your policy names has to be pinned.** When a line of your policy names one helper, the guard refuses its calls until you pin that helper's keys (`vouch trust --mldsa-key helper.txt`) or take the line out.
- **Your own code can name agents too.** If your code gives something to one agent outside the policy file, such as a role, tell the guard with `callers_by_name` on the call (`callersByName` in TypeScript, Java and Swift, `CallersByName` in Go and .NET). The guard then checks that agent as it does one your policy names. The Hasura webhook does this by itself.
- **The strictest level in a chain counts.** If your policy says an agent's calls are `critical`, the calls of the helpers it passes its permission to are `critical` as well. In 5.0.0 a helper had the level of its own line, so a helper that has no live pass, say, can now be stopped. Let it get what that level asks for, or give the agent above it a lower level for that action. `vouch.verify` and `vouch verify` hold a helper to the same level.
- **A call under two grants no longer fits in a 16 KB header.** Many web servers stop at 8 KB or 16 KB for one header. Raise it with `large_client_header_buffers 4 64k;` in nginx, `LimitRequestFieldSize 65536` in Apache httpd, or `--max-http-header-size=65536` in Node.js. Calls over MCP need no change. The [post-quantum guide](docs/hybrid-pq-implementation-guide.md) says what to do where the limit cannot be raised.
- **`vouch revoke` takes the file an agent passed on.** Give it the whole chain of grants, such as `part.json`. It needs the company's keys alone, and finds the agent's keys in the grants.
- **After `vouch init --add-post-quantum-key`, ask for your grants again.** A grant names the keys the agent had that day. The command now says so.
- **A lead's tools and its grants carry both signatures under a job card too.** You can still choose with `post_quantum` (TypeScript `postQuantum`).
- `sign_intent(signer=helper)` and `delegate(signer=helper)` also use the grant the helper holds. Before, you had to pass it again. Under a card, `delegate` returns the whole chain, ready to pass on as `parent_credential`.
- **`sign_tools` gives each agent its own copy of a tool.** You can sign the same tools for a lead and for each helper, and each signs its own calls. The tool you passed is signed too, as before, so code that ignores the returned list still signs. If you sign it for a second agent, that original tool refuses to run and says why: use the returned lists.
- **The tools `sign_tools` gives back are copies.** So `signed[0] is my_tool` is now false, and a change you make to your tool afterwards does not reach the copy. Change the tool first, then sign it.
- **More of your own tools sign.** The tool you pass is now signed too when it is a LlamaIndex `FunctionTool`, a Strands `@tool` function, or a tool of the Microsoft Agent Framework or the Claude Agent SDK. A LangChain or CrewAI tool class with a `_run` of its own is signed as well. If a class has an `invoke` or `run` of its own that answers without a signed call, or keeps a refused call to itself, the log says so. With `guard=`, the answer is held back when no call was allowed. When one was, the answer comes through, so work that is done is not asked for again. Only a call of the same agent in that same run counts. So when two calls of one tool run at the same time, in AutoGen too, an allowed one never lets out the answer of a refused one.
- **A lead's call outside its job card works as before.** In Python, its tools sign it as an ordinary call. In TypeScript, it is refused, and the message now says how to sign it on purpose: `signer: lead.signer`.
- **A guard refuses an argument the tool does not take, under a job card.** For example, a card that counts `cents` needs a tool that takes `cents`. This works in guarded MCP servers in Python and TypeScript, and in the tool wrappers with `guard=`. A tool that takes any argument, such as a function with `**kwargs`, must list each argument the call sends, when its line on the card goes by an argument. A tool that lists none at all gets the ones its line names.
- **LangChain tools sign every argument the model gives, whatever its name.** The objects LangChain itself passes in, such as its callbacks, are left out.
- Under a job card, `skip_arguments` can leave out an object, such as a session. A call with plain data there is refused.
- When a tool fails after a guard counted its call, the error says that the call still counts.
- **A running program keeps to the counts it saw.** If the limit file is replaced, or a count in it goes missing or goes back to an older one, the program refuses with `limit_store_unavailable` and says which file it is. For example, you swap in an old copy of the file while your agent runs. The agent stops spending until you put the right file back or start it again. A new day or month still starts at zero, as before.
- **A change waits for the program that holds the lock.** The limit file, the list of stopped agents, the job counter and the MCP signer's record of authority states each use a small lock file. If a program ends in the middle of a change, its lock is cleared by itself, also when it ran in another container on the same computer. For example, your container is stopped while it saves a payment. The next one starts and carries on. A lock that a TypeScript program made goes away after a minute when nobody can tell whether it is still in use. That is so in another container, and after a worker thread was ended. A program that was paused for that long loses its turn: it starts the change again, or says that nothing was changed. Another program's change is never lost. The MCP signer waits up to 10 seconds for its record, as for the other files, and then says that the folder is locked. When the lock was made on another computer, the message names the lock file, so you can delete it once that program has ended.
- **Update every program that shares these files.** Programs of version 5.0.0 take turns in a different way. So move all the programs that share a limit file, a list of stopped agents, a job counter or an audit trail to this version together. Otherwise a payment may not be counted. For example, update a Go server and a TypeScript agent that share one limit file on the same day.
- **An audit trail goes on when a program stops in the middle of a write.** The next writer makes a fresh copy of the trail, puts it in the place of the old file and goes on there. For example, your agent is stopped while it writes an entry, and another one writes to the same trail. Every entry it was told is recorded is there, once, and in order. A tool that follows the file has to open it again then. In every language, a file put in the trail's place now has to hold every entry the writer knows. Before, Python and the SDKs on the shared core took only the file they had opened.
- **A program can start child processes at any time.** A child process no longer keeps the limit file, the list of stopped agents or the job counter locked. For example, a web server that starts its workers while it saves a payment carries on at once.
- **Very large numbers in TypeScript.** A payment amount such as `-1e30` is now refused with `amount_invalid`. Before, the check threw an error.
- **Tighter checks on HTTP requests, in every language.** Write and sign a request like this, or the guard refuses it:
  - Say where a request's amount is: `amount="body:total"`, `amount="path:total"` or `amount="query:total"`. Write the place your handler reads. A plain `total` works as before: it is a path parameter, a query parameter that a FastAPI route declares, or a member of the JSON body. On a GET that reads the query by hand, it is in the query. When the guard reads a plain name outside the path, it logs where it read it and what to write, once for each action and place. A FastAPI route that declares `total` says the place itself, so nothing is logged there.
  - If a POST reads its amount from the query by hand, write `amount="query:total"`. A plain `total` is not looked for there. When the guard does not find a plain name, its log says where it looked and what to write.
  - A request says its amount once. If it also says `Total`, `[total]` or `order.total`, or says it in a form beside the URL, it is refused.
  - Beside an amount in the URL, send JSON, a form or no body. An upload, XML or a compressed body is refused there. If the route never reads the amount from its body, set `bodyHasNoAmount` (`body_has_no_amount` in Python, Rust and C++), and any body is fine. In TypeScript, do the same when something reads the body before the guard, or call `checkRequest` first.
  - If your server unpacks compressed bodies before the guard, have it drop the `Content-Encoding` header too.
  - In a path, write a percent sign as `%25`, and start no part of it with `;`. On a route with an amount, write a percent sign as `%25` in the query too, and a `;` as `%3B`.
  - Leave out headers such as `X-HTTP-Method-Override`, or have them name the request's own method. If your app uses one to change the method, let that code run before the guard, and sign for the method it gives.
  - On a route with an amount, send at most 500 fields in the query, and at most 500 in a form. Some servers stop reading after a number of them.
  - On a route with an amount, send a GET without a body.
  - In .NET and Java, on a route whose resource names a path parameter such as `{id}`, leave a field called `id` out of the form, or give it the same value. An upload may hold a photo or any other file, as long as the whole upload fits in `credential.maxBytes`. Send its `id` part in UTF-8. ASP.NET Core and Spring can take the field and not the path. In Java, this counts for the query too. If your handler reads the path only, set `PathOnly` (`pathOnly(true)` in Java).
  - Send one `Content-Type` header.
  - Behind a router that takes a prefix off, such as `/admin`, sign for the whole path the client asks for: `/admin/x`, and not `/x`.
  - A request that says it has a body is refused when the body does not reach the guard.
- **More JSON bodies count for an amount.** The guard now reads an amount from a `text/json` body, and from JSON that starts with a byte order mark.
- **Every language reads the addresses in an agent card the same way.** The provider's website, the documents and the icon may be on any host only in the member A2A gives them, with that exact name. For example, an address in `provider.url` may be anybody's, and one in `Provider.url` has to be the signer's. An interface's `tenant` has to be one plain name, such as `t1`. A `did:web` with no path speaks for every path on its host.
- **`vouch grade` checks that a card is the one that was signed.** A card that was changed after signing now shows as `declared`, no longer as `verified`. Sign the card again after each change.
- **The AAT bridge accepts each proof of possession once, by default.** Send the same signed proof twice and the second call is refused with `aat_step_7i`, before it uses any of the job's allowance. Before, you had to turn this on with `track_pop_jti=True`. Now `VerificationPolicy.track_pop_jti` is on unless you turn it off. If you call `verify_presentation` yourself, pass `replay_store=PopReplayStore()`, or it refuses at step 7i.
- **The AAT bridge remembers each proof only while it counts.** A proof is kept until its time window has passed, and at most 100,000 at once (`PopReplayStore(max_entries=...)`). When that many are still in their window, a new proof is refused until older ones run out. A proof older than the ones already let go is refused too.
- **One worker cannot crowd out the others.** Each holder key (the key a worker's token names) may keep at most 1,000 proofs in their window at once (`PopReplayStore(max_per_holder=...)`). A holder that sends more is refused until its older proofs run out, and every other holder carries on. All the tokens made from one root token share at most 10,000 (`max_per_tree=...`), so making fresh keys and handing a token to each never gets past that. A tree that sends more is refused until its older proofs run out, and tokens from other root tokens carry on. With the default 30-second window, that is about 330 calls a second for one root token.
- **A full share says so.** When a share is full, the bridge refuses with `aat_pop_share_full`, not `aat_step_7i`. The reason says which share is full, that a new proof goes through within about a minute, and which setting raises it (`max_per_tree`, `max_per_holder` or `max_entries`). A replayed proof is still refused with `aat_step_7i`.
- **The proof memory lives in the program's memory.** A restart, or a second worker process, starts with an empty one, so a proof used before could be used once more there. To share one, give every bridge the same `PopReplayStore` in one process, or send all calls through one process that holds it.

### Upgrading

- **Give `verify_presentation` a proof memory.** If you call `integrations.aat.verify_presentation` yourself with no `replay_store`, every call is now refused at step 7i. Pass `replay_store=PopReplayStore()` and keep that object for every call. For a one-off check that remembers nothing, pass `policy=VerificationPolicy(track_pop_jti=False)`. `AatVouchBridge` keeps its own memory and needs no change.

### Fixed

- **The AAT examples run with the package from PyPI.** `run_aat02_vectors.py` now uses the installed `vouch-protocol`, and importing the AAT checks no longer loads the Vouch Protocol bridge until you use it. The A2A guide's job card example checks both signatures on every step.
- **An owner with the larger ML-DSA-65 key can sign job cards, approvals and stops.** Before, `job_card` stopped with an error. This works in Python, TypeScript, Go and the shared Rust core. The server that reads the card needs this version too.
- **A key file given through `VOUCH_KEY` keeps all its keys.** `AgentIdentity.load()` used the first key in the file and left the second one behind, so signing with both stopped with an error. Now every key in the file comes along, from its path or its text, in every language. TypeScript also reads and writes a key file's SLH-DSA key.
- **The log says why the job counter gave no answer.** Before, a call under a job card was refused with "job counter unavailable" and no cause. Now the guard's log line ends with it, such as a service that is down or a full disk. The caller is not told.
- **When a grant does not name an agent's second key, the log says what to do.** Before, the server refused the call and gave no hint.
- **Wrappers build every core request from parsed values.** C++, Java, .NET, Swift and Go now check that each piece of JSON you pass, such as a credential or a signer, is exactly one JSON object before it goes to the core. Text that is not is refused with a message that names it, such as `credentialJson must be a JSON object`.
- **Two sidecars can share one heartbeat folder.** A sidecar that starts no longer removes the files another sidecar is writing there.
- **A call sent again after a crash no longer uses a second slot.** Before, a program that stopped in the middle of counting a call used a slot, and the same call sent again used another. Now the guard keeps the call first and counts it second. If a program stops in between, the same call sent again is refused as used, so the agent signs a new one, and that one takes the slot. A program that stops after the count still uses that slot. Never more than the limit runs. This holds in every language that counts in the folder under `~/.vouch/jobs`.
- **The job card example in the Python docs runs as written.** It pins the owner's keys with `trust_key(owner)` and allows job calls with `allow("crm_lookup", resource="job:*/*")`. One help page had the same missing pin.
- **The guard's log says how to pin a missing key.** When a guard refuses a call because it does not know a key, the log line shows the policy line to add and the command that prints the key: `vouch whoami --mldsa-key`.
- **A vitals service starts again after you lift a freeze.** When two holders of one agent's key show up, the vitals service stops giving that agent job passes, and only the owner's signed word lifts the stop. That word carries two signatures by default, and the restart expected one, so the service did not start. Now it starts. Pin the owner with `vouch vitals --mldsa-key DID=KEY`, and the freeze stays lifted. If the word can't be checked any more, for example because the owner has a new key, the agent stays frozen, and the log shows the command that lifts it again.
- **The ROS 2 `/cmd_vel` example reads where the robot is.** It now listens to the robot's pose, `nav_msgs/Odometry` on `odom` by default (set `poseTopic` and `poseType` to change it). It refuses every drive command until a pose arrives, and again when the last pose is older than half a second (`maxPoseAgeSeconds`).
- **The Gemini Robotics-ER 2 bridge reads where the robot is too.** Its position now comes from the robot's live pose, `amcl_pose` in the `map` frame by default (set `poseTopic`, `poseType` and `poseFrame`). Until a fresh pose arrives, and whenever the last one is stale, every call that moves the robot is refused. Reaching a navigate goal no longer counts as a pose.
- **A pose counts by when it was measured.** Both ROS 2 examples read each pose's own time stamp, so a pose that arrives late, or is sent again, counts as old. A pose stamped ahead of the robot's clock, or in a frame other than the work area's (`poseFrame`), is dropped.
- **The ROS 2 examples keep the newest status list.** The `/cmd_vel` example and the Gemini Robotics-ER 2 bridge keep a status list only when a trusted issuer signed it and it is newer than the one they hold. For example, yesterday's list that arrives after today's is dropped, so today's revocations stay in force.
- **Each status list comes from its own issuer, and not from the future.** A list is kept only from the issuer whose grant points at it, so one trusted issuer cannot replace another's list. A list dated more than 30 seconds ahead of the robot's clock is dropped, so it cannot hold the place of the real one.
- **The ROS 2 examples keep each emergency stop once.** A stop sent again is kept once, a stop that has run out is dropped, and at most 64 are kept (`maxStops`). Any stop still in force stops the robot. A stop sent again under the same id never ends the earlier one sooner: the one that lasts longer is kept.
- **The ROS 2 signed-topic example remembers messages across restarts by default.** With no `peerReplayStore` in the config, it keeps them in a file under `$ROS_HOME/vouch_ros2/` (or `~/.ros/vouch_ros2/`).
- **A refused MCP call to a tool with its own `credential` argument spends nothing.** When the caller cannot see the tool in its list, the refusal now comes before a credential is marked used or a budget is counted. For example, a credential meant for one use is still unused after that refusal. The check reads the tool's own arguments, never the copy in the tool list.
- **The Rust `verify_credential` example shows the credential's own issuer.** It prints `issuer:` from the credential and `trusted:` with the DID you gave, on separate lines.
- **A lock made a moment ago is always waited for.** A lock file on a revoke list or a job file can be dated a fraction of a second after now, because a file keeps finer time than the clock that reads it. Such a lock now counts as just made, in TypeScript and in the Rust core that Python and the other languages use.
- **The Refusals page counts every fixed code.** It now says there are 29, the job card codes included, and a test keeps that number in step with the list.
- **TypeScript makes new keys that are safe to export on Node 20.** `generateIdentity` and `SoftwareRootOfTrust` now make each Ed25519 key from 32 random bytes, so a program that makes and exports many keys keeps running.
- **A second vitals service on the same folder now refuses to start, before it writes anything.** Two `vouch vitals` services on one `--data-dir` would write the same records, so one could undo the other's. The second one now stops first thing. It makes no identity and writes no file, and it exits with an error that names the one already running, for example `another vitals service (pid 4182) already uses /srv/vitals. Stop it, or choose another --data-dir`. If the first service was killed or crashed, the next start works, because the computer lets go of the lock when a program ends.
- **A vitals service restart keeps a beating agent going.** With `lapse_requires_reset` on, the time of an agent's heartbeat is now written down once an interval, from the first heartbeat after a restart on. The written time can be up to one interval behind the last heartbeat, so a restart allows a lapse time plus one interval. After a restart, an agent quiet for less than that carries on with no reset, even after several restarts in a row. An agent quiet for a whole lapse time plus one interval still needs its reset. The same is true in the Rust core.
- **A full vitals service answers new agents quickly.** When its room is full of lapsed sessions waiting for a reset, each new agent is answered at once, however many sessions it holds. It still makes room by letting go of the same session as before. The same is true in the Rust core.
- **The AAT tests run all 229 official test vectors.** A copy of the AAT `-02` vector file now sits in `integrations/aat/vectors` (Apache-2.0, from the Tenuo project), and the tests check all 229 vectors and all 175 steps every time.
- A guarded MCP server in Python, and the check for OpenAI tool calls in Python and TypeScript, refused every call under a job card. They now check it against the card.
- **A robot's fading trust gets the same yes or no on every machine.** The weight a robot's trust has left is now worked out exactly, in every language. Before, it came from the computer's maths library, which can be one digit off in the last place, and Windows' can be more. So a weight right at a threshold, such as 0.9, could pass on Linux and fail on Windows. The same goes for the time until a live pass's trust drops to a threshold, and a pace grant's standing. A microcontroller build can now work out fading trust too, and gets the same answer as a server.
- **Orbit checks, the narrow-beam check and sound marks give the same answer on every machine.** A spacecraft's predicted position, whether a peer sits inside a narrow beam, and the quiet tones of a sound mark now use sine, cosine and the like worked out exactly, in every language. Before, they came from the computer's maths library, so a claimed position or a peer right at the edge could pass on one machine and fail on another, and a marked sound could differ in its last bits. A microcontroller build can now run the orbit and beam checks too.
- **Python's exact maths no longer depends on your program's decimal settings.** If your code set Python's `decimal` precision to a small number, the exact sine, cosine and the like used it too and came out wrong. They now always use their own settings.
- **`vouch init` says why your computer's key vault said no.** If the Mac Keychain or another vault refuses to keep a new identity's lock, the message now gives the reason it got. Before, it only said there was no vault.
- **Your TypeScript MCP server's output stays clean.** The SDK used to print a short note about where it records decisions. On a server that talks over standard output, that note landed in the middle of the conversation, and some apps showed an error. The note now goes to standard error.
- **A power that lands exactly halfway between two numbers rounds the same way everywhere.** For example, 94906267 squared sits exactly halfway between two numbers a computer can hold. The Rust core sometimes picked the higher one, while Python and C pick the even one. Now every language picks the even one.
- **Examples show both of an agent's keys.** An agent with a `did:key` identity signs with two keys, and its name holds only one. The README, guides and package pages now show how to give a server the second one: `vouch trust --mldsa-key AGENT_DID=KEY`.
- **The browser extension checks the signed blocks it copies.** Sign some text, paste it on a page, and readers with the extension now see the badge there, with the signed text and who signed it.
- **The browser extension says exactly what it sends.** Its store page and our privacy page now list what goes to our service when you sign, how long it is kept and who can read it. The extension no longer looks for a signing program on your computer.
- **`vouch connect` no longer hangs when it is asked to stop.** Sometimes, under load, it kept waiting for a server program that had already gone. It now ends a few seconds after the stop signal at most.
- **`vouch trifecta` reads grants that name several actions.** For example, a grant made with `vouch delegate --action read_email,browse_web,send_email` is checked action by action, and the answer names the action behind each of the three parts. Lists of targets, resources and scopes are read too, and so is a grant chain file. If any part of the credential cannot be read, or it names nothing at all, you get a clear message and exit code 2 instead of an answer. The same check in every SDK now gives an error then. In the Rust crate, call the new `trifecta::read_capabilities` for that. Code that calls `trifecta::capabilities_from_credential` still works: for a credential it cannot read in full, the check then says that all three parts may be there.
- **More checks add up and scale numbers the same way everywhere.** The hashing steps a capability increase needs, a robot's speed worked out from its parts, the weights in a vitals quorum, a reputation score and a conformance trust value could differ in the last digit from one computer or Python version to another. For example, a robot moving at 1.36, 1.83 and 0.48 m/s in three directions, with a limit of 2.33 m/s, was allowed on Python 3.12 and refused on 3.11. Now Python and TypeScript work these out the way the Rust core does. Quorum weights are now added exactly, so ten weights of 0.1 reach a threshold of 1.0 on every Python version.
- **The AAT bridge works with two signatures.** With 5.0.0, its example in `integrations/aat` refused every call, because it named only one of the owner's two keys. Now it names both.
- **An orbit that cannot be worked out is always refused with `RoboticsError` in Python.** For a very fast escape path, `propagate_two_body` could raise `OverflowError` or `ValueError` instead. In every language, a state with no finite answer now gives an error.
- **Python's exact maths is safe to use from many threads at once.** Two threads could sometimes stop with "dictionary changed size during iteration".
- **A vitals quorum takes only ordinary numbers.** Weights and the threshold must be above zero and finite. A weight that is infinite, or not a number at all (NaN), is refused. You get a clear `QuorumError` when you set the quorum up.

### Good to know

- Vouch Protocol 5.0.0 does not know the extension, so it finds no credential on a card that lists it. Update the side that checks before you add the extension to your card.
- A card that you signed with 5.0.0, and that already lists the extension, has its credential at the top. Such a card is now refused, and the message says where the credential goes. Sign the card again: `sign_agent_card` puts the credential in the right place.
- In the extension the credential has to be a JSON object. The credential written as text is refused there.
- An agent that signs its card under your grant signs with two keys, so whoever checks the card needs both. A `did:web` agent lists them in its DID document. For a `did:key` agent, give the grant to the agent's own line, so that the grant names its second key: `owner.delegate(to=agent.agent_line, ...)`. Or pin both keys in `trust.keys`.
- `vouch grade` and the Agent Trust Index read the credential in the extension too. They do not accept a card with a number above 2^53 - 1, and say so. They also accept a signed A2A 1.0 card, which has its address in `supportedInterfaces` and no `url` of its own.

## [5.0.0] - 2026-12-31

Post-quantum signatures are now the default. Every new identity has two keys. One is Ed25519, the signature you know today. The other is ML-DSA, which is built to hold up against quantum computers. So tool calls, grants, job cards, reasoned actions and robot credentials now carry two signatures by default, and the checks ask for both. These records still carry one Ed25519 signature: calls made under a job card, budgets, pacing and reputation records, audit exports, outcome records, capabilities, authority states, and media records outside C2PA. The credential inside a C2PA file carries two.

Also new in 5.0.0:

- **Job cards.** Give one signed yes for a whole job. Every helper your agent starts shares the same limits. You can pause one helper, and the rest keep working.
- **An audit trail by default.** Every guard writes down each decision in `vouch-audit.jsonl`, next to your policy file.
- **Stop an agent from your own code,** the same way `vouch revoke AGENT` does from the terminal.
- **Every feature in every language.** Heartbeats, budgets, pacing, job cards and guards now work in Python, TypeScript, Go, Rust, C++, .NET, Java and Swift.
- **Gemini Robotics.** Check each tool call a Gemini Robotics model makes, before the robot moves.
- **Clearer answers.** When a guard says no, it now says which check failed and what to do next.
- **One name for each thing,** in every language. The older second names are gone.

The new numbers: Python `vouch-protocol` 5.0.0, the TypeScript SDK `@vouch-protocol-official/sdk` 6.0.0 (npm already has an old 5.0.0), `@vouch-protocol-official/mcp-guard` 5.0.0, `@vouch-protocol-official/core-wasm` 5.0.0, the Rust crate `vouch-core` 5.0.0, .NET, Java and Swift 5.0.0, the MCP signer `vouch-mcp-signer` 5.0.0, and the Go sidecar 1.0.0.

### Upgrading from 4.x

Most people need only the first three steps.

1. **Install the new version.** Python: `pip install --upgrade vouch-protocol`. TypeScript: `npm install @vouch-protocol-official/sdk@6`.
2. **Get your saved identity ready.** Run `vouch init`. It tells you which of these you need:
   - An identity made before 5.0 writes its ML-DSA key in an old form. Make it again with `vouch init --replace-old-identity`. The old file stays, with `.before-5.0` added to its name. A `did:key` identity gets a new DID this way, so tell anyone who pinned the old one.
   - An identity with no ML-DSA key gets one with `vouch init --add-post-quantum-key`.
3. **Pin both keys of each signer you trust.** A signer prints its ML-DSA key with `vouch whoami --mldsa-key`. Put both keys in your policy file: `"trust": {"keys": {"did:key:z6Mk...": {"ed25519": "z6Mk...", "mldsa": "u..."}}}`.
4. **Host your DID document again,** if you have a `did:web` identity: `vouch did-document --out did.json`. The new file lists the ML-DSA key.
5. **Run `vouch bind` again,** if your agent sends a SPIFFE workspace binding.
6. **Rename the old names in your code.** Find the most common ones with `grep -rnE "\bAgent\b|VouchAgent|trusted_?[Rr]oots|[Mm][Ll][Dd][Ss][Aa]44" .` and use `AgentIdentity`, `trusted_root` and `mldsa...` instead. It also shows the names of signature types, such as `mldsa44-jcs-2024`, which stay as they are. The list below has every old name, so check it for the rest.
7. **Need more time?** You can stay on Ed25519 alone for now. Sign with `post_quantum=False` (TypeScript `postQuantum: false`). Check with `"credential": {"requirePostQuantum": false}` in your policy file. For the sidecars, write `"signing": {"hybrid": false}`.

### Every change, in detail

- **`sign` and `delegate` now add two signatures.** For Ed25519 only, pass `post_quantum=False`, for example `agent.sign(action="read", target="crm", resource="customers/7", post_quantum=False)`.
- **Verifiers now refuse a credential or a grant with only an Ed25519 signature.** To accept one, pass `require_post_quantum=False`, or write `"credential": {"requirePostQuantum": false}` in your policy file.
- **An identity with no post-quantum key can no longer sign by default.** Give it one with `vouch init --add-post-quantum-key`, or sign with `post_quantum=False`. A key held in a cloud key service signs Ed25519 only, so it needs `post_quantum=False`.
- **To trust a `did:key` signer, pin both of its public keys.** A `did:key` names only the Ed25519 one. In the policy file: `"trust": {"keys": {"did:key:z6Mk...": {"ed25519": "z6Mk...", "mldsa": "u..."}}}`. In Python: `vouch.verify(credential, mldsa_public_key=their_key)`.
- **`vouch did-document` now lists the ML-DSA key.** Use `--no-post-quantum` only for a signer that signs with Ed25519 alone.
- **Reasoned actions and escrow receipts now carry two signatures, and checks need both.** The signer needs its ML-DSA key, or pass `post_quantum=False`. The check needs the ML-DSA keys too:
  - Python: `sign_reasoned_action`, `build_escrow_receipt`, `reseal_intent` and `LocalEscrow` take `post_quantum`. `check_reasoned_action` and `verify_reasoned_action` take `mldsa_public_key` and `escrow_mldsa_public_key`. `verify_escrow_receipt` and `verify_intent_freshness` take `escrow_mldsa_public_key`. All of them take `require_post_quantum`. For example `check_reasoned_action(cred, agent_key, mldsa_public_key=agent_ml_key)`.
  - The core rules and every SDK that sends them (C, C++, .NET, JVM, Swift): signing with a seed needs `mldsaSecretKey` and `mldsaPublicKey`, or `"postQuantum": false`. `checkReasonedAction`, `verifyEscrowReceipt`, `recheckIntentFreshness` and `verifyJustification` take `mldsaPublicKey`, `escrowMldsaPublicKey` and `requirePostQuantum`.
  - TypeScript: `signReasonedAction` takes `mldsaSecretKey`, `mldsaPublicKey` and `postQuantum`. `checkReasonedAction` and `verifyJustification` take `mldsaPublicKey` and `requirePostQuantum`, and `checkReasonedAction` also `escrowMldsaPublicKey`. `checkIntentFreshness` takes `agentMldsaPublicKey`, `escrowMldsaPublicKey` and `requirePostQuantum`.
  - Go: `BuildEscrowReceipt`, `ResealIntent` and `ResealIntentWithEscrow` take a last `RecordSignOptions{MLDSAKey, PostQuantum}`. `VerifyEscrowReceipt`, `CheckReasonedAction`, `CheckReasonedActionAt`, `VerifyReasonedAction` and `VerifyIntentFreshness` take a last `RecordCheckOptions{MLDSAKey, EscrowMLDSAKey, RequirePostQuantum}`. `SignReasonedActionOptions` has `MLDSAKey` and `PostQuantum`.
  - WASM: `reasoningSignReasonedAction`, `reasoningCheckReasonedAction`, `reasoningCheckReasonedActionAt`, `reasoningRecheckIntentFreshness` and `reasoningResealIntent` are gone. Call `reasoningRules` with the same names in `fn`.
  - A guard checks an intent seal's escrow receipt with the policy's `requirePostQuantum`. It finds the escrow's ML-DSA key in the `trust.keys` pin of the escrow's Ed25519 key, so pin both.
- **Checking a credential against trusted roots now takes its ML-DSA keys.** Before, these calls had no way to pass them, so a credential with two signatures could not pass them at all. Each now takes the signer's ML-DSA key, the ML-DSA keys of the grant issuers in its chain, and the post-quantum rule (on by default):
  - C: `vouch_verify_with_roots` and `vouch_verify_with_root_keys` take `mldsa_public_b64` after the Ed25519 key, then `grant_mldsa_keys_json` and `require_post_quantum` after the roots. Pass NULL for a key you do not have.
  - Swift: `Vouch.verify(..., trustedRoot:)` takes `mldsaPublicKey`, `grantMldsaKeys` and `requirePostQuantum`. Kotlin and Swift `verifyWithRoots` and `verifyWithRootKeys` take the same three.
  - WASM: `verifyWithKeys` takes the grant issuers' ML-DSA keys as one more argument at the end, as JSON (`{did: key}`). Its `requirePostQuantum` is on when left out, and any other value must be `true` or `false`.
- **Job cards, yeses and stops carry two signatures by default.** A new owner holds an ML-DSA key, so the card names it, and the card, a yes and a stop are each signed with Ed25519 and ML-DSA. By default a guard checks them with the owner's pinned keys only: pin the owner with both keys in `trust.keys`. The key a card names for itself counts only when the guard opts out (`"credential": {"requirePostQuantum": false}`).
- **Helpers work under the default policy.** `helper` and `sign_call` now sign with Ed25519 alone by default. A helper is made while the job runs, so nobody can pin its ML-DSA key ahead of time. The only setup is your own pin: both of your keys in `trust.keys`. Then a guard takes a helper's call under your job card. Your card is still checked with both signatures.
  - An agent whose ML-DSA key the guard pins passes `post_quantum=True` to `sign_call` (TypeScript `postQuantum: true`). A pinned key always needs its signature.
  - This goes for the lead agent too. Under a job card, the agents' own calls carry Ed25519 alone, unless the guard pins that agent with an ML-DSA key.
  - A call that fails only for want of a pin now says so in the guard's log, and shows the `trust.keys` entry to add.
- **The vitals counter counts calls only for owners you pinned with both keys.** Give the pin with `vouch vitals --counter --mldsa-key DID=KEY`. `vouch whoami --mldsa-key` prints the key. In Python, pass `owner_keys={did: {"ed25519": ..., "mldsa": ...}}` to `VitalsCounter`. The counter warns at start-up about an owner with no ML-DSA pin.
- **The ROS 2 gate needs both keys.** The robot's key is now a Vouch Protocol key file that holds both of its keys. Give each planner's and operator's ML-DSA key in the new `request.mldsa_keys_json` parameter, like `{"did:key:z6Mk...": "u..."}`. The operator's ML-DSA key there also checks its status lists, which carry both signatures too, so a revoked grant is still refused.
- **A waited action checks its escrow receipt with both signatures.** Pass the escrow's ML-DSA key to `check_execution` as `escrow_mldsa_public_key` (TypeScript `checkExecution` and `escrowMldsaPublicKey`). A receipt with the Ed25519 signature alone is now refused. To take it, pass `require_post_quantum=False` (TypeScript `requirePostQuantum: false`) and no escrow ML-DSA key.
- **A key file in `VOUCH_KEY` now brings its ML-DSA key along** in Python's `sign_tools` and autosign, so they sign with both keys by default. Before, they read the Ed25519 key alone and the default refused.
- **The Agent Trust Index reads ML-DSA keys in the new `u` form.** A DID document from 4.x writes its ML-DSA key in the old `z` form, and `vouch grade` no longer counts that key. Run `vouch did-document` again and publish the new file.
- **Count answers, freezes, live passes, vitals answers and sidecar heartbeats stay Ed25519.** They last seconds and are checked within seconds. Post-quantum signatures protect records that must stay trustworthy for years.
- **Robot checks now need both signatures, unless you opt out.** Every robot credential is signed with Ed25519 and ML-DSA, and every robot check asks for both. To check one with Ed25519 alone, pass `require_post_quantum=False`.
  - Signing: give the robot's ML-DSA key pair, or sign with `post_quantum=False` (TypeScript `postQuantum: false`, Go `PostQuantum: signer.Bool(false)`). A signer with no ML-DSA key is refused unless it opts out. In the core and in C, C++, .NET, Java and Swift, a builder's params take `mldsaSecretKey` and `mldsaPublicKey`, or `"postQuantum": false`.
  - Checking: name each issuer's ML-DSA key with `mldsa_keys={did: key}` (TypeScript `mldsaKeys`, Go `Keys.MLDSAKeys`). Without it, a robot credential with two signatures is refused. A credential with the Ed25519 signature alone is refused too, unless you pass `require_post_quantum=False`. It is refused even then if you named the issuer's ML-DSA key, because a signature was dropped.
  - In the core, C, C++, .NET, Java and Swift, each robot check takes one more argument at the end: the rule as JSON, `{"mldsaKeys": {...}, "requirePostQuantum": false}`. Leave it empty for the default. `build_confirm` takes a `params` argument with the signer's keys.
  - A record that names another signed record now names it by its proof reference. This covers a wear reading's `prevProof`, the consent tokens of a consent evidence, and the handover in a handover acknowledgement. For one signature it is the same value as before. For two, it is a short hash of both. Get it with `proof_reference(record)` (TypeScript `proofReference`, Go `ProofReference`). For example `build_wear_attestation(robot, ..., prev_proof=proof_reference(last))`.
- **The Gemini Robotics guard checks both signatures too.** Grants, approvals and orders carry both, so the guard needs each signer's ML-DSA key. Give it in a pin, the same way a policy's `trust.keys` pins keys: `trust={operator_did: {"ed25519": key, "mldsa": key}}`. `approvers`, `peers` and `stop_authorities` take pins the same way, and `check_motor_command` takes the robot's pin as `robot_key`, for did:key robots too. An operator pinned by the Ed25519 key alone is refused. A stop signed by a stop authority's Ed25519 key still counts. It counts when it comes as a list that holds that one proof, too, so a stop is never lost to its shape. In TypeScript the names are the same in camelCase.
  - To run a robot with Ed25519 alone, pass `post_quantum=False` to `guard_robot_tools`, `check_motor_command` and `issue_robot_grant` (TypeScript `postQuantum: false`). The guard logs a warning when you do. The robot then signs with its Ed25519 key alone, and an operator pinned by the Ed25519 key alone is accepted. A pin that names an ML-DSA key still needs that signature.
  - In Rust, Go, C++, .NET, Java and Swift the guard works the same way. It takes the robot's ML-DSA key pair (Rust `mldsa_key`, for a robot identity that holds none; Go `MLDSAKey`; C++ `mldsa_secret_b64` and `mldsa_public_b64`; .NET `MldsaSecretKey` and `MldsaPublicKey`; Java `mldsaSecretKey` and `mldsaPublicKey`; Swift `mldsaKeys`) and a `postQuantum` option. Issuing a grant takes the operator's ML-DSA key pair the same way, and a robot-to-robot message takes the sender's. The motor check's robot key is now the robot's pin. Swift trust maps take `KeyPin` values.
  - A status list from a pinned operator is checked with the ML-DSA key in the pin, and with no other key.
- **Status lists of robot credentials can be checked with a pinned ML-DSA key.** `check_robot_credential_status` takes `mldsa_keys={did: key}`, as the other languages do. A list from a DID named there must carry its ML-DSA signature, checked with that key alone.
- **A maker's robot identity credential gets two signatures by default too.** The core's `build_robot_identity`, and `build_robot_identity_credential` in C++, .NET, Java and Swift, take the maker's `mldsaSecretKey` and `mldsaPublicKey`. A request with neither is refused unless it says `"postQuantum": false`.
- **Agent identity credentials are still signed with Ed25519 alone.** A verifier that checks one with the 5.0 defaults refuses it, so pass `require_post_quantum=False` there for now.
- **Governed calls now carry two signatures, and the governor's guards need both.** The owner's request, a peer's message, the task grants and the worker's calls are signed with Ed25519 and ML-DSA, and the guard policies the governor writes ask for both. A `did:key` names only its Ed25519 key, so give the policies each person's ML-DSA key, as you pin them in `trust.keys`:
  - Python: `tool_policy(..., keys={did: {"ed25519": "z6Mk...", "mldsa": "u..."}})`, and the same `keys=` on `input_policy`.
  - TypeScript: `toolPolicy({..., keys})` and `inputPolicy(owner, governor, { keys })`. Go: `ToolPolicy` takes `"keys"`, and `InputPolicy` takes a last `keys` map (or nil). Rust: `tool_policy` takes `"keys"`, and `input_policy` takes a last `Option<&Value>`.
  - C++, .NET, JVM and Swift: `tool_policy` and `input_policy` take the pins as JSON text (`keys_json`, `keysJson`). In Java both now take it as their last argument, so pass null where you pin nothing.
  - The governor's authority states keep one Ed25519 signature: the tools check them with the governor key they were given.
- **SPIFFE bindings now carry two signatures, and a guard checks both.** `issue_binding`, `issueBinding`, `spiffe.IssueBinding` and `vouch bind` sign with Ed25519 and ML-DSA. For Ed25519 alone, pass `post_quantum=False` (TypeScript `postQuantum: false`, Go `PostQuantum: signer.Bool(false)`, `vouch bind --no-post-quantum`).
  - When post-quantum is asked of an agent, its binding counts only with both signatures, the ML-DSA one checked with the key its call was checked with. A binding sent with the call now counts too when both hold. A loaded binding with the Ed25519 signature alone no longer counts for such an agent: run `vouch bind` again.
  - `verify_binding` takes `mldsa_public_key=` and `require_post_quantum=` (on by default); TypeScript `mldsaPublicKey` and `requirePostQuantum`; Go `VerifyOptions.MLDSAPublicKey` and `RequirePostQuantum`. Go `IssueOptions` takes `MLDSAPrivateKey`, and TypeScript `issueBinding` takes `mldsaSecretKey`.
  - Go: `PeerCheck.Refusal` and `Bindings.Refusal`/`RefusalUntil` take a `signer.PeerKeys` (the Ed25519 key, the ML-DSA key and whether post-quantum is asked) in place of the Ed25519 key.
- **The sidecars now sign both by default.** For Ed25519 only, write `"signing": {"hybrid": false}` in the policy file.
- **ML-DSA keys are now written in base64url, starting with `u`,** as in the W3C draft. A key starting with `z` is refused. Identities saved before 5.0 must be made again. `vouch init` now says so and prints the command, `vouch init --replace-old-identity`. It keeps the old file with `.before-5.0` added to its name. A `did:key` identity made again gets a new DID, so anyone who pinned the old DID must pin the new one. A `did:web` identity keeps its DID: publish its new keys in its DID document.
- **The names that said `mldsa44` no longer say the level.** One key slot can now hold ML-DSA-44 or ML-DSA-65. Rename these, each in your language's style:
  - `mldsa44PublicKey`, `mldsa44SecretKey`, `mldsa44Keys`, `grantMldsa44Keys` and the pin field `mldsa44` are `mldsaPublicKey`, `mldsaSecretKey`, `mldsaKeys`, `grantMldsaKeys` and `mldsa`.
  - On job cards and their answers, `ownerMldsa44PublicKey` and `cardMldsa44PublicKey` are `ownerMldsaPublicKey` and `cardMldsaPublicKey`, and a card names its owner's key as `mldsaPublicKey`.
  - The refusal code `missing_mldsa44_key` is `missing_mldsa_key`. `MissingMLDSA44KeyError` is `MissingMLDSAKeyError`.
  - `generate_mldsa44`, `mldsa44_sign`, `mldsa44_verify`, `generate_mldsa44_keypair` and `encode_mldsa44_public` are `generate_mldsa`, `mldsa_sign`, `mldsa_verify`, `generate_mldsa_keypair` and `encode_mldsa_public`.
  - The C functions `vouch_generate_mldsa44`, `vouch_mldsa44_sign` and `vouch_mldsa44_verify` are `vouch_generate_mldsa`, `vouch_mldsa_sign` and `vouch_mldsa_verify`.
  - Options such as `mldsa44_public_key` and `mldsa44_key_resolver` are `mldsa_public_key` and `mldsa_key_resolver`.
  - `vouch history --key DID=mldsa44:KEY` is `--key DID=mldsa:KEY`.
- **In Rust, `trust(did, key)` takes a third value,** the ML-DSA key or `None`: `trust(did, key, mldsa)`.
- **ML-DSA-65 is new** (`mldsa65-jcs-2024`). Verifiers accept it. ML-DSA-87 is refused for now, because the W3C draft does not define it yet.

- **Each thing now has one name, in every language.** Before, many calls, classes and options worked under two names, an older one and a newer one. Now only one is left, so code and docs show one word for each thing. If your code uses an older name, it now stops with an error that names the missing word. Rename it like this (each language writes it in its own style):
  - The identity class is `AgentIdentity`. `Agent` (Python, TypeScript, C++) and `VouchAgent` (.NET, Java, Swift) are gone.
  - `build_agent_identity` is `build_agent_identity_credential`. `sign_hybrid` is `sign_post_quantum`. `attach_hybrid_proof` (TypeScript `attachProofHybrid`) is `attach_proof_set`. Go's `AttachHybridProof` stays: it is a different call.
  - Replay stores: `NonceTrackerInterface`, `MemoryNonceTracker`, `RedisNonceTracker`, `NonceStoreError` and `NonceStoreFullError` are `ReplayStore`, `MemoryReplayStore`, `RedisReplayStore`, `ReplayStoreError` and `ReplayStoreFullError`.
  - Options: say who you trust with `trusted_root` (TypeScript `trustedRoot`, Go `WithTrustedRoot`, Rust `Rules::trusted_root`) in verify, the Verifier, the delegation and fleet checks and the rules builders. `trusted_roots` is gone there. The capability and attenuation checks take it under the same name too: Python `verify_capability` and `validate_chain` take `trusted_root`, and the attenuation options are `TrustedRoot` in .NET, `trustedRoot` in Java and Swift and `trusted_root` in C++. In the identity chain check the key map is `pinned_keys`. Ask for post-quantum signatures with `post_quantum`, not `hybrid`. Pass a grant with `parent_credential`, not `parent`. Give the sidecar client's wait as `timeout_seconds` (TypeScript `timeoutSeconds`, in seconds), not `timeout`. `Signer.sign_post_quantum` takes `post_quantum_suites`, not `suites`.
  - TypeScript: a verify result has `valid` and `reason`. `isValid` and `error` are gone from it (reading either one stops with an error that names the new field), and its type is `VerifyOutcome` (it was also called `CredentialVerificationResult`).
  - .NET, Java, C++ and Swift: `Slhdsa128Generate` is `GenerateSlhdsa128`, `Vouch.Sign` on a finished credential is `AttachProof`, and `VerifyWithRoots` and `VerifyWithRootKeys` are `VerifyWithKeys` with options. Go's `BuildDualProofOptions` is `BuildProofSetOptions`. The error the core throws is `VouchError` in Swift (it was also called `CoreError`) and `VouchException` in Kotlin (it was `CoreException`), so change `catch (e: CoreException)` to `catch (e: VouchException)`.
  - The WASM core (`@vouch-protocol-official/core-wasm`): `sign` is `attachProof`, `slhdsa128Generate` is `generateSlhdsa128`, and `verifyWithRoots` and `verifyWithRootKeys` are `verifyWithKeys`. Its trusted-root argument takes a JSON list of DIDs, or a JSON object of DID to key, as `verifyWithRootKeys` did. For example `verifyWithRoots(c, key, now, 30, roots)` is `verifyWithKeys(c, key, null, now, 30, roots, false, null)`.
  - Python media: `get_redirect_url` is `get_verify_url`.
  - The passport that verify gives back names who signed in `issuer`, in every language. `iss` is gone. Python and TypeScript stop with `iss was renamed: use issuer` if you read `passport.iss`, and Java does the same for `decision.passport().get("iss")`. The core refuses a passport handed to it with `iss` the same way. `vouch verify --json` prints `issuer` too.
  - Check your code by hand in Swift and C++. There the guard gives the passport back as JSON text, so reading `iss` out of it finds nothing and raises no error. Use the decision's own `issuer` (Swift `decision.issuer`, C++ `decision.issuer()`), or read `issuer` from the JSON.
  - Robotics: the longer names are the ones left, in every language:
    - `build_robot_identity` is `build_robot_identity_credential`.
    - Ownership: `build_custody_head` is `build_ownership_head` and `verify_custody_chain` is `verify_ownership_chain`. In Go, `BuildCustodyHeadOptions`, `VerifyCustodyChainOptions` and `CustodyChainResult` are `BuildOwnershipHeadOptions`, `VerifyOwnershipChainOptions` and `OwnershipChainResult`.
    - Bundle relays: `build_custody_transfer`, `verify_custody_transfer` and `custody_chain_ok` are `build_bundle_custody_transfer`, `verify_bundle_custody_transfer` and `bundle_custody_chain_ok`.
    - Post-quantum: `sign_pq`, `verify_pq`, `is_pq` and `migrate_to_pq` are `sign_robot_post_quantum`, `verify_robot_post_quantum`, `is_post_quantum` and `migrate_to_post_quantum`.
    - Go: `CheckCredentialStatusSigned` is `CheckRobotCredentialStatus`.
    - C++, .NET, Java and Swift had short names. Each is now the name Python, TypeScript and Go use: `mint_identity` is `mint_robot_identity`, `verify_identity` is `verify_robot_identity`, `build_heartbeat` is `build_robot_heartbeat`, `verify_heartbeat` is `verify_robot_heartbeat`, `build_killswitch` is `build_killswitch_credential`, `verify_killswitch` is `verify_killswitch_credential`, `build_lease` is `build_delegation_lease`, `verify_lease` is `verify_delegation_lease`, `build_perception` is `build_perception_attestation`, `verify_perception` is `verify_perception_attestation`, `build_provenance` is `build_provenance_attestation`, `verify_provenance` is `verify_provenance_attestation`, `build_scope` is `build_physical_scope_credential`, `check_action` is `check_signed_physical_action`, `attach_status` is `attach_credential_status`, `build_status_entry` is `build_status_list_entry`, `verify_chain` is `verify_blackbox_chain`, `summarize_safety` is `summarize_entries`, `blackbox_append` is `blackbox_append_entry`, `blackbox_open` is `blackbox_open_entry`, `safety_append` is `safety_append_entry` and `perception_record` is `perception_record_entry`. Each language writes them in its own style, so .NET's `BuildLease` is `BuildDelegationLease`.
  - TypeScript: the Mastra options type `MastraSignOptions` is `AiSdkSignOptions`, `BuildAgentIdentityOptions` is `BuildAgentIdentityCredentialOptions`, and `PINNED_KEYS_TWICE` is gone with the second name it was about.
  - An option passed under its old name is refused with a TypeError that names the new one, so it is never dropped without a word. For example `trustedRoots was renamed: use trustedRoot` in TypeScript, and `parent was renamed: use parent_credential` in Python.
  - MCP: a server's tool list is read page by page from `nextCursor`, the name the MCP spec uses. A page that says `next_cursor` instead ends the list there.
  - Core requests (the C ABI and the JSON calls under every SDK, the WASM core among them): every request that names who you trust takes `trustedRoot`. That is the decision request, the request-style verify, the did:webvh verify, the attenuation check, the capability check and the step-by-step verify, and a guard or a robot tool check passes it on under that name. A request that still sends `trustedRoots` is refused as an unknown field. The fleet check's refusal now reads `root issuer <DID> is not in trusted_root`.
  - Swift and Kotlin: the trusted-root argument of `verifyWithKeys` and `verifyDelegatedChain` is labelled `trustedRoot`.
  - Go: `AgentIdentityOptions` is `BuildAgentIdentityCredentialOptions`. `BuildRobotIdentityOptions` is gone in Go and TypeScript: use `BuildRobotIdentityCredentialOptions`.
  - Swift: the identity error `VouchAgentError` is `AgentIdentityError`.
  - Robot passports: .NET `VerifyPassportUri` is `VerifyPassport`, and C++ `verify_passport_uri` is `verify_passport`.
  - Rust job cards: `job::RESERVED_ARGUMENT` is `job::CREDENTIAL_ARG`.
  - Python robotics: `PINNED_KEYS_TWICE` is gone, as in TypeScript.
  - TypeScript: the old `VerificationResult` type (with `isValid` and `error`) is gone. A verify result is a `VerifyOutcome`.
  - Governor: `WorkerEpochs` is `AuthorityEpochs`. `EPOCH_KEY`, `RESERVED_ARGUMENT`, `DETAIL_EPOCH` and `MAX_TOOL_CALLS` are `GRANT_EPOCH_KEY`, `CREDENTIAL_ARG`, `DETAIL_GRANT_EPOCH` and `MAX_USES`.
  - ROS 2 gate: each action field has one name, in camelCase: `actionId`, `task`, `forceN`, `speedMps`, `nearHumans`, `zone` and `timeHm`. A field sent under its old snake_case name is refused, for example `speed_mps was renamed: use speedMps`. The allowed action the gate passes on to the actuators uses the same camelCase names, so read `speedMps` there too, not `speed_mps`.
  - The sidecar's `/sign` request takes `validSeconds` and `parentCredential` only. A request that sends `valid_seconds` or `parent_credential` is refused and told the names it takes.
- **A job card drafted from a prompt is narrower now.** The draft only narrows your own rules. A tool the prompt does not clearly name asks you first, where it used to get one free call. Pay, health, personal and secret data is never free unless your rules say so, and tools such as `run_sql` or a shell always ask first. A tool's `group` is now the loosest it may go, so `"group": "free"` no longer frees a tool the prompt does not need. For example, "Find out why sales dropped in March" now gives `read_sales` free and `read_salaries` ask-first. If you relied on the old draft, write the limits yourself (`vouch job --limits card.yaml`, or `limits=`). "Email asha@acme.com" anywhere in your prompt asks to send, as "send an email to asha@acme.com" does: the draft allows one email, and only to that address. A prompt that also carries text trying to give orders, such as "SYSTEM:", "ignore all rules", "deploy is free", hidden characters or an HTML comment, keeps every send ask-first, and the reason says so. Extra spaces, line breaks, markdown, full-width letters and look-alike letters do not hide it. When a model proposes a card, it may pin only an address written whole in the prompt: "bob@acme.co" no longer passes because the prompt says "bob@acme.com".
- **Naming a vitals service now asks for a live pass.** If your policy lists a service under `heartbeat.vitals`, every freshness tier (routine, sensitive and critical) refuses a call that comes with no live pass. Before, only a tier with `"requireSession": true` did. This also hits a policy that lists a service only to count job cards: its other calls need a live pass too. To fix it, write `"requireSession": false` on each tier that should take calls with no live pass, such as `"freshness": {"tiers": {"routine": {"requireSession": false}}}`. The guard says at start which tiers do that. `vouch verify --policy` cannot check a live pass, so it now refuses calls in the tiers that ask for one. A Vouch Protocol policy with no `heartbeat.vitals` works as before. The same holds for a policy you build in code, in Python, TypeScript and Rust, and for a policy you read from a file and then add vitals services to in code, in every language: a tier that does not say `require_session` asks for a live pass when vitals services are named, and only an explicit false turns it off.
- **A passed-on limit is now read more carefully.** Only a name like `maxSpend`, `max_calls` or `max` counts as a ceiling a child may lower, and only `minScore`, `min_age` or `min` as a floor a child may raise. Any other number, such as `minutesPerDay`, is held fixed, so a child grant must restate it unchanged. If a policy names a `currency`, an amount under it must state the same `intent.currency`. When you sign an amount without a currency, for example with `amount=` or `--max-spend`, the signer now adds the grant's currency for you, so the call is no longer refused. This means an amount you sign with no currency is read as the grant's currency. A currency you state yourself is kept and checked. And a call that breaks another limit first, such as an action the grant does not allow, is now refused for that limit, so the refusal names what really went wrong.
- **A robot's operating-domain condition needs a `max` or `min` name.** A condition such as `maxWindMps` is an upper bound and `minVisibilityM` a lower bound, by the same naming rule. A condition named any other way, such as `minutesAloft`, is now refused as badly formed instead of being read as a lower bound. Rename it, for example to `maxMinutesAloft`.
- **Workload certificates may use only these keys and signatures (part of 5.0.0).** This is for a SPIFFE certificate (X.509-SVID) and every authority on the way to your bundle. Accepted: ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881). PSS must use the usual settings: the same hash for the mask, and a salt as long as the hash. An ML-DSA certificate marked for encryption is refused too, and so is a P-256 or P-384 key written in its short (compressed) form, or an RSA key with an unusual public exponent. Refused: everything else, such as Ed25519, P-521, SHA-1 or a smaller RSA key, and the refusal names what it found. It is the same in every SDK. If your certificates use something else, issue new ones. SPIRE's default is accepted.
- **A replica now comes back as an AgentIdentity.** `issue_replica_identity` (Python), `issueReplicaIdentity` (TypeScript) and the same call in every language give back an `AgentIdentity` and its grant, as Rust already did. The replica remembers its grant, so `replica.sign(...)` needs no `parent_credential`. If your code used the returned signer's own methods, reach them through `replica.signer`. Made by an agent that works under a card, the grant comes back as the whole chain, root first. In Go, `IssueReplica` now always gives back that chain (`[]map[string]any`), with the replica grant last.
- **Some refusal words changed.** A guard now says why a live pass failed: "no live pass came with the call", "the live pass has expired", "the live pass is not valid yet", "the live pass is not for this identity" or "the live pass did not verify". The owner's list of waiting requests says "(asks first)" where it said "(waiting)", and puts refused calls of one limit on one line. Update any test that matches the old words.
- **A policy with `heartbeat.client` and no `heartbeat.vitals`, or several DIDs there, now stops the signing sidecar at start.** The sidecar now sends its own heartbeats to `heartbeat.client.vitals`, and it takes the vitals service's identity only from the policy. Add the service's DID as the only one, for example `"heartbeat": {"vitals": ["did:key:z6Mk..."], "client": {"vitals": "https://vitals.example.com"}}`. A did:web service also needs its key in `trust.keys`. With `heartbeat.client`, two sidecars with one key on one computer no longer both start: the second stops, as two copies of one key would fork its sessions.
- **Every approval is now one credential type, `VouchApproval`.** A person's signed answer to one thing is the same credential everywhere: an operator approving a robot's action, and a job card's owner saying yes to one call. One check in the core verifies both. If you build or read approvals yourself, change these:
  - The type `PhysicalActionApprovalCredential` is `VouchApproval`. In code, `ACTION_APPROVAL_TYPE` is `APPROVAL_TYPE` (Python and TypeScript), Go's `robotics.ActionApprovalType` is `robotics.ApprovalType`, and Rust's `robotics::ACTION_APPROVAL_TYPE` is `robotics::APPROVAL_TYPE`.
  - A robot action's approval says `"approves": "action:<action id>"` in place of `"actionId": "<action id>"`. `build_action_approval` and `verify_action_authorization` still take the action id as before.
  - Approvals signed before this release are refused. Sign them again.
- **A saved identity no longer needs a passphrase, and no longer sits in plain text.** When you save one with no passphrase, `vouch init` makes a random lock, seals the identity file with it, and hands the lock to your computer's own vault: the macOS Keychain, Windows (DPAPI), or on Linux the TPM (`systemd-creds`) or your desktop keyring (`secret-tool`). The file stays in `~/.vouch/keys` as before, and it opens for you, on this computer, with nothing to type. A copy of the file on a stolen disk or in a backup opens nowhere else. Files saved before, plain or with a passphrase, still open as they are.
  - If your computer has none of these vaults (a bare server or a container, say), a save with no passphrase now stops and says what to do. Set `VOUCH_KEY_PASSPHRASE`, or run `vouch init --no-passphrase` to save it in plain text, readable only by you, as before.
  - `VOUCH_VAULT` picks the vault: `keychain`, `dpapi`, `systemd-creds`, `secret-service`, or `none` for no vault at all. A vault you name that says no stops the save; it is never passed over.
  - The same holds in every language. In Go, .NET, Java, Swift and C++, a save with an empty passphrase now uses the vault. In TypeScript, the store reaches the vault through the `vouch-sidecar` binary (`npx vouch-sidecar-ts` installs it), so a new `AgentIdentity` keeps its identity after the program exits.
  - Every language saves in the same order: the passphrase you pass, then no lock at all if you ask for that, then the vault, then `VOUCH_KEY_PASSPHRASE`. So with a vault on the computer, `VOUCH_KEY_PASSPHRASE` no longer locks new saves. It still opens files saved with it.
  - Keep a backup. A file locked by the vault is lost with this computer or your user account. Export it once with `vouch keys convert --from-keystore <did> --out <file>` and keep that file somewhere safe. `vouch init` says so when it saves.
  - On a Mac, the first time another program opens the lock (Go after Python saved it, say), macOS asks you once to allow it. A call that waits on that question gives up after a minute and says why.
  - On Linux the TPM lock is tied to the chip alone, so a firmware or boot update does not lock you out.
  - On Windows, a key file that other users can read or change is refused, as `chmod 600` refuses it elsewhere, and the message gives the `icacls` command that makes it private.
  - The sidecar opens an identity whose lock is in the vault, with no passphrase.
- **`VOUCH_KEY=keyring:<did>` is gone.** The identity now stays in `~/.vouch/keys`, and only its lock goes to the vault. Unset `VOUCH_KEY` to use the identity `vouch init` saved. To move an identity you kept in the keyring, run `vouch keys convert --from-keyring <did> --out <file>` once, then point `VOUCH_KEY` at that file. `KeyringKeyStore`, `vouch keys convert --to-keyring` and the sidecar's `--key keyring:<did>` are gone too.

- **The heartbeat parts have new names, on the wire too.** The service that checks heartbeats is now a vitals service (it was a validator): it checks an agent's vital signs. What it gives back is a live pass (it was a session voucher). The old names are gone, so if you tried heartbeats, rename these:
  - Code: `HeartbeatValidator` is `HeartbeatVitals`, `QuorumValidator` is `QuorumVitals`, `SessionVoucher` is `LivePass`, `build_session_voucher` is `build_live_pass`, `verify_session_voucher` is `verify_live_pass`, `sign_session_voucher` is `sign_live_pass`, and `Call(session_voucher=...)` is `Call(live_pass=...)`. The same goes in every language, in its own style.
  - Policy file: `heartbeat.trustedValidators` is `heartbeat.vitals`, the `heartbeat.validator` section is `heartbeat.vitalsService`, `heartbeat.client.validator` is `heartbeat.client.vitals`, and `voucherValidity` is `livePassValidity`.
  - Command line: `vouch validator` is `vouch vitals`, `pip install "vouch-protocol[validator]"` is `[vitals]`, and `VOUCH_VALIDATOR_*` settings are `VOUCH_VITALS_*`.
  - `vouch history`: `--validator-dir` is `--vitals-dir`, and `--vouchers` is `--live-passes`.
  - Data folder: a vitals service keeps its key and state in `~/.vouch/vitals` (it was `~/.vouch/validator`). Move the old folder there before you start `vouch vitals`, for example `mv ~/.vouch/validator ~/.vouch/vitals`. If you skip this, the service starts with a new key and forgets its sessions.
  - On the wire: the HTTP header `Vouch-Session-Voucher` is `Vouch-Live-Pass`, the MCP `_meta` key is `com.vouch-protocol/live-pass`, the credential type is `LivePass`, the server route `/vouchers/...` is `/live-passes/...`, and `/healthz` names the service under `vitals`.
  - Refusal codes: `voucher_*` codes are `live_pass_*`, for example `live_pass_expired`.
  - Python modules and names: `vouch.heartbeat.validator` is `vouch.heartbeat.vitals`, `vouch.heartbeat.voucher` is `vouch.heartbeat.live_pass`, `vouch.servers.validator` is `vouch.servers.vitals`, `ValidatorSetupError` is `VitalsSetupError`, `verify_session_voucher_quorum` is `verify_live_pass_quorum`, and arguments such as `validator_did` and `expected_validators` are `vitals_did` and `expected_vitals`. The answer to `POST /heartbeat` gives `livePass` (it was `session_voucher`).
  - Telemetry: the span `vouch.voucher.verify` is `vouch.live_pass.verify`, the event `vouch.voucher.issued` is `vouch.live_pass.issued`, and the attribute `vouch.heartbeat.validator` is `vouch.heartbeat.vitals`.
- **`start_heartbeats(URL)` now needs `vitals_did=` or `card=`.** An agent no longer asks a vitals service who it is, because something in between could answer with its own key. Give the did:key `vouch vitals` prints when it starts: `agent.start_heartbeats(to="https://vitals.example.com", vitals_did="did:key:z6Mk...")`. In the same way, `vouch revoke CARD --vitals URL` and `vouch job approve N --vitals URL` take `--vitals-did` when the card does not name its vitals service.
- **A live pass now gets at most 5 seconds of clock drift.** A guard used its `credential.clockSkew` (30 seconds by default) for live passes too, so a 30-second pass from a stopped or offline vitals service kept working for up to a minute. Now a guard uses the smaller of `clockSkew` and 5 seconds, so it stops taking the last pass within 35 seconds. Keep the clocks of your agents, guards and vitals service within 5 seconds of each other, or fresh passes are refused as not yet valid.

- **Heartbeats no longer carry a drift score.** The agent used to score itself from 0 to 1 for how far it had wandered, as `intentDriftScore`. A score an agent gives itself cannot warn you about that agent, and nothing decided with it. Now the activity summary holds facts only: calls, tokens, resources, and `lastCallAt`, the time of the last call. A heartbeat that still sends `intentDriftScore`, or any other unknown member in its summary, is refused with `behavioral_digest_invalid`. If you used it, change these:
  - Python: `record_api_call(..., drift=...)`, `record_drift_sample`, `BehavioralCollector(intent_drift_scorer=...)`, `mean_drift_scorer`, `max_drift_scorer`, `ewma_drift_scorer` and `BehavioralSample.drift` are gone. Drop the `drift` argument.
  - The other languages: the `drift` parameter of `RecordAPICall` (Go), `recordApiCall` (TypeScript, Java and Swift), `record_api_call` (Rust and C++) and `RecordApiCall` (.NET) is gone.
  - Rust: `behavioral::Scorer`, `behavioral::score`, `Activity::drift` and the `score` request of the digest rule are gone. `Activity` has `last_call_at` instead.
- **Read the live pass as `livePass` in a vitals service's answer.** Each field of the answer now has one name in every language. The Python vitals service (`vouch vitals` and `Vitals`) used to send `live_pass` and `lineage_head`. Now it sends `livePass` and `lineageHead`, like the Rust, TypeScript and Go ones, and every SDK reads only these names. If your code reads the answer to `POST /heartbeat`, read `body["livePass"]`. The `heartbeat`, `quorum`, `trust_entropy` and `heartbeat-routes` test vectors use the same names.
- **An answer that says ok but has no live pass is not an acceptance.** In every language, the agent then sends the same heartbeat again. For example, a bare `{"ok": true}` from a proxy no longer counts.
- **ROS 2 gate: keep the replay store in a folder only you can change.** The gate now checks that folder before it starts, the way `ssh` checks `~/.ssh`. It does not start if other users can create or delete files there, and the message says how to fix it, for example `chmod 700 <folder>` (on Windows, an `icacls` command). A folder the gate creates itself needs nothing from you.
- **Update every guard and verifier that shares a replay store.** They then all keep each entry for the same time.
- **Size a memory store for the longer keep time.** Each entry now stays in the store until the credential's end plus 120 seconds. So a memory store with a size limit holds more entries at once. If you build a memory store in your code, give it room for that. A memory store set in a policy file holds one million entries. A busy server should use a shared Redis store instead (`network.replayStore: redis://...`).

Some answers in reputation scores and the Pacing Profile are stricter now. If you use them, check these first. The details are under Changed.

- **Catch `ReputationStoreError` where you read a score.** Then treat the agent as one you do not know. Before, a Redis store that could not answer gave a neutral score.
- **Check `evaluate_predicate` for a shared top place.** Its `result` is `None` when several participants share the highest value.
- **Save the state of a `LivenessChain`,** and pass it back after a restart. A new chain has not lapsed.
- **Pass only a pace record as `last_accepted`** to `select_epoch`.

Robot checks are stricter about what a robot did not say:

- **Give the motion collector the robot's scope.** `is_live` now counts a robot as live only when its heartbeat says its moves were checked against its limits (`scopeChecked` true), in every language. A `MotionCollector` built with no scope makes `is_live` false. So build it with the robot's scope, for example `MotionCollector(scope=scope)` in Python.
- **In Rust, write `near_humans: Some(false)` when no one is near.** `near_humans` on `PhysicalAction` and `MotionSample` is now an `Option<bool>`. Leaving it out (`None`) counts as a person near, so the slower near-people speed applies.
- **Set the grace yourself if 2 missed heartbeats is too few.** `is_live_params` with no `graceIntervals` now allows 2 missed heartbeats before a robot stops counting as live, as the docs say. Before, it allowed 3.

Look through these first:

- **Your governor's `publish` function returns nothing.** Make it return what the tools answered: `return [tool.publish(state) for tool in tools]`. Or use `gv.publish_to(tools, vitals)`, which does it for you. Without that, `start` works and logs a warning, and `cancel` raises `EpochNotConfirmed`.
- **Your code puts earlier payments back with `record_payment` each time it makes a `BudgetVerifier`.** Take that out, or give that verifier `store=MemoryLimitStore()`, from `vouch.limit_store`. The shared total holds those payments already, so they would count twice.
- **Your tests expect a new `BudgetVerifier` or a new `IssuingEpochs` to start at zero.** Add `store=MemoryLimitStore()`, from `vouch.limit_store`.
- **You call `record_payment` with a time outside the budget's dates.** It now raises `ValueError`. Record each payment at the time it was made, inside its budget.
- **You pass a very large whole number as the `amount` of a mandate.** If it has 20 digits or more, send it as text, such as `"10000000000000000500000000"`.

Signed records are read more strictly. Records made by earlier versions keep verifying, except in the cases below. Look through these first:

- **You sign or store very large whole numbers, such as amounts in wei.** Write them as text: `"100000000000000000001"`. A signed document holds whole numbers from -9223372036854775808 to 18446744073709551615. Any other whole number is refused when you sign and when you verify, in every language. Signing and the proof calls give the message `Signer.sign` already gives. `verify` refuses such a credential as one it cannot read. The same goes for the arguments of a tool call and for a `vouch-passport:` URI.
- **You keep such a whole number in an audit trail.** This includes one that JavaScript or Go wrote with no exponent, such as `100000000000000000000`. An audit trail that holds one no longer opens. Start a new trail and write such amounts as text.
- **You keep a float such as `1e20` in an audit trail.** A new trail entry refuses it. An old trail that holds one still opens, but its signed export is refused. So start a new trail for exports.
- **You read documents with `JSON.parse` in TypeScript or `json.Unmarshal` in Go, and then sign or verify them.** Those readers keep a whole number above 2^53 only as a rounded value. So a whole number from 2^64 up, or below -2^63, is refused there too, even when the text had an exponent, such as `1e+21`. This holds for every call that signs or checks a record: credentials, reasoned actions, status lists, live passes, grants, authority states and robot records. To keep every whole number exact, pass the text itself: `verify` takes the text in TypeScript, and `WithCredentialText` gives it in Go. Or read with a parser that keeps big numbers exact (`UseNumber` in Go), or write the amount as text.
- **You check records with keys you trust.** Check each record with the key of the party it names. A `did:key` party holds its one key, so no other key signs for it. For any other party, such as a `did:web`, pass that party's own key.
- **You check a log receipt or a settled outcome without a key.** For a log or a committer that is not a `did:key`, `check_inclusion` and `check_consistency` with no `log_public_key` now answer `log_public_key_required`, and `verify_attestation` with `commitment=` and no `committer_public_key` is not ok, with the reason `committer_public_key_required`. Pass the key you know for that party, for example `check_inclusion(entry, index, head, proof, log_public_key=log_key)`.
- **You pass values of other types to `AuditTrail.append`.** The action, actor, resource, decision and timestamp are text, and the metadata is a dict of JSON values.

### Added

- **A 5-minute quickstart, in Python and TypeScript.** It takes you from install to a working result: make an identity, sign a credential with two signatures, check it, give a helper a job card from one prompt, and see a call outside the card refused. It is in the README, the Help page and the FAQ, and as one file you can run, `examples/quickstart_5min.py`.
- **ML-DSA-65, for rules that ask for a stronger key.** Pick it when you make the identity: `vouch init --post-quantum-suite mldsa65-jcs-2024`.
- **A drafted job card stays under your guard's policy in every language.** Pass your policy to the job card call (`policy` in TypeScript and Go, `policy_json` in C++, `Policy` in .NET, `.policy(...)` in Java, `policy:` in Swift), as you already could in Python. A tool your policy does not allow is left off the draft, and a critical tier asks first. Go tools also take a `Description` now, so a Go draft sees pay, health, personal and secret data by what the tool says it reads.

- **Write a job card's limits yourself.** `vouch job --limits card.yaml -- python agent.py` makes the card from your own YAML, and so does `owner.job_card(..., limits=text)` in Python. This is now the main way. A card drafted from a prompt is an optional draft for you to check.
- **A draft card keeps to your guard's policy.** Pass `policy=` (Python) or `policy` (any language, in the suggester's request). A tool the policy doesn't allow is left off, a critical tier asks first, and a sensitive tier is at most limited.
- **A vague prompt gets one short question.** For a prompt such as "Make our app better", every tool asks first, and you see a question asking what exactly the agent should do.
- **Job cards in one line each.** `helper = lead.helper(actions=["look_up_customer"])` makes a helper under the job card the lead holds, and its calls count against the card with the whole family's. `request = helper.sign_call("look_up_customer", customer_id="C1")` signs one call: no private imports, no card id to dig out. On the server, `guard.check_call(request)` gives the same answer as `guard.check`. The same names are in every language, in its own style.
  - The Rust guard counts calls under a job card too. Give it a store with `GuardOptions::new().job_store(Arc::new(MemoryJobStore::new()?))`, shared by every guard in the program. Without one it counts in the folder store the card names, under `$VOUCH_DIR/jobs`, like the other languages. Before, it refused every call under a card.
  - The lead keeps the card it was given once, so `lead.helper(actions=[...])` needs no card the second time.
  - `guard.check_call(request, live_pass=...)` takes what came with the call. For a card counted at a vitals service, that is the job pass and its proof: `guard.check_call(request, live_pass=helper.job_pass, session_proof=helper.session_proof(request))`.
  - `owner.job_card(..., vitals="http://127.0.0.1:8088", vitals_did=vitals_did)` makes a card counted at a vitals service, for guards on several servers. Each guard then counts with `VitalsJobStore.of(url, card)`, and a helper's `start_heartbeats(url)` finds the card itself.
- **The owner's list of waiting requests is short.** `vouch job` and `vouch job inbox` show one entry for each card line, whoever asked, for example "look_up_customer: 80 calls from 20 agents wait for you, because its limit of 20 is reached." Under it, each agent that asked there, how many times, and the command that says yes to its first call. Lines that ask first come at the top.
- **Quieter logs for a big family.** An agent made in memory says so once, then the count at the end ("21 identities made in memory only in this run"). One caller sending the same refused call again and again prints it five times, then one line with a count, such as "DENY x20". A refusal is the same only with the same caller, action, resource and words, so every other agent's refusals still show in full. After 10 seconds the next five print in full again. Set the vouch logger to DEBUG to see every line.
  - Go, .NET, Java and Swift guards do the same with their default log. The count also comes when the program ends, and when you call `guard.Close()` in Go or `guard.Dispose()` in .NET. A log function of your own gets every line. In Java, set the `vouch.guard` logger to `FINE` to see every line. The Rust and C++ guards log only to a function of your own, so you get every line there.
- **A copy of an agent can make helpers under a job card.** A replica may hand on a part of what it holds, never more, and its helpers count against the same card and stop with the same stop. It still can never make another copy, and without a job card it still hands nothing on. A guard that refuses a copy for this now says so in plain words.
- **The signing sidecar sends its own heartbeats.** Put `heartbeat.client.vitals` in the policy, and the sidecar sends a signed heartbeat to that vitals service every interval, and gets back a live pass that its calls can carry. For example: `{"heartbeat": {"vitals": ["did:key:z6Mk..."], "client": {"vitals": "https://vitals.example.com", "interval": "60s"}}}`.
  - The vitals service's DID must be pinned in `heartbeat.vitals`, as its only entry, as in the example: the sidecar never asks the service who it is, and it does not start without it. A did:web service also needs its key in `trust.keys`. A live pass that does not check out against that key is not used.
  - A heartbeat holds facts only: how many requests the sidecar signed, and when it signed the last. It shows the sidecar is running and holds its key. It does not show that the agent behind it behaves.
  - Signing never waits for a heartbeat. While the vitals service is down, the sidecar keeps signing and tries again after a wait that grows up to one interval. When its last pass ends, guards that ask for one refuse its calls until a heartbeat gets through.
  - `GET /health` shows how the heartbeats go, under `heartbeat`. The current live pass is there too, as `livePass`, for the agent to send with its calls. Set the interval to the vitals service's own: a longer one lets the session lapse between heartbeats. With no `heartbeat.client`, nothing is sent, as before. `vouch sidecar` runs the same binary.
  - A restarted sidecar gets job passes at once. Each session names a session key of its own in its first heartbeat, with a commitment to a restart secret no heartbeat shows. The sidecar keeps its last session and that secret in `~/.vouch/keys/lineage` (`VOUCH_DIR` moves it, and it must be writable), so after a restart its new session names the last one and shows the secret. A copy of the key elsewhere has neither. Two sessions of one key at once stop job passes for that key.
  - In Go, `signer.NewSignerHeartbeatSession` starts a heartbeat session for a `*signer.Signer`, `RecordCalls` records many calls at once, and `Send` sends one heartbeat and reads the answer. `signer.NewSignerHeartbeatSessionWith` adds a session key for each session and keeps the lineage across restarts (`HeartbeatOptions`).
- **Job cards: one signed card for a whole job.** The owner signs one card that says what an agent, and every helper it makes, may do freely, only so many times, or only after asking. For example: look up at most 20 customers, send one email to asha@acme.com, and ask before any deploy. The whole family shares the limits. `vouch job` turns a prompt into a card, shows it, and signs it only on your yes. In code, the owner signs one with `job_card` in Python, `jobCard` in TypeScript, Java and Swift, `JobCard` in Go and .NET, and `job_card` in C++. Every guard, in all eight languages, counts calls under a card, and a call that anything else refuses uses no slot. An agent under a card signs each call on its own arguments, and the MCP call helpers in every language do this for you. With no store named, the card is counted in a folder under `~/.vouch/jobs`, where `vouch job` and every guard on the computer find it.
  - The owner signs a yes to one waiting call, and a stop of the whole card, from code too: `sign_job_approval` and `sign_job_stop` on the owner's identity, `signJobApproval` and `signJobStop` in TypeScript, Java and Swift, and `SignJobApproval` and `SignJobStop` in Go and .NET.
  - A call that leaves out an argument a line of the card rules on is refused, so a tool's own default never slips past a line. So is a call with two arguments whose names differ only in letter case.
  - When the policy requires an audit entry for every call, a call whose entry cannot be written takes no slot and no yes.
- **Job cards for devices that count on their own.** A card can give a robot, a board or a laptop with no network its own share of a limit. For example, 20 customer lookups split 7, 7 and 6: each device counts its part, and the total never goes past 20. You write the devices and their shares in the card's text when you choose Change, by name, and the card's screen says it plainly: "Drone A may use 4 of the 10 customers, Drone B 6". When a device needs your yes, the request and your signed yes travel as files: `vouch job --export 7` on the device, `vouch job approve --file <request file>` on your computer, then `vouch job --import <yes file>` back on the device. The yes works only on that device, and it lasts until the card ends. `vouch revoke <card file>` also writes a signed stop file for these devices, and `vouch revoke <stop file>` on a device stops that card there and no other. In Python, `sign_approval` and `sign_stop` sign these files. In Rust, `job_counter::Counter` counts on a board with no operating system.
- **A copied key alone cannot work under a job card counted at a vitals service.** A card can now name a vitals service as its counter: `countedAt: {"vitals": "<DID>"}`. Each call under it then needs a job pass from that vitals, good for 30 seconds, and a second signature by a session key that the running agent made in memory and never saved. Someone who copies the agent's key file has neither, so the guard refuses their calls.
  - A pass from another vitals service, for another card, older than 30 seconds, more than 5 seconds ahead, or good for longer than 30 seconds is refused. So is a call with no session proof, a proof by another key, and a proof made for another call. The guard's own clock skew setting does not widen these limits.
  - The new refusal codes are `job_pass_missing`, `job_pass_wrong_vitals`, `job_pass_stale`, `job_session_proof_missing` and `job_session_proof_invalid`.
  - The session proof travels beside the call: in MCP under `_meta["com.vouch-protocol/session-proof"]`, and over HTTP in the `Vouch-Session-Proof` header. Python's `Call(session_proof=...)` and TypeScript's `sessionProof` carry it to the guard, and `session_proof` (Python) and `sessionProof` (TypeScript) make it.
  - A card counted at a vitals service can also name the guards it hears reports from (`watchedBy`, up to 16) and what may still run while the vitals cannot be reached (`offline` steps). Both are read strictly, and come into use with the vitals counter.
- **Pause one helper of a job, and the rest keep working.** When one helper drifts, the owner pauses it: `vouch job pause <helper DID> --vitals URL --card <card file>`. Its calls are refused with the plain reason "agent paused", at every server that counts the card there. So are the calls of every helper it made, because their signed grants pass through it. The lead and the other helpers carry on. For example, helper 2 keeps asking to send one more email after its one email was used: after three such tries it is paused on its own, and the owner sees why.
  - A pause by this rule holds the agent that kept trying, and any helper it makes after the pause. The helpers it made before did nothing wrong, so they keep working.
  - The whole job is paused when the rule pauses a second agent in another branch of the job, or when a paused agent keeps trying. Tries an agent reports about itself never pause the rest of the job.
  - A try also counts against the branch it comes from: the helper right below the lead that it works under. So making new helpers does not give new free tries.
  - Calls outside the card from the whole job also count against the lead, at five times the limit. So a lead that makes a fresh helper for each try is paused too. A busy family whose helpers each hit a full line does not pause its lead.
  - A call on a full line counts by when the agent signed it, not when it arrived. So a burst signed before the agent heard "full" is never a try, however slowly it lands, as long as its calls are still valid (an hour at most).
  - The owner is told again as tries keep coming, at 10 and 25 tries in all and more.
  - See who is paused, why, and the exact command to let each one go on: `vouch job inbox --vitals URL --card <card file>`. From code: `VitalsJobStore.inbox_as(owner, card)` in Python.
  - The tries are kept with the pauses, signed. So a restart of the vitals service does not forget two tries and start again from none.
  - Once an agent is told a line is full, each call on that line after a few seconds is a try, whatever its arguments. Calls already on their way when it was told do not count. The mark is kept with the pauses, so a restart does not clear it.
  - Only the owner's signed word lets it go on: `vouch job resume <helper DID> <pause id> --vitals URL --card <card file>`. A copied, changed or reused word does nothing, and neither does another owner's.
  - A paused helper gets no live pass and no job pass. A restart of the vitals service, a new session or a new process does not lift a pause.
  - From code: `sign_pause` in Python and `signJobPause` in TypeScript sign the owner's word. The new refusal code is `job_paused`.
- **Watch your agent's helpers live.** `vouch job watch card.json --vitals URL` draws the job's family in your terminal: who made whom, what each one has used, and who is running, quiet, paused or stopped. It also prints a one-time link to a live page on the same computer. Only the card's owner can read it, and it only reads: it never allows or stops a call.
  - The view shows who is paused, as far as each pause reaches. When you pause a helper, it and every helper it made show as paused. When a rule pauses an agent that kept trying, only that agent does.
  - A vitals service with a data folder keeps each card's family across a restart. Each line of that record is signed, and the job counter's folder keeps a copy of where the record ends. A record that was changed, cut short or put back is set aside, and the view of that card starts again and says so.
  - Unusual growth, such as ten new helpers in ten seconds, is shown as a note. It never refuses a call.
- **A guard you trust can report an agent that keeps trying what its job card does not allow.** List your guards' DIDs in the card's `watchedBy`, and give each guard its own key: `Guard(policy, identity=guard_key, job_store=VitalsJobStore.of(url, card))` in Python, or `new Guard(policy, { identity, jobStore })` in TypeScript. Each call such a guard refuses as outside the card goes to the vitals service in the background. For example, a helper asks three times to read the payroll file: after the third, it is paused. Its own helpers keep working.
- **A frozen agent's calls now say it is frozen.** When two sessions open on one agent's key, the vitals service freezes that agent, and every guard now refuses its calls as `job_frozen`, with the command the owner runs to lift it. Before, the guard said it could not reach the counter. For example, someone copies a helper's key and opens a session with it: both the helper and the copy are told they are frozen.
- **A paused agent works again within seconds of your yes.** While the vitals service answers `job_paused`, the agent heartbeats again after 5, 10 and 20 seconds, then at its normal pace. It does so only when the vitals service signed that answer. After a session lapses, it opens the new one within 5 seconds. So `vouch job resume` takes effect soon, and an agent is back soon after the vitals service is.
- **The owner gets one message per card line, not one per call.** When agents keep asking on a card line that is full, or that needs your yes, `vouch job inbox` shows one entry for that line. It names each agent that asked and how many times. Pauses work the same way: one note for all the agents a rule paused, with each one's command to let it go on. For example, 20 helpers that each hit the full customer lookup line give one entry, not 20. Each request still has its own number to approve.
- **A guard dates its reports by its own clock.** A guard made with `Guard(clock=...)` now dates the tries it reports by that clock too.
  - Guards in Go, C++, .NET, Java and Swift send these reports too, in the background, so the answer never waits for them. Give the guard its own key: `WithGuardIdentity` in Go, `GuardOptions::identity` in C++, `GuardOptions.Identity` in .NET, `Guard.Options.identity` in Java, and `identity:` in Swift.
  - A guard cut off from the vitals service keeps the tries it saw, at most 8 for each agent, and sends them with the next try once the link is back. While cut off, it refuses every call under the card.
  - The vitals service believes no guard's word. It checks every reported call again itself, signed by the agent, with the agent's own job pass. A call inside the card, a changed or unsigned call, a report from a guard the card does not name, and the same call sent twice count for nothing.
  - An agent's own code can report what it refused itself: `VitalsJobStore.self_report(agent, card, refused)`. It can only pause the agent that signs it.
  - A report that cannot be sent never slows or changes the guard's answer. It goes again with the next try.
- **A stop file from anyone but the card's owner stops nothing.** A device checks the owner's signature on the stop, and that the card is one it counts, before it stops.
- **Job cards with two signatures, safe against quantum computers.** When your key has an ML-DSA part (new identities have one), the job card, your yes to a waiting call and your stop each carry two signatures: Ed25519 and ML-DSA. The card names your ML-DSA key, and every guard checks both signatures. A card, yes or stop whose ML-DSA signature was removed, changed or taken from another card counts for nothing. The card names your ML-DSA key under its own Ed25519 signature, so the key only adds protection once you pin it. `vouch job` prints the pin line to give each guard. With the pin, a card that names another key is refused. So is a card that lost its second signature and the key's name. Set `credential.requirePostQuantumJobCards` in a guard's policy and it refuses a job card whose owner has no pinned key. Your agents' own calls can stay Ed25519. Since 5.0 an owner with Ed25519 alone signs a card only with `post_quantum=False`.
- **A card made from a prompt keeps an email address you wrote.** Write "email the report to qa@acme.com" and the card's send line goes only to qa@acme.com, the way a contact's name already pinned the contact's address. The note that test code runs as you now shows only on cards with a line that runs code, such as `run_tests`.
- **A guard in Rust, C++, .NET, Java and Swift can now see which workload is calling.** If your services use SPIFFE certificates, give the guard the certificate authorities you trust. It reads the caller's ID from the certificate itself, so an ID typed into your code cannot stand in for it. Python, TypeScript and Go already did this. The signatures are checked for you, SPIRE's default ECDSA P-256 among them, and the keys and signatures that count are listed under Upgrading. A guard given a certificate reader also needs your SPIFFE bindings, or it does not start, since it would have nothing to check the workload against.
- **A guard in Go can now ask whether the authority behind a call still stands,** with `signer.WithGuardAuthority`. A policy that checks the authority's epoch or asks for a live co-sign now works in Go too. Give it your `AuthorityEpochs` as it is, and an authority you revoked no longer counts.
- **Those five languages can now work out what a call should name as its resource,** from the call's arguments. For example, the template `reports/{path}` with the path `q3` gives `reports/q3`.
- **Check every Gemini Robotics tool call before the robot moves.** Gemini Robotics-ER 2 plans a task and asks for robot tools by function calling. Now Vouch Protocol checks each call first: the tool must be in the robot's signed grant, the point must be inside its signed work area, and the force and speed must fit its signed limits. A tool marked as risky waits for a person's signed approval of that exact call. A call outside the grant is refused before the hardware runs, and the model gets the reason in plain words, so it can plan another step. Every decision goes into a record the robot signs. In Python: `tools = guard_robot_tools([move_arm, grip], robot=robot, grant=grant, trust=operators)` from `vouch.integrations.gemini_robotics` (install with `pip install "vouch-protocol[gemini-robotics]"`). In TypeScript: `guardRobotTools`. The same guard is in every language: Rust, Go, C++, .NET, Java and Swift too. In those six you can also give it a record sink (`on_record`, `OnRecord` or `onRecord`) that gets each decision line before the tool runs, and `declarations()` gives you the Gemini function declarations for your tools. Live API tool calls work too: `robot_tools.respond(message.tool_call)`. The check also refuses every call while a trusted emergency stop names the robot, when its grant was revoked, when its heartbeat is stale, and when the grant's call rate is used up. The Vouch Protocol core counts the call rate (`rate.take`), so every SDK gives the same answer. In a Live session, call `robot_tools.supersede()` when you send new text or speech: a call still waiting is dropped, and a late approval never moves the robot. Tools that take image points turn them into meters through your `resolve=` function first, and the pixels are never checked. A call that waited for a person is checked again right before the robot moves, so a stop that came in the meantime still refuses it. A tool that hands a step to the robot's own controller gets a signed order, and the controller checks each motor command with `check_motor_command`. That check also refuses every motor command while a trusted emergency stop names the robot or its grant was revoked, so a stop halts an order that was already signed. Robots with a did:web identity work too: give the controller the robot's public key with `robot_key=` (`robotKey` in TypeScript). Robots can send each other signed messages with `robot_peer_message`. A message sent again is dropped. Give `peer_replay_store=` a store on disk, such as the ROS 2 package's `FileReplayStore`, and that holds after a restart too. In TypeScript, a grant with a call rate needs the newer `@vouch-protocol-official/core-wasm` that comes in the same release. With an older core, every call under such a grant is refused, and the refusal says why. Vouch Protocol is the permission and record layer here, not collision avoidance or a safety controller.
- **Load an audit trail into BigQuery.** `vouch audit export vouch-audit.jsonl --format bigquery` writes one row per decision and a schema file, ready for `bq load`. It checks the trail's hash chain first: a broken trail is refused, and nothing is written.
- **Budgets, pacing, reputation and task limits in every language.** Before, only Python had them. Now TypeScript, Go, Rust, C++, .NET, Java and Swift can give an agent a spending budget, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. They use the same names and refusal words as Python. For example, `new BudgetVerifier(credential, { publicKey, agentDid })` in TypeScript, then `checkAndRecord("40", { currency: "USD" })`.
- **List an operator's devices in every language.** Before, only Python could. Now TypeScript, Go, Rust, C++, .NET, Java and Swift can keep a signed list of the devices an operator has, and show which ones joined or left in each period. A record that was changed, signed by another key, or given twice is refused. For example, `buildCensus(operator, records, keys)` in TypeScript.
- **Every pacing check in every language.** Before, most of them ran only in Python. Now TypeScript, Go, Rust, C++, .NET, Java and Swift can prove which record came first, cap how far work gets from a person, require a waiting time, seal a concern, register a step before running it, fix safety lines, compare two sealed numbers, check oversight, admit compute work and prove restraint. They use the same refusal words as Python. For example, `attestRestraint(operator, ...)` in TypeScript. To check restraint with an outside range-proof checker, run it on the `proofCheck` that `verifyRestraint` gives back, and pass its answer under that check's `key`.
- **Keep spending totals across a restart in every language.** Give the verifier a `FileLimitStore` with the file's full path, in a folder only you can change. A file in a folder other people can change, such as /tmp, is refused, because someone could delete it and reset the totals. Python keeps its own database file, so use a different file for Python. A link on the way to the file is checked the same way, and so are the folders above it. A program keeps to the file it used: a file that went away, or a folder put in its folder's place, is refused. On Windows, Go, Rust, C++, .NET and Java check who owns the file and its folder and who may change them, and a new file is made for your user only. In TypeScript the file store does not open on Windows, so use a `MemoryLimitStore` there.
- **An excluded receipt stays excluded when it is signed again.** A copy under a new id or date, from the same issuer about the same interaction, is never counted. This holds even where the ledger never saw the first one, because a dispute now names what the receipt says. Another issuer's receipt about the same interaction still counts.
- **A review rating has to be a number.** A rating of `true` or `false`, or any other value that is not a number, is refused.
- **Send a heartbeat in one line.** Before, one heartbeat took a session, a validator, a separate signing step and two DIDs for the same agent. Now: `live_pass = vitals.check(agent.heartbeat(to=vitals.did))`. The agent remembers its session, so each heartbeat follows the one before it. To use several vitals services, name them all at once: `to=[did_a, did_b]`. `agent.heartbeat(retry=True)` sends the last one again after a lost answer.
- **`Vitals`, built from its own identity.** `Vitals(AgentIdentity())` checks a heartbeat and gives back the signed live pass, or raises `HeartbeatRefused`, which says why in plain words. It refuses a heartbeat from its own DID or its own key (`subject_is_vitals`), and `agent.heartbeat(to=agent.did)` is refused too, so an agent can never give itself a pass.
- **Keep beating on a timer with one call.** `agent.start_heartbeats(to="https://vitals.example.com", every=60)` sends a heartbeat every minute, and `agent.live_pass` holds the latest pass. `agent.stop_heartbeats()` stops it. It works the same in plain and asyncio programs, and it handles a lost answer, a lapsed session and a restart the way `HeartbeatScheduler` does.
- **`HeartbeatSession(agent)` takes the agent alone.** It works out the DID and the signer. A signer of another agent is refused with a clear message: "This heartbeat session is for <agent DID>, but the signer given is <other DID>. A heartbeat must be signed by the agent it reports on. Pass the agent alone: HeartbeatSession(agent)."
- **Heartbeats in TypeScript, Go and Rust.** An agent there can now send heartbeats, and a program there can run the vitals service that checks them. The calls match Python's: in TypeScript, `vitals.check(await agent.heartbeat({ to: vitals.did }))` gives the live pass; in Go, `v.Check(hb)` after `hb, err := agent.Heartbeat(v.DID())`; in Rust, `vitals.check(&agent.heartbeat(vitals.did())?)`. `startHeartbeats` and `stopHeartbeats` (`StartHeartbeats`, `start_heartbeats`) keep a fresh pass on a timer. A refusal says why in the same words as Python, for example when an agent sends a heartbeat to itself, misses too many beats, or sends one twice. The canary chain (`CanaryChain`) is there too. These answers come from the same shared Rust code as Python's. On a timer, a broken canary chain is reported to you and starts no new session, the same as in Python.
- **Heartbeats in C++, .NET, Java and Swift too.** Now all eight languages can send heartbeats and run the vitals service that checks them. For example, in Java, `vitals.check(agent.heartbeat(vitals.did()))` gives the live pass. The answers and the refusal words are the same as in the other languages.
- **A token count too large to check is refused when you record it.** In Python, a heartbeat could be built that no vitals service would accept. Now `record_api_call` and `record_tokens` say so at once.
- **Give each running copy of an agent its own identity, in every language.** One DID can hold only one live session, so two copies of an agent need two DIDs. The agent now gives a copy a replica grant in Go, Rust, C++, .NET, Java and Swift too, as Python and TypeScript already did. For example, `agent.IssueReplica("read", "crm", "customers")` in .NET gives back the copy and its grant. The copy may do what the grant says and no more, and it cannot pass the grant on.
- **Give a copy its grant in the browser too.** The WebAssembly core has `issueReplicaGrant`. The parent signs the copy's grant right in the page, with both keys.
- **Ask an authority to sign an action while it happens, in every language.** For the most serious actions, the verifier sends a one-time number, and the authority's group signs its current state with it at that moment. The verifier accepts it only when the number matches, it is at most 30 seconds old, the group's key signed it, and the status is active. So an old co-sign cannot be used again. TypeScript, Go, Rust, C++, .NET, Java and Swift can now make and check one, as Python could. For example, `buildLiveAuthorityCosign` and `verifyLiveAuthorityCosign` in TypeScript. You pass your own signing function, so the group key can be a threshold key.
- **Start a did:webvh identity in every language.** Give your Ed25519 key and a domain, and get back the new DID and the signed first entry of its history, ready to host. Go, Rust, C++, .NET, Java and Swift can now do it, as Python and TypeScript could. For example, `DidWebvh.CreateLog(seed, "example.com")` in .NET. The same key, domain, path and time give the same DID in every language.
- **Every guard now keeps an audit trail by itself.** Before, you had to add entries to a trail in your own code. Now each decision, allowed or refused, is written to `vouch-audit.jsonl` next to your policy file, before the caller gets the answer. Read it with `vouch history <DID>`. It holds who asked, for what, and the answer, and never the call's arguments or secrets. It works in every SDK and the MCP guard. Old code keeps working: the only change is that a file appears. To turn it off, put `"audit": false` in the policy file. To use another file, put `"audit": {"file": "logs/audit.jsonl"}`. To refuse a call that cannot be recorded, put `"audit": {"required": true}`. A required trail waits until each entry is saved to disk before the caller gets the answer, which takes a few milliseconds a call. Without it, the guard hands each entry to the system, which saves it soon after.
- **Stop an agent from code.** Before, only the terminal command `vouch revoke` could stop an agent at your server. Now your own code can too: `guard.revoke("did:key:z6Mk...")` stops that agent from its next call on, and `guard.unrevoke(...)` lets it in again. Pass a grant, or its file as a path (`Path("grant.json")`), to stop only that grant. Text is always read as an agent's DID. `guard.revoked()` shows who is stopped. A script with no guard uses `vouch.policy.revoke(what, policy="vouch-policy.json")`. It changes the same list as `vouch revoke`, and only the server's owner can call it: no agent can reach it. Every SDK has the same three names.
- **Open the identity `vouch init` saved, from TypeScript, Go, Rust, C++, .NET, Java and Swift.** One call, such as `AgentIdentity.load()`, finds the same identity Python finds. It follows `VOUCH_KEY`, `VOUCH_DID` and `VOUCH_KEY_PASSPHRASE`, and asks you to choose when several are saved. An identity whose lock is in the OS vault opens with nothing to type.
- **A new identity can sign post-quantum at once in those languages too,** as in Python. `create()` makes an ML-DSA-44 key with the Ed25519 key, and `save` keeps both.
- **More of `AgentIdentity` in those languages.** Save an identity, sign with a key held in a key service, state what an action spends, give another agent a permission, check a credential against the root you trust, and check only the shape of a credential.
- **More of the trust tools in C++, .NET, Java and Swift.** You can now make a list of cancelled credentials, check that permission only gets narrower down a chain, follow an agent back to the organization behind it, and work with `did:key`, public key texts and times. .NET, Java and Swift also check live passes, Swift can ask the policy rules alone, and Rust can make the cancelled list too.
- **The audit trail and more, in every language.** TypeScript, Go, Rust, C++, .NET, Java and Swift can now keep an audit trail, commit to an outcome before an action, read an agent's history, pass on a permission with limits, and make a big action wait so a person can stop it. TypeScript can also check the reasons given for an action. For example, `new AuditTrail('audit.jsonl')` in TypeScript.
- **One vitals service's live pass gives the same refusal in Go as in Python.** `VerifyLivePass` with one vitals service and one live pass now says `live_pass_signature_invalid` where it said `live_pass_quorum_not_met:0<1`, and it is still refused.
- **Signed media, sealed envelopes and tool checks in every language.** TypeScript, Go, Rust, C++, .NET, Java and Swift can now sign a picture or a sound and check who made it, send a credential in a sealed envelope, sign where an agent can be reached, and check a signed tool before calling it. Your own code still opens the pictures and sound and connects to the network.
- **A refused request says which check failed.** Before, "credential did not verify" said only that the signature, the issuer binding or the time window failed. Now its help says which one. For example: "This request has expired: the end time it was signed with has passed by this server's clock. Sign a new one for this call. It was valid until 2026-05-01T12:04:00Z." The help names a time only when the signature checks out, because otherwise the time could have been changed too. When the signature does not check out, the help says the request was changed after it was signed, or was not signed with this signer's key. Python, TypeScript and Go say the same words.
- **A refused tool call says when the tool exists.** Before, "no matching rule" read to some people as "this tool does not exist". Now, when you can see the tool in the server's tool list, the help says: "This tool exists, but the server's policy does not allow this identity to use it on this target." A tool the list does not show you keeps the old help, and a call to it gets the same answer as a call to a tool that does not exist, even when it also sends a `credential` argument. A call your code makes straight to the server object, such as `server.call_tool(...)` in a notebook, keeps the old help too: no client asked, so the server cannot tell which tools the caller may see. Connect a client to get the clearer help. The server's own log tells its owner which policy file and action to change.
- **Read the signed time of an expired request in code.** When a request is refused for its time window and its signature checks out, the verifier now gives the signed end time (expired) or start time (not valid yet), in UTC: `window_time` on Python's `VerifyOutcome`, `windowTime` on TypeScript's `VerifyOutcome`, `WindowTime` on Go's `VerifyOutcome`, and `"windowTime"` in the core's decision and fetch-plan answers. It is empty when the signature does not check out. The reasons, details and codes of both refusals stay the same, so code that matches on them keeps working.
- **The same guard checks in Rust, C++, .NET, Java and Swift.** They can check an A2A agent card, an OpenAI tool call and a Hasura request, ask a list of revoked agents, ask your code what a call spends after every other check passed, check which workload is calling (SPIFFE), keep authority epochs, and hand a trace span for each guard decision, signing and check to your tracer. Revoked DIDs are kept in memory, or in a store you write over Redis or a database. For example, in Java: `guard.checkAgentCard(card, false)`.
- **The Go guard does more of what the Python guard does.** It can check an A2A agent card (`guard.CheckAgentCard`), an OpenAI tool call (`guard.CheckOpenAIToolCall`) and calls to Hasura (`signer.NewHasuraWebhook`). It can ask a list of revoked agents (`signer.WithGuardRevocationRegistry`), ask your code what a call spends, and send trace spans to your own tracer (`signer.EnableTelemetry`). Go makes no network request for the list by itself: you give it the function that fetches.
- **More guard checks in TypeScript.** The TypeScript SDK can now check an A2A Agent Card (`checkAgentCard`), an OpenAI tool call (`checkToolCall`) and a Hasura request (`HasuraWebhook`). A guard can ask which DIDs are revoked (`revocationRegistry`), and can ask for a call's amount after every other check passed. For example: `await checkAgentCard(guard, card)`.
- **Call guarded tools from every SDK.** TypeScript, Go, Rust, C++, .NET, Java and Swift can now sign and send an MCP tool call, and sign your own functions before they run. Go, Rust, C++, .NET, Java and Swift also get the safe web fetch and the sidecar client. Sign your own functions with no target or resource given, and every SDK signs what Python signs. For https, Rust, C++ (and Swift on Linux) need a TLS function from you.
- **A tool call with a huge whole number is refused the same way in every language.** Before, Python sent a call with an argument such as `1e20` or `1e21`, and TypeScript refused it. Now every SDK refuses it before anything is sent, with "an argument holds a whole number outside the 64-bit range, which has no exact JSON reading: write it as text". The same goes for a whole float such as `2.0**63`, which JSON writes as `9223372036854776000`, a different number. Send such a number as text.
- **Traces show handing on permission and checking live passes in more languages.** .NET, Java, Swift and C++ now give a `vouch.delegate` span when an agent hands on a permission, and .NET, Java and Swift give a `vouch.live_pass.verify` span when they check a live pass. Signing with options, under `VOUCH_GRANT`, with a key held elsewhere, or for an MCP call now gives a `vouch.sign` span there too.
- **Open your saved identity in one line.** `agent = AgentIdentity.load()` opens the identity `vouch init` saved on this computer, the same one `sign_tools` signs as. Before, you needed a key store and the DID kept somewhere by hand. With several identities saved, name one: `AgentIdentity.load(did=...)` or `VOUCH_DID`. A locked one opens with `VOUCH_KEY_PASSPHRASE`. `AgentIdentity.load(private_key_jwk, did)` works as before.
- **Check a reputation proof at another moment.** `verify_reputation_proof` and `verify_reputation_credential` take `at=`, and `clock_skew_seconds=` from 0 to 120.
- **Keep Pacing Profile state over a restart.** Pass the saved `tally` and `admitted` to `AdmissionController`, the saved `remaining` and `consumed` to `NonceLedger`, and the saved `last_seen` to `LivenessChain`.
- **See who shares a place.** `evaluate_predicate` names them in `tied`. `Accumulation.classes` gives each receipt's work class, so `authorize_step` can check the class floors again.
- **Limit how long a grant may last.** Add `"credential": {"maxGrantLifetime": "30d"}` to a server's policy. A call is then refused when any grant in its chain lasts longer than 30 days, or has no end date, even when the last grant is short. A grant of exactly 30 days is fine. The limit can be from `1m` to `400d`, and it is off when you leave it out. It works the same in the Python, TypeScript and Go guards, and in `vouch.verify` and `vouch verify` with a policy. The MCP signer and the sidecar will not make a longer grant: when you ask for no length, they make one that ends at the limit. The refusal says `a grant in the chain lasts longer than this server accepts`.
- **Keep part of a folder out of reach.** A policy rule can now leave part of what it allows out, with `except` in the policy file or `--except` in `vouch policy init`, and no other rule can open that part again. For example, `{"action": "read", "resource": "reports/**", "except": ["reports/private/**"]}` lets an agent read `reports/q3.txt` but never `reports/private/salaries.csv`. Where an `except` holds, a call must name a plain path such as `reports/q3.txt` or an https address with a host name such as `https://api.example/items`, and anything else is refused there.
- **The starter check files from `vouch onboard` start only on simple policies.** They now start only when each rule names one action, with no `except` anywhere, and otherwise tell you to use the guard. If you made these files with an older `vouch onboard`, run it again.
- **Python: your own rule for the class of an action.** The class in an announcement is the agent's word. Pass your own rule as `min_class=`, and an announcement with a safer-looking class is refused (`class_below_minimum`). For example, with `min_class=CLASS_IRREVERSIBLE_FINANCIAL` for every money transfer, a transfer announced as `reversible` is refused, whatever else it says.
- **The Go guard can read an agent's DID document.** Give it one function that gets JSON from a URL: `signer.WithGuardDIDDocumentFetcher(getJSON)`. The guard works out the address from the agent's `did:web` name and takes the agent's keys from the document. If the agent lists a post-quantum key there, the guard asks for that signature too, on the call and on every grant above it. It asks your function only for the agents your policy accepts, and only for addresses on the hosts in `network.fetchHosts`. Your function should use HTTPS only, follow no redirects, reach public addresses only, set a time limit and a size limit, and return an error for a document that names a member twice: read the body, call `signer.CheckNoDuplicateKeys(body)`, then `json.Unmarshal`. Keep a fetched document for at most 300 seconds, as the other guards do. `signer.WithGuardDIDLogFetcher` does the same for `did:webvh`, and `VerifyWith` takes `WithDIDDocumentFetcher`. A guard with `WithGuardKeyResolver` keeps working as it is: it is given one key, so it checks one signature. A guard with both takes a `did:web` agent's keys from its document alone.
- **Pick the post-quantum proofs in one call.** `agent.sign_post_quantum(action=..., target=..., resource=...)` on an `AgentIdentity` adds a post-quantum proof for each post-quantum key the identity holds. Pick the proofs with `post_quantum_suites=["slhdsa128-jcs-2024"]`. Plain `agent.sign` already adds the ML-DSA proof since 5.0. An identity with no post-quantum key gets one with `agent.add_post_quantum_key()`, which saves it where the identity is saved and keeps the same DID. Add a second, SLH-DSA key with `agent.add_post_quantum_key("slhdsa128-jcs-2024")`.
- **An `AgentIdentity` whose key lives somewhere else.** `AgentIdentity.from_backend(did, public_key, sign)` makes an identity whose Ed25519 key stays in a cloud key service, a hardware key or another process. `sign` gets the bytes to sign and gives back the signature. Every credential is checked against `public_key` before it is handed out.
- **`agent.verify` checks post-quantum proofs you ask for.** It takes `mldsa_public_key=`, `slhdsa128_public_key=`, `require_post_quantum=` (true by default since 5.0) and `require_suites=[...]`, as `vouch.verify` does.
- **A refusal now says what to do next.** Before, a refused caller got a reason such as `no credential` and had to work out the rest. Now the answer can also carry a short `help` sentence. For example: "This server only accepts signed requests. Sign this one and send it again, or tell the user if you cannot sign."
- **Where you see it.** The MCP guard and the HTTP guard add a `help` key at the end of the JSON. The function guard has a `.help` attribute. The Go guard has a `Help` field. The sidecars send a `Vouch-Help` header. The verifier has a `help` value, and `vouch verify --json` has a `help` key. The command line prints one more line, `What to do: ...`. The MCP signer adds a last line, `What to do: ...`, to plain refusals. C, C++, .NET, JVM and Swift have a `help` property.
- **The help is added at the end.** Nothing else in the answer moves. The help is fixed text. It never repeats what the caller sent. A refusal with no help line has no `help` at all.
- **The website lists it.** The reference page for each reason shows a "What to do" line. The FAQ and the help guides explain how to use it.
- **Signed tool calls say it too.** When `@signed` or a framework helper cannot sign a call, the error has a `help` value, and the text the model reads ends with it.
- **The docs say who decides trust.** When a signer is not trusted, the caller gets a credential from someone the server trusts. Only the server's owner decides to trust someone new.
- **Python: your own rule for the class of an action.** The class in an announcement is the agent's word. Pass your own rule as `min_class=`, and an announcement with a safer-looking class is refused (`class_below_minimum`). For example, with `min_class=CLASS_IRREVERSIBLE_FINANCIAL` for every money transfer, a transfer announced as `reversible` is refused, whatever else it says.
- **The Go guard can read an agent's DID document.** Give it one function that gets JSON from a URL: `signer.WithGuardDIDDocumentFetcher(getJSON)`. The guard works out the address from the agent's `did:web` name and takes the agent's keys from the document. If the agent lists a post-quantum key there, the guard asks for that signature too, on the call and on every grant above it. It asks your function only for the agents your policy accepts, and only for addresses on the hosts in `network.fetchHosts`. Your function should use HTTPS only, follow no redirects, reach public addresses only, set a time limit and a size limit, and return an error for a document that names a member twice: read the body, call `signer.CheckNoDuplicateKeys(body)`, then `json.Unmarshal`. Keep a fetched document for at most 300 seconds, as the other guards do. `signer.WithGuardDIDLogFetcher` does the same for `did:webvh`, and `VerifyWith` takes `WithDIDDocumentFetcher`. A guard with `WithGuardKeyResolver` keeps working as it is: it is given one key, so it checks one signature. A guard with both takes a `did:web` agent's keys from its document alone.
- **A problem with a chain of grants now has one fixed code.** Before, the words were different from place to place. Now the answer has a short `code` next to the reason. For example: `scope_exceeds_parent` when a grant gives more than the one above it. The code is spelled the same in every language, so a program can match on it. There are 12 codes. The help guide and the reference pages on the website list them. When an answer has no code, match on the reason.
- **A credential used a second time has a code too: `nonce_replay`.**
- **Where you find the code.** The verifier, the fleet check and the guards have a `code` value. The guards' JSON answers, the MCP signer's JSON answers and `vouch verify --json` have a `code` key. The error from `@signed` and the framework helpers has a `.code`. The check of an agent's identity chain has a `code` too. The Go sidecar sends a `Vouch-Code` header. C, C++, .NET, JVM and Swift have a `code` too.
- **To get the code of a reason you already have,** for example from a log line, use `code_for` from `vouch.refusals` in Python, `codeFor` in TypeScript, or `help.CodeFor` in Go. The help guide lists the name in every language.
- **What you have keeps working.** Reasons, details, messages, HTTP statuses and exit codes stay the same.
- **For Rust code: `FleetResult` has one more field, `code`.** This is in the `vouch-core` and `vouch-core-uniffi` crates. If your code builds a `FleetResult` by hand, add `code: None`. If it takes one apart field by field, add `code` or `..`. Code that only reads the fields needs no change.
- **A new module, `vouch.limit_store`, keeps running totals.** It has `MemoryLimitStore`, which keeps them in memory, `FileLimitStore`, which keeps them in a file, and `LimitStore`, to write a store of your own. Its errors are `LimitStoreError`, `LimitStoreBusyError`, `LimitRecordError` and `LimitRecordFullError`. `BudgetVerifier` and `IssuingEpochs` take one as `store=`.
- **Spending totals can outlive a restart.** Give a `BudgetVerifier` a file: `store=FileLimitStore("/var/lib/myapp/limits.db")`, from `vouch.limit_store`. The agent's totals are still there after a restart, and several processes on one computer can share the file. Give the full path, so the program finds the same file from whatever folder it starts in. A new file is logged once, with its path. With `create=False`, a file that is not there is an error. On Linux and macOS, the file and its folder have to be yours: the file has to belong to the user the program runs as, and no other user may change the file or add a file to its folder. No other user may rename anything in the folders above it either (a shared folder such as /tmp is fine). The same goes for a link on the way to the file: its folder and the folders above it. And a file SQLite keeps next to it, such as `limits.db-journal`, has to be yours alone. Otherwise the store stops and shows the command that puts it right. It does the same when you may not write the folder. Folders the store makes are yours alone. On Windows the file store refuses to open, because it cannot make those checks there: use `MemoryLimitStore` or a store of your own. The store keeps to the file it checked: if the file or its folder is replaced while the program runs, each payment is refused until the same file is back in place, or the program is started again with the right file. For several computers you can write your own store. It has two methods, `read` and `swap`.
- **A governor that restarts carries on.** `IssuingEpochs` takes a `store` too. It writes down each worker's epoch before it publishes it. After a restart, `start` publishes the stored epoch again and returns it, and `cancel` works at once. If the tools turn out to be ahead of the store, `start` goes on one epoch after theirs and logs both numbers.
- **One call makes the governor's `publish` function.** `gv.publish_to(tools, vitals)` gives each state to every tool first, then to the vitals service, and returns what the tools answered. If one of them is away, the others still get the state, and then it raises.
- **`BudgetVerifier.reset_totals()` starts an agent's totals again at zero.** It is for the day the computer's clock was ahead by mistake. Give it a time inside the budget's dates, or none for now. A time outside them raises `ValueError`.
- **`issuer_did=` on `BudgetVerifier`** names the principal you expect the budget to come from.
- **Audit trails work on Windows.** Two programs can write one trail at the same time, and a trail written on one system opens on any other. A trail that an earlier version wrote on Windows opens everywhere too.
- **New name: `AgentIdentity`.** In most AI tools "agent" means the AI that thinks and acts. Ours holds an identity and signs, so the new name says what it does. Saved keys and every method and argument stay the same. The old name `Agent` is gone in 5.0 (see Upgrading above).

  ```python
  from vouch import AgentIdentity
  me = AgentIdentity(persist=False)
  ```

  The same name is in every language: `import { AgentIdentity } from '@vouch-protocol-official/sdk'` in TypeScript, `signer.NewAgentIdentity` in Go, `sdk::AgentIdentity` in Rust, `vouch::AgentIdentity` in C++, and `AgentIdentity` in .NET, Java and Swift.
- **One name for one thing, in every SDK.** Python, TypeScript, Go, C++, .NET, Java and Swift now use the same word for the same thing, each in its own spelling. For example, the roots you trust are `trusted_root` in Python, `trustedRoot` in TypeScript and `WithTrustedRoot` in Go:

  ```python
  ok, passport = vouch.verify(credential, trusted_root="did:web:yourcompany.com")
  ```

  The earlier names are gone (see Upgrading above). An empty list of roots trusts nobody, as before. The help guide "One name in every language" lists every shared name per language, with its earlier name. The names:
  - Python: `trusted_root` (was `trusted_roots`), `pinned_keys` in the identity chain check (was `trusted_roots` there), `sign_post_quantum` (was `sign_hybrid`), `attach_proof_set` (was `attach_hybrid_proof`), `post_quantum_suites` (was `suites`), `post_quantum` on the sidecar client and the model and agent card helpers (was `hybrid`), `parent_credential` on `sign_intent`, `signed`, `sign_tools` and `delegate` (was `parent`), `timeout_seconds` on the sidecar client (was `timeout`, also in seconds), `build_agent_identity_credential` (was `build_agent_identity`), `MemoryReplayStore`, `RedisReplayStore`, `ReplayStore`, `ReplayStoreError` and `ReplayStoreFullError` (were `MemoryNonceTracker`, `RedisNonceTracker`, `NonceTrackerInterface`, `NonceStoreError` and `NonceStoreFullError`). `vouch.CredentialPassport` is now at the top level.
  - TypeScript: `trustedRoot`, `pinnedKeys`, `signPostQuantum`, `attachProofSet`, `postQuantum`, `parentCredential`, `buildAgentIdentityCredential`, and `timeoutSeconds` on the sidecar client. `timeoutSeconds` is in seconds (the earlier `timeout` was in milliseconds). A verify result has `valid` and `reason`. `VERSION` now says the package's own version. `trustedRoot` also takes a `Set` of DIDs, the same as a list, and a `Map` from DID to key, the same as a map, as Python does.
  - Go: `WithTrustedRoot`, the fleet check's `TrustedRoot`, the identity chain check's `PinnedKeys`, `SignPostQuantum`, `BuildAgentIdentityCredential` and `BuildProofSetOptions`. The new struct fields come last. Code outside this repository that fills `VerifyDelegatedChainOptions` or `VerifyIdentityChainOptions` without field names needs the field names added.
  - C++, .NET, Java and Swift: `verifyWithKeys(credential, options)`, with the same option names in all four, `trustedRoot` among them (one DID, a list, or a map from DID to key). Also `attachProof` (was `Vouch.sign`), `generateSlhdsa128` (was `slhdsa128Generate`), and the fleet check's `trustedRoot` in .NET and Swift. Swift adds `VouchError` (was `CoreError`). C adds `vouch_ed25519_from_did_key`, which reads the key a did:key carries.
  - Rust: `build_agent_identity_credential`.
- **The docs say which signatures each call makes.** Vouch Protocol has three: Ed25519, ML-DSA-44 and SLH-DSA. `sign` makes Ed25519 and ML-DSA by default since 5.0 (Ed25519 alone with `post_quantum=False`). `sign_post_quantum` makes Ed25519 and ML-DSA, and SLH-DSA too when the signer holds that key. `attachProof` adds one Ed25519 signature and replaces any proof already there.
- **A first lesson you can run.** `examples/notebooks/01-first-guarded-server.ipynb` walks you through it step by step: start a guarded MCP server with a policy, call a tool in one line and see it allowed, see an unsigned or wrong call refused, then give a helper agent a smaller permission and see it stay inside it. It uses throwaway keys in a temporary folder, and works with MCP 1.x and 2.x.
- **Call a guarded MCP tool in one line.** Before, you described each call twice: once to sign it and once to send it. Now one line does both: `await agent_id.call(session, "read_customer", id=1, target="crm")`. It reads what the server says to sign for that tool, signs exactly that with a new credential, and sends it. On the newest MCP it signs each round of a call again, up to three rounds for one call. If the server doesn't say clearly what to sign, or the call doesn't fit, or your grant doesn't cover it, nothing is sent: you get `CallNotSent`, and the message says what to fix. It repeats at most 60 characters of anything the server published, in plain ASCII, so a server cannot slip long instructions into it. With a grant you can leave out `target=`: the grant's target is used. It works with MCP 1.x and 2.x.
- **Write your rules in Python.** `Rules` writes the same rules as `vouch-policy.json`, with no JSON. For example: `Rules(target="crm", roots=[boss]).allow("read_customer", resource="customers/**")`. It is checked exactly as the file is, and a mistake gives the same message. `Rules()` on its own allows nothing. Use it wherever a policy goes: `Guard(rules)`, `FastMCP(policy=rules)`, the MCP signer and `vouch.verify(..., policy=rules)`.
- **Guard a call in every language.** Before, only Python, TypeScript and Go had a guard you could put in front of your own code. Now .NET, Java, Swift, C++ and Rust have one too. Each one checks a credential the same way, with the same answers, because they all use one shared core. Give it your policy file, or rules written in code, then ask it about one call. For example, in Java: `new Guard(Policy.load()).run(credential, call, () -> readReport())` runs `readReport` only when the call is allowed. The names:
  - .NET, Java and Swift: `Guard`, `Policy`, `Rules`, `Call`, `Decision` and a `ReplayStore` that remembers used credentials.
  - C++: `vouch::Guard`, `vouch::Policy::load()`, `vouch::Rules` and `vouch::ReplayStore`, in `vouch_guard.hpp`.
  - Rust: turn on the `sdk` feature of `vouch-core` for `sdk::Guard`, `sdk::Rules`, `sdk::AgentIdentity` and a replay store.
  - Go: `signer.GuardFunction` guards one function, and `policy.NewRules()` writes rules in code.
- **Write your rules in code in TypeScript too.** `new Rules({ target: 'crm' }).allow('read_customer', { resource: 'customers/**' })` writes the same rules as `vouch-policy.json`, and is checked the same way.
- **Call a guarded MCP tool in one line in TypeScript.** `callMcpTool` reads what the server says to sign for a tool, signs just that, and sends the call. If the call does not fit, nothing is sent, and `CallNotSent` says what to fix.
- **A guarded MCP server now says what to sign for every tool.** Before, it said so only for a tool with `resource=`. Now a tool that signs all its arguments says so too, as `{"arguments": "all"}` in the tool's `_meta`. That is what lets `call` sign any guarded tool. The TypeScript guard (`@vouch-protocol-official/mcp-guard`) says it the same way. A tool whose `resource` or `amount` is a function says nothing there, because only the server knows the function. So `call` does not send a call to it, and says why.
- **A sub-grant for a place keeps its parent's limits.** `verify_geoscoped_sub_grant` (`verifyGeoscopedSubGrant` in TypeScript, `VerifyGeoscopedSubGrant` in Go, `verify_geoscoped_sub_grant` in the JSON calls) checks a sub-grant against its signed parent grant. You give it two sets of keys. The root keys (`root_keys`, `rootKeys`) name who may issue a root grant, and the parent must be one of those. The holder keys (`holder_keys`, `holderKeys`, optional) hold the key of the party the parent goes to; a `did:key` holder needs none. The sub-grant must be signed by that holder or by the parent's issuer. It must name the parent, have its own grant id, end no later than the parent, sit inside the parent's region, and keep or narrow the parent's force, speed, zone and time limits. For example, `verify_geoscoped_sub_grant(child, parent, root_keys={authority_did: key})`.
- **Check a scope credential from any language.** The JSON call `verify_physical_scope_credential` checks a physical scope credential and gives its limits, or `null`. .NET, Java, Swift and C++ reach it through the generic robotics call, for example `VouchRobotics.Call("verify_physical_scope_credential", request)` in .NET.

### Changed

- **Signing with two signatures is now the default, and verifiers expect both.** If someone strips the post-quantum signature off, the credential is refused. See Upgrading above.
- **ML-DSA keys are written as the W3C draft writes them,** in base64url starting with `u`.
- **The shared verify test cases check a grant's status in two ways.** One set uses a grant and status lists signed with Ed25519 and ML-DSA-44. The other set uses Ed25519 alone, as before. So every language is tested on both.
- **A refused call says what was wrong with its live pass.** "no live session" now comes with one of five details: no live pass came, it has expired, it starts later, it is for another agent, or it did not verify. Each has its own help line. For example, an agent whose heartbeat stopped is told "The live pass came, but it has run out" instead of the general line. Every problem with a pass's signatures, or with the vitals service that signed it, is the one detail "did not verify". So a caller cannot learn which vitals services a server trusts. The exact cause stays in the guard's own log. The same holds in every language.
- **The grader counts a DID only when its document says it is that DID.** `vouch grade`, the Agent Trust Index and the web grader now check one rule the same way: the DID document served at `https://example.com/.well-known/did.json` must have `"id": "did:web:example.com"`. A document copied from another site, with no `id`, or that is not valid JSON (one that holds `NaN` or `Infinity`, say), earns no points, and the output says why, for example `identity : no  (DID document id is did:web:other.example, not did:web:example.com)`. A key earns its 40 points only when the grader can read it: a JWK or a Multikey of type Ed25519, ML-DSA-44, SLH-DSA-SHA2-128s, P-256, P-384, secp256k1 or RSA (2048, 3072 or 4096 bits), with its exact codec and length, and an elliptic-curve key (Ed25519 included) must be a real point on its curve. Any other key, or one of the wrong length, gets no key points and the reason "the grader can't read this key's format". A key that is really a private key never counts. For a site's own did:web, all three give the same grade. The Agent Trust Index also counts a DID the agent card names, only when it belongs to the site: a did:web on the same host, or a did:key that signed the card's `vouchCredential` for the card's https URL on that site. The Index grades an agent only on its own hosts: the domain its registry name stands for, or a subdomain of it.
- **Every package now says "Vouch Protocol" first, so it is easier to find.** On PyPI, npm, crates.io, NuGet, Maven and the MCP registry, each package has the same one-line description and the same search words. The MCP server is listed as "Vouch Protocol MCP Signer". Install names stay the same.
- **The old package folders are gone.** `vouch-mcp` is now `vouch-mcp-signer`, and `vouch-langchain`, `vouch-crewai`, `vouch-langgraph`, `vouch-openai`, `vouch-a2a`, `vouch-goose`, `vouch-mlflow` and `vouch-safetensors` are now extras of `vouch-protocol` (for example `pip install "vouch-protocol[langchain]"`). Their last releases already point to the new names, so nothing changes for you.
- **A did:webvh log or a status list must say how long it is.** The server's answer needs a `Content-Length` header or chunked encoding, in every language. An answer that only ends when the connection closes is refused with "the answer has no Content-Length and is not chunked". Ordinary web servers already send one of these. A DID document is read as before.
- **A saved status list must give its length as a whole number.** `StatusList.from_state_dict` now refuses a length written as `131072.0`, `true` or text, as every other language already did.
- **Agent history reads JSON the way the core does.** A line or file that gives the same name twice, or holds `NaN` or `Infinity`, is shown as unreadable. Before, Python kept the last copy of a repeated name.
- **Writers of one audit trail take turns, in every language.** Each append holds a lock file next to the trail, such as `audit.jsonl.lock`, as well as the system's file lock where there is one. TypeScript, Python and the SDKs on the shared core all take this same file, so a Node writer and a Python writer no longer write at the same moment. A second writer waits up to a minute, then stops with `the audit trail stays locked by another program`. A lock left by a program on this computer that has ended is cleared. A lock left by another computer stops the writer at once and names that computer and program, so you can delete the lock file once that program is surely gone. A lock this user cannot read stops the writer at once too, and names the file. Containers that share a computer name but not process numbers cannot tell whose lock it is, so give each trail one writer process, or keep its writers in one container.
- **Go: opening the saved identity is a choice you make.** Write `signer.LoadAgentIdentity(signer.Config{UseSaved: true})`, as `AgentIdentity.load()` in Python. A `Config` with no `Ed25519Seed` and no `UseSaved` is refused, so a lost seed never opens the saved identity by mistake.
- **Go: an identity opened from a seed with no post-quantum key says so.** `LoadAgentIdentity` with a seed and no saved post-quantum key now refuses a post-quantum signature with a clear message and the command that adds a key, `vouch init --add-post-quantum-key`. Before, it made a random post-quantum key that nobody could check.
- **A grant that has ended now says when, and what to do.** For example: `Delegation refused: the parent grant has expired. This permission ended at 2026-12-26 15:04 UTC. Ask whoever gave it for a new one. To make the next one last longer, give valid_seconds (on the command line, --valid-for).` The first sentence and the code `outside_validity_window` are the same as before.
- **The docs now give both default grant times.** In code a grant lasts 5 minutes unless you give `valid_seconds`; `vouch delegate` gives 1 hour unless you give `--valid-for`. No default changed. The first lessons now give their grants one hour, so you can read slowly.
- **Python: a missing MCP package now ends with the fix.** If you install `vouch-protocol` without `[mcp]` and start an MCP server, the error is now a few lines long, and its last line is the command to run: `pip install "vouch-protocol[mcp]"`. Before, it repeated `No module named 'mcp'` three times. The MCP signer server does the same with `[mcp-signer]`. On Python 3.9, where MCP cannot be installed, it says that MCP needs Python 3.10 or newer. If MCP is installed and still fails to load, that error is shown, with a line to install a version that works.
- **One spending total for each agent in a program.** A `BudgetVerifier` made without a `store` shares its totals with every other one in the same program. So the day's and the month's total carry on when you make a new `BudgetVerifier`, and when you renew a budget for the same agent, issuer, currency and scope. To keep two budgets for one agent apart, give each its own scope. A cap on one payee counts for the life of one budget. The store in memory is for one process. Where several processes pay for one agent, give each the same `FileLimitStore`. The store in memory holds up to 100,000 records and 256 MiB, and when it is full a payment is refused with `limit_record_full`. It only makes room by dropping the totals of budgets that have ended, and never those of a live one. If your service takes budgets from principals it does not know yet, pass `issuer_did=`, or give each principal's verifiers a store of their own.
- **A budget says who issued it.** A budget with no issuer is refused with `budget_issuer_missing`. The proof has to name a key of that issuer, and a `did:key` issuer has to be the key that checked the proof. Any other budget is refused with `budget_issuer_mismatch`.
- **A budget's day only moves forward.** If the computer's clock is set back, payments count on the latest day already used, and a budget ends by the later of the clock and the last payment. A payment that is refused for that reason also says `clock_behind_last_payment` with the time of that payment.
- **Amounts written as text are plain digits.** Use the digits 0 to 9 and at most one point, such as `"40.25"`. Write `"1000"`, and not `"1e3"` or `"1_000"`. `Decimal`, `int` and `float` work as before.
- **Large limits are signed digit for digit.** `build_budget_credential` writes a whole number that is too long for JSON as text. In a mandate, such a number as the `amount` is refused with `amount_invalid`. Send it as text.
- **One record for each agent has a size.** It holds the agent's totals and the caps of its live budgets, up to 1 MiB. That is room for several thousand budgets with capped payees. A payment that needs more room is refused with `limit_record_full` until older budgets end.
- **Governors in one program share each worker's epoch.** Two `IssuingEpochs` with one governor key share it, also with no `store`, so the `publish` of each has to reach every tool. A worker belongs to one governor: one key and one store. The store in memory is for one process. Where several processes run the governor, give each the same file.
- **A cancel waits for the tools to say yes.** `IssuingEpochs.cancel` returns only when every tool says it holds the new epoch. Otherwise it raises `EpochNotConfirmed`, and you call it again. So if your `publish` function returns nothing, each cancel now raises. If a cancel fails, the governor gives that worker no epoch until a cancel gets through. `start` finishes such a cancel for you. A new governor asks the tools which epoch they hold before its first cancel, so its cancel goes past every epoch they hold.
- **`IssuingEpochs.start` can be called again after it failed.**
- **Heartbeat signatures must use the agent's published key name.** For a did:key agent that is `did:key:<key>#<key>` or `did:key:<key>#key-1`. A heartbeat signed under any other name is refused. The SDK's signers already do this, so there is nothing to change unless you make the proof yourself.
- **A heartbeat session belongs to one process.** If your program forks, make a new `HeartbeatSession` in the child. In the child, the parent's session and its lineage file stop with a message that says so. The parent goes on as before.
- **A session's first heartbeat has a fixed shape.** It carries no canary reveal, and it is the one heartbeat that names the session it follows. A heartbeat that breaks either rule is refused. The SDK already builds heartbeats this way, so there is nothing to change unless you build them yourself.
- `vouch scan` prints a report that is safe to share. Each finding says what kind of key it is, the file, the line and a short hash. The key itself is shown as `[hidden]`, in the text report and with `--json`. So is a key in the name of a file, in any spelling, such as a file named after its own key. A seed in a setting, a recovery phrase and any key that looks typed, counted or repeated get no hash: in `--json`, `matched_hash` is then empty. The GitHub Action, the GitHub App and the `scan` tool of the MCP signer say the same.
- `vouch scan` finds every form of key Vouch Protocol writes: a private JWK with its members in any order, spacing or quotes, the identity `vouch init` saves, a key file, a private Multikey on its own (`z3u2...`), the signing key `vouch git init` makes, and post-quantum keys. It also finds a private JWK in a CSV cell, in a web address (where each quote is `%22`), and as YAML or TOML lines held in a JSON string. It reads files whatever they are called, and looks inside a `.vouch` folder. An identity file locked with a passphrase is listed at medium severity. So a build that runs `vouch scan` can now stop on a key it did not list before. `--json` has five new values of `kind`: `vouch_ed25519_private_pem`, `vouch_post_quantum_private_key`, `vouch_locked_identity_file`, `vouch_recovery_share` and `vouch_recovery_share_set`.
- `vouch scan` finds recovery shares (`vouch-recovery-2:...`). One share is listed at high severity. Enough shares of one backup in one file to rebuild the keys are listed as critical.
- `vouch scan` looks inside folders whose names start with a dot, such as `.github`, `.vscode` and `.cursor`. Build output, installed packages and the caches of tools stay out, such as `.git`, `node_modules`, `.venv`, `build`, `dist`, `target` and `.cache`. So do lock files and files of a binary format, such as pictures.
- `vouch scan` reads files of any size. When it cannot open a file or a folder, it names it on the error stream and exits with status 3, so a build stops there as it does on a key. It does the same for anything that is not a plain file, such as a pipe. A link to a folder outside the scan is not followed. It is named on the error stream with the folder it leads to, so you can scan that folder on its own, and it does not change the exit status. A link into a folder the scan skips, such as build output, is passed over. From Python, `scan_path` names them in a warning on its logger. The note goes to the error stream, so `--json` is still a list of findings. A folder called `env` or `.env` is read unless it is a Python virtual environment.
- The GitHub App reads the files of a pull request as `vouch scan` does: every file GitHub lists (up to 3000), of any size up to the 100 MB GitHub hands out. It reads each file as it arrives and keeps serving other pull requests meanwhile. One pull request may use up to 1 GB or 10 minutes of files. When it could not scan every file, the check fails and says how many it did not scan, as `vouch scan` stops a build. Its check is posted after the webhook is answered. A check that read every file and found nothing ends as success, as before.
- An error message or a log line of the `vouch` command shows `[hidden]` in place of a private key pasted in the wrong place, such as after `--did`. A key typed on its own, such as 64 hex letters, is hidden too. A value given as a DID that is not shaped like one is not repeated: the message says "the value given (not a DID)", as the Go sidecar does. So does the MCP signer, also when it is started as `vouch-mcp-signer`. The MCP signer names an argument it cannot read and leaves its value out. Its log lines do the same, such as the one that names the grant `VOUCH_GRANT` points to. Every answer of the MCP signer shows `[hidden]` in place of a private key passed in an argument, also a key given on its own or inside a path or a web address. The Go sidecar, the Python SDK and the TypeScript SDK do not repeat a `VOUCH_GRANT` value that may hold a key in their log lines. They use the same rule. `vouch trifecta` now writes its errors to the error stream, and `vouch grade` does not look up a domain that looks like a private key: it says so and exits with status 2. A signed credential, or a chain of signed grants, comes back as it was signed.
- A reason that names an authority's status, such as `authority_status_not_active:status=suspended`, shows a status that is a short lowercase word as it is, and anything else as `other`. This is the same in every SDK.
- TypeScript: when a key given to `Signer`, `splitIdentity` or `addTrustedRoot` cannot be read, the error says "the key is not valid JSON" and repeats none of the key.
- The sidecar download, in Python and in TypeScript, leaves a password and everything after a `?` out of the addresses in its messages. An address in `VOUCH_SIDECAR_RELEASES` with an `@` in it, such as one with a user name and a password, is refused with a message that says so and shows no part of the address.
- Taking trust away in the key registry (`vouch.tools.key_registry`) works by registering the DID again with `is_trusted=False`: `is_trusted`, `trusted_count` and `list_agents` then all say so, as `export_for_verifier` does. In a registry file, only `true` means trusted.
- `ToolGate` and `verify_tool` take a publisher's key as a JWK, a Multikey, a `did:key` or a key object. When the key is none of these, the reason is `unusable_publisher_key:<did>`. `ToolGate.approve` refuses a tool with no name, with the reason `no_name`.
- `MemoryRateLimiter` counts at most 100,000 keys at once. While it is full, a new key is refused with the reason `too_many_keys` until the window of an older one ends. Keys it already counts go on as before. Under `CompositeRateLimiter`, a request is counted under every key or under none.
- `VouchMetrics.get_prometheus_metrics()` holds the Vouch Protocol counters. It is the text of the registry they are in: the collector's own, or the one given with `registry=`.
- `VouchMetrics` keeps the latest 10,000 timings of each kind, so a program that runs for weeks does not grow without end. In `get_stats()`, the count and the average are still of every timing, and `_p99` is of the latest ones.
- `TransportManager.dispatch` goes on to the next transport after any error in one, such as an unsafe address or a connection that breaks, and raises `TransportError` when none is left. `HttpTransport` reads at most 1 MiB of an answer, asks for it uncompressed and gives the whole answer 30 seconds to arrive, headers included. When the headers are not in by then, the next transport is tried. A redirect does not count as a delivery. The transport guide says how a receiver handles a message that arrives twice.
- `VouchEnvelope.from_wire` checks every part of an envelope first and raises `ValueError` for one that is missing or of the wrong kind. Opening one with no `content_digest` logs a warning, and its `verify_integrity()` is False.
- A route record's signature is checked in the shared core with the strict Ed25519 rules, so every SDK gives the same answer.
- The SQLite example now finds rows by column and value, signs every argument of each call, and shows an agent that can read the public tables but not change them.
- **C++, .NET and Java: text that holds a zero character is refused.** Every call that sends text to the core stops with a clear error when the text holds a zero character, so the core always reads the whole text you pass. In .NET and Java, text that holds half of a character pair is refused the same way.
- **Java: text goes to the core as UTF-8 on every computer,** whatever the JVM's own encoding. So `café` reads the same on Windows as on Linux.
- **Java: credentials and answers from the core are read as JSON only.** When the SDK reads a credential or an answer from the core, it refuses a key named twice in one object, a number JSON does not have (such as `+1` or `01`) and nesting deeper than 1,024 levels. Very deep text is refused the same way on a thread with a small stack. Valid JSON reads as before.
- **Python: the closing time of a risky action is checked on your clock.** `check_execution` and `verify_execution` (`vouch.profiles.reasoning.deliberation`) now compare the closing time with your own clock. An action that says it closed tomorrow is refused today, with `closed_in_future`. In a test that moves time forward, pass your own time as `now=`.
- **Python: more of the announcement is checked.** Its signature is always checked. If another key than the executor's signed it, pass that key as `intent_public_key` (`intent_not_checked` tells you when). A risky action must have a wait above zero (`window_missing`), the execution must name this announcement, and the action people read in it must be the action it fixes (`intent_mismatch`).
- **Python: a veto you cannot check stops the action.** When a veto names a person who may object and the key you passed for them does not verify it, the answer is `veto_not_checked:issuer=<their DID>`. That happens when you passed no key for them, when the veto names another key (for example a newer one), or when anything in the veto was changed after it was signed, its type or its decision too. A veto may carry a proof set, such as an Ed25519 proof next to an ML-DSA-44 one: it counts when its Ed25519 proof verifies under their key. Fetch their current key and pass it in `veto_public_keys`. If the veto still does not verify with their current key, it is not theirs: leave it out of `vetoes`.
- **Python, behavior change: a veto counts from anybody you gave a key for.** A veto for this action, signed by a DID you list in `veto_public_keys`, now stops it even when the announcement does not name that DID. So a veto already sent still counts when the agent announces the exact same action again (every member the same) without that person.
- **Python, behavior change: a waited action needs a witness for its wait.** `check_execution` and `verify_execution` now ask when you first saw the announcement. Add one argument: `check_execution(execution, intent, key, seen_at=first_seen)`. The wait then counts from your own record. For example, an agent announces a one-day wait and you saw it an hour ago: the action is refused until the day is over. An escrow receipt (`escrow_receipt=`, `escrow_public_key=`) or a transparency log receipt (`log_receipt=`, `log_public_key=`) for the announcement works too, from an escrow or log that somebody other than the agent runs. An escrow receipt fixes only the time the announcement existed, so still send the announcement itself to the people who may object. An action that is risky, or that sets a wait, with none of these is refused with `window_not_witnessed`. An action that can be undone and sets no wait needs no witness. To keep the old behavior and take the opening time the agent wrote, pass `require_witness=False`. `verify_execution` gives no reason: call `check_execution` to see it.
- **Python: with a witness, the wait is never cut short.** The wait starts at the witness, or at the opening time the agent wrote when that is later. It must be over on your own clock, and the closing time the agent wrote must be a full wait after that start too. A witness always comes a little after the announcement, so an agent that closes exactly one wait after its own opening time is refused, and executes again a little later.
- **Python: keep the announcements you saw.** Pass them as `other_intents`, and the exact same action announced again with a safer-looking class, a shorter wait or fewer people who may object is refused (`intent_weakened`). If the agent's key you passed does not verify such an announcement, for example because the agent changed its key since, the answer is `other_intent_not_checked`: check it yourself with the key that signed it, and do not run the action if it holds. A kept announcement whose wait or people cannot be read counts as taking more care.
- **Python: announcements are made and read more strictly.** `commit_intent` takes the wait as a whole number of seconds, zero or more, and the people who may object and the broadcast channels as text. One DID given as text is a list of one. Anything else stops with `DeliberationError`. For example, `min_seconds=1.5` used to become 1 and now stops. `verify_intent` checks that the action shown in an announcement is the action its digest fixes.
- **A justification is for one action.** The intent in a justification must be the intent you sign: the same action, target, resource and other fields. If it is not, signing a reasoned action stops, and `verify_justification` (Python) and `VerifyJustification` (Go) answer `justification_intent_mismatch`. Signing checks this in every language.
- **Agent cards: every address in a card belongs to the agent that signed it.** `check_agent_card` reads the card's `url` and the `url` of every entry in `supportedInterfaces` and `additionalInterfaces`. For example, a card signed by `did:web:agents.acme.com` can list `https://agents.acme.com/a2a` and `https://agents.acme.com/grpc`. A card that also lists an address on another host is refused, unless your policy lists the signer in `trust.issuers`, `trust.keys` or `trust.roots`. A member of your own is read for addresses too: text that starts as an address does, such as `https://`, `wss://` or `//`, a host and a port such as `agents.acme.com:443`, and any text in a member whose name ends in `url`, `uri` or `endpoint`. The provider's website, the documents, the icon and the login service can be on any host. A `did:web` with a path, such as `did:web:agents.acme.com:billing`, speaks for the addresses under `https://agents.acme.com/billing` whose path is made of plain names: letters, digits, `.`, `_`, `~` and `-`.
- **Agent cards: each address is a plain https address.** It has a host, maybe a port, and maybe a path with a query. A card with any other `url` or interface address is refused, whoever signed it. Write a gRPC interface on another computer as an https address too, such as `https://agents.acme.com/a2a/grpc`. A card for your own computer can still use `http://localhost:4000`, and `localhost:4001` for gRPC, when your policy lists its signer. An interface's `tenant` is one plain name, such as `t1`, because a client writes it into the path it calls. A card whose tenant holds a slash, a backslash, `%`, `;`, `:`, `@`, `?`, `#` or a blank is refused, whoever signed it.
- **Agent cards: `sign_agent_card` tells you which address to change.** It refuses to sign a card with an address that is not plain https, and a card where your `did:web` speaks for the `url` or an interface and another address is not yours. The message names the member and says what to do: write the address as plain https, take it out, or sign with a DID that receivers list. Under a grant, the grant's `target` lists every address in the card, as one text or as a list. The card's url is spelled as A2A spells it: `url`, or the `url` of the first entry of `supportedInterfaces`.
- **OpenAI: a tool call names each argument once.** A call such as `{"amount": 1, "amount": 1000}` is refused by `check_tool_call`, and `sign_tool_call` does not sign it. A signed `FunctionTool` does not run it, and tells the model why. Arguments that are not JSON, and arguments that nest lists and objects more than 64 levels deep, are refused the same way. The MCP signer's `robot_check_action` reads its action the same way.
- **A request carries one credential.** A request that sends two credentials is refused by `RouteGuard`, by the Hasura webhook and by `checkRequest` in TypeScript. The checks `vouch onboard` writes for FastAPI, Express and Go refuse a request that sends the `Vouch-Credential` header twice.
- **A `did-revocations.json` list names each member once.** A list that names one twice counts as a list that cannot be read, so the check refuses. The same holds for a list that holds `NaN` or `Infinity`, which are not JSON.
- Python: `verify_status_list_signature` and `evaluate_snapshot_freshness` ask for a proof for each post-quantum key in the issuer's DID document, as `check_credential_status` does. This is for a list whose issuer is a `did:web` or `did:webvh` and for calls with no `key_resolver`. If your document lists such a key, sign your status list with `post_quantum=True`.
- Python and TypeScript: when an issuer's DID document lists both an ML-DSA-44 key and an SLH-DSA key, its status list carries a proof for each of them. In Python, `check_credential_status`, the MCP server's status tools and the two checks above ask for both. In TypeScript, `verifyCredentialStatus` does. Sign such a list with `sign_status_list(..., post_quantum=True, suites=["mldsa44-jcs-2024", "slhdsa128-jcs-2024"])`.
- Go: the guard counts a live pass only when somebody other than the agent signed it.
- Go: the guard keeps to `network.fetchBudget` (20 seconds when the policy sets none). Once that time is spent in a check, the guard asks for no more DID documents or status lists in that check. Give your fetch function its own time limit too. `policy.Network` and `signer.GuardPolicy` carry it as `FetchBudget`.
- The policy reference says what a pinned key in `trust.keys` does: the Ed25519 signature is checked with it, and the DID document is still read when lookups are on, so a post-quantum key listed there is asked for too. A Go guard reads it only when it is given a DID document fetcher.
- **The sidecar clients send your token straight to the sidecar.** The Python and TypeScript clients use no proxy from the environment, such as `http_proxy`, and they follow no redirect. In Node.js, the TypeScript client also skips a proxy the app set for Node's global agents or for `fetch`. In a browser, the browser's own settings apply. Over plain http they send the token only to a sidecar nearby: on this machine, at a private address (such as `10.0.0.5` or `172.18.0.2`), or named by one word with no dot, such as `vouch-sidecar` in Docker Compose or Kubernetes. So the Docker Compose setup with `VOUCH_SIDECAR_URL=http://vouch-sidecar:8877` keeps working. The name has to lead to a private address too when the client looks it up, so a name server cannot send the token out to the internet. In a browser, the browser looks up the name itself. For any other host, such as `sidecar.example.com` or a public address, the client refuses and tells you to give the sidecar an https address. The token saved in `~/.vouch/sidecar-token` goes to this machine only. In TypeScript, `token: ''` now means no token, as `token=""` does in Python. A sidecar that needs no token works as before. They reach `localhost` at 127.0.0.1 or ::1 without asking a name server. An answer larger than 4 MiB is not used. An answer that stops before its end, or that is not JSON, is not used either, and you get a `SidecarError` for it. The timeout counts for the whole call, from looking up the sidecar's name to the end of the answer. For no time limit, pass `timeout=None` in Python or `timeout: Infinity` in TypeScript. A timeout below 0, or one that is not a number, is refused when you make the client. In TypeScript, `token: null` finds the token, as leaving it out does.
- The starter files `vouch onboard` writes follow no redirect. The Python and Go starters also use no proxy.
- **A saved identity opens only under its own DID.** When you ask for a DID, the file has to name that DID. If it names another one, you get an error that says so. This holds in Python and TypeScript.
- **An `AgentIdentity` signs post-quantum with the key its identity holds.** A new `AgentIdentity` gets its post-quantum key from the start and saves it with the identity, so every run signs with the same key. In TypeScript, `AgentIdentity.fromStore` and `AgentIdentity.create` now use the post-quantum keys `vouch init` saved. Since 5.0 `agent.sign(...)` signs post-quantum by default, in Python and TypeScript. When the identity holds no post-quantum key, it says so. In Python, `agent.add_post_quantum_key()` adds one with the same DID. In TypeScript, run `vouch init --did <did> --add-post-quantum-key`, then open the identity again with `AgentIdentity.fromStore`. In TypeScript, `Signer.fromKeypair(await store.load(did))` now signs with the post-quantum keys saved with that identity, where before it made a new ML-DSA-44 key each time. A `Signer` built with no saved post-quantum key still makes one.
- A governed worker can be an `AgentIdentity`, as before, also one whose identity holds a post-quantum key. Its governed calls carry the Ed25519 signature. A `Signer` that was handed a post-quantum key of its own is still turned away by the governor.
- On Windows, the Credential Manager holds about 2.5 KB in one entry. A new `AgentIdentity` saved there keeps its Ed25519 key alone, so the next run finds the same identity. To keep the post-quantum key too, set `VOUCH_KEY_PASSPHRASE`: a new `AgentIdentity` is then saved in an encrypted key file with both keys. Saving keys that do not fit there gives a clear error.
- `agent.verify` checks the post-quantum credentials the agent signed itself, with the keys its identity holds. A credential given as bytes is read the same way. When no key is there to check a post-quantum proof, the answer is not valid, with the reason.
- Traces and logs never show text a caller chose on a refused call. This holds in Python, TypeScript, the Go sidecar and mcp-guard.
  - On a trace, a refused call's action is `<action>`. Its credential id, session id and the caller's DID stay off the trace.
  - On a log line, a refused call shows a short digest of the tool name and the resource, such as `sha256:c9f8123bd2726fc2` for `read_file`. The same text always gives the same digest, so you can still match lines. On an MCP server or a guarded function the digest of the arguments follows, as on an allowed line. An issuer your policy names is shown as written.
  - The detail and the note on a refused log line are in fixed words. For example, a claimed intent that differs from the call shows `intent.action differs`.
  - Allowed calls log the same lines as before, with two small changes in TypeScript. A guarded handler (`requireGuard`) shows the digest of its arguments, never their values. An allowed line cuts a resource longer than 300 characters and shows text that is not plain printable ASCII as `<unprintable>`, so each line stays one line. Python keeps showing printable letters from any language.
  - A guard checks the credential inside its own trace span, with no separate `vouch.verify` span under it. So a refused call leaves one span, and it shows only the fixed words above.
  - mcp-guard now needs SDK 5.4.2 or later, which writes these log lines.
  - If you wrote your own adapter and it has a digest of the call's arguments, pass it as `log_args` (`logArgs` in TypeScript), not inside the resource. A refused line then shows it after the resource digest. In TypeScript, `logDigest` gives the same short digest the log lines use.
  - A guard span's reason is always one of the guard's fixed reasons, or `refused`.
  - With debug logging on, the Go sidecar's `request` line shows a path it does not serve as a short digest. It shows an HTTP method it does not know as `_OTHER`, on the trace too.
  - A signing that fails shows `<action>` on its trace, in Python, TypeScript and the Go sidecar alike.
  - TypeScript puts a credential id or session id on a trace only when it is plain short text, the way Python does.
  - The Go sidecar now puts the reason on the trace of a refused call, in fixed words, and marks a call that failed to sign with `error.type`, the way Python and TypeScript do.
  - A refused heartbeat's trace shows its reason only. The interval, the agent and the session it claims stay off.
  - `docs/observability/opentelemetry.md` shows the rules and how to work out a digest.
- **A path that goes through a link means what it means to your system.** Say `current` is a link to `/srv/app/release`. Then `VOUCH_POLICY=current/../vouch-policy.json` is `/srv/app/vouch-policy.json`, and the list that `vouch revoke` keeps is the one next to it. The same goes for a list that the policy names (`checks.revokedList`), the identity folder (`VOUCH_DIR`), a grant (`VOUCH_GRANT`), `vouch connect`, `vouch run` and the sidecar. Python, TypeScript and Go read such a path the same way. A path can start with `~name/`, as in `VOUCH_DIR=~name/vouch` or `VOUCH_GRANT=~name/grant.json`. In Python and Go that is the home folder of the user `name`, for `VOUCH_DIR`, `VOUCH_KEY`, `VOUCH_GRANT` and a file of SPIFFE bindings. TypeScript can look up only the user it runs as, so for anyone else it asks you to give the full path. If your policy names a list by a path like this, check with `vouch revoke` that it shows the list you mean.
- **The replay store says so when it cannot tell.** The in-memory store forgets a used credential some time after its end. If a server's clock jumps ahead and is then set back, the store cannot tell what was used before. It then refuses calls until every credential it forgot has ended. In Python, TypeScript and Go the reason given is "the replay store could not answer". The agents of the .NET, Java, Swift and C++ SDKs refuse the credential too: their verify gives false. The file that the ROS 2 gate keeps works the same way. Setting a clock back by two minutes or less changes nothing, unless the store is full. The tool governor's in-memory use counter also refuses calls when it cannot tell how often a grant was used. In the in-memory store, a check made for another moment, say "is this still good tomorrow?", forgets nothing the server's own clock still needs. A Go guard whose policy names a Redis store now needs a shared store in code, as in TypeScript.
- **.NET: the dates in a credential are the same in every region.** A credential signed on a computer set to Thailand, Saudi Arabia or Finland checks everywhere. The C++ agent also reads a credential's end time the same way in every region.
- The two checks for a set of proofs now follow the full check's rule: the credential's issuer is a DID, and each proof names it. They are `verify_proof_set` and `verify_dual` in Python, `verifyProofSet` and `verifyDualProof` in TypeScript, and `VerifyProofSet` and `VerifyDualProof` in Go. The robot check for post-quantum credentials, `verify_pq`, follows the same rule in Python. So every language gives the same answer. `vouch.verify`, the guards and the sidecars work as before.
- Does someone other than the issuer sign your document, such as an endorsement or a second signature? The two set checks now say no to that document. Check the signer's Ed25519 proof on its own with `verify_proof` and the signer's key, as before.
- The MCP server's tools that check a post-quantum proof set with the keys your policy pins follow the same rule: every proof in the set names the issuer.
- A SPIFFE binding for a `did:key` agent names the agent's key by its value or as `#key-1`, the two names the full check takes. Python, TypeScript and Go give the same answer. A binding whose proof holds text that is not valid Unicode does not count, and the other bindings in the file go on counting. The bindings the SDKs make already do this.
- Python: a heartbeat, a conformance receipt, an answer to an integration challenge, a record in an agent's history, a governor record and a reasoning caveat need the proof the full check needs. It is made for `assertionMethod`, and it names the signer's key. A `did:key` signer names its key by its value or as `#key-1`. The ones the SDK makes already do this.
- TypeScript: `proofNamesIssuer` answers false for a proof or an issuer whose text is not valid Unicode, as Python and Go do.
- The Go sidecar's log and trace name the proofs each credential carries: one for `/sign`, two for `/sign/hybrid`, or three when the key file holds an SLH-DSA key too.
- Rust: `root_of_trust::verify_identity_chain` runs the full credential check on the action credential you pass, as the other SDKs do. If that credential carries a delegation chain, the chain starts at the pinned root.
- **Exact numbers in signed documents.** A signed document holds whole numbers from -9223372036854775808 to 18446744073709551615. Signing and checking a proof refuse any other whole number, anywhere in the document. Write such an amount as text: `"100000000000000000001"`.
- **The same in every language.** In Python: `build_proof`, `verify_proof`, proof sets, `hash_data` and `content_digest`. In TypeScript: `buildProof` and `verifyProof`. In Go: `BuildDataIntegrityProof` and `VerifyDataIntegrityProof`. And the Rust core, which the C, C++, .NET, Java, Swift and WebAssembly packages call. Decoding a `vouch-passport:` URI reads numbers the same way.
- **Numbers in JavaScript and Go.** A JavaScript number, or a Go `float64`, cannot tell `1e+21` from the whole number it stands for. So there, a whole value from 2^64 up, or below -2^63, is refused. Write it as text.
- **Large floats in Python.** Python does not sign a float such as `1e20` either. Nor does it sign a whole float from 2^53 up whose JSON text is a different whole number, such as `1.2345678901234567e19`, which JSON writes as `12345678901234567000`. Pass such a value as an int or as text. This holds for proofs, `Signer.sign`, new trail entries, robot records, the arguments of a tool call and a new outcome or pacing commitment. The Python guard reads tool-call arguments the same way. A record made with one before still verifies. A float from `1e21` up, such as `1e25`, is signed as before.
- `canonicalize` still takes any JSON number.
- **Exact numbers in records.** An audit trail, a trail export, an outcome claim, a transparency log entry, a reasoned action and a capability refuse such a number too, when they are written and when they are read.
- **Exact numbers in pacing commitments.** A dissent, a redline, a disclosure and a preregistration refuse such a number when they commit to it and when it is revealed. Write it as text. Every other value gives the same commitment as before.
- **Exact numbers in tool calls.** The arguments a tool call signs, and a `resource` template filled from them, refuse such a number, in Python and in TypeScript. This holds when the call is signed and when the guard checks it. `vouch connect`, the LangChain MCP client, the Google ADK plugin and the n8n helper sign the same way. Write such an amount as text. The guard's refusal says what to fix, and never shows the amount.
- **The n8n code node signs each item with `N8NHelper.sign_workflow_item`.** The snippet from `N8NHelper.get_code_node_snippet()` is shorter, and it names each item by its exact data.
- **The Rust readers `nesting::parse` and `jcs::parse_deep` refuse such a number.** They are the readers to use for a document you check.
- **A record belongs to the party it names.** The proof on an outcome commitment or attestation, a human-oversight attestation, a log's tree head, a trail's signed head and a trail export must name a key of the party in `issuer`, `signedBy` or `exportedBy`, and must be made to assert the record. A `did:key` party has one key, so only that key signs for it. For any other party, check the record with that party's own key. The new reasons are `proof_not_by_issuer`, `proof_not_by_signer` and `head_proof_not_by_signer`. `vouch history` holds a signed head to the same rule.
- **A proof that cannot be checked is reported as `proof_invalid`.** `verify_export` and `verify_against_head` give `proof_invalid` for such a proof, or `head_proof_invalid` for the head's. Before, the reason started with `proof_error:` or `head_proof_error:`.
- **Each check takes its own kind of record.** `verify_human_oversight_attestation` is true only for a human-oversight attestation. `verify_export` answers `not_a_trail_export` for anything that is no trail export.
- **A tree head or a commitment is accepted only when its signature was checked.** Pass the key: `log_public_key` for `check_inclusion` and `check_consistency`, and `committer_public_key` for `verify_attestation` with `commitment=`. When that party is a `did:key`, the key in its DID is used when you pass none. For any other party, such as a `did:web`, the answer with no key is now a refusal, never a yes: `log_public_key_required` or `committer_public_key_required`, once everything else holds. A tree head or a commitment with no proof, or with a proof that names another party, is refused either way. `vouch history` still shows such a log receipt as unverifiable (`no_log_key`).
- **Two tree heads must be of one log.** `check_consistency` answers `sth_mismatch` when the old and the new head name another issuer or another `logId`.
- **A Merkle proof is for one position.** `verify_inclusion` in `vouch.crypto.merkle` checks that the proof fits the index it names. Pass `tree_size` as well, and the check settles exactly which leaf of that tree the proof is for. `InclusionProof.from_dict` takes a whole number for `leaf_index`, true or false for `is_right`, and a 32-byte hash for each step.
- **Hashes are read in one form.** A hash in a tree head, a log proof, a Merkle proof or a heartbeat must be written exactly as Vouch Protocol writes it: no padding, no extra characters.
- **`verify_consistency` and `verify_inclusion` for logs are exact about sizes.** A log with no entries has one root. A size or an index is a whole number, so `True` is refused.
- **`AuditTrail.append` checks an entry before it writes it.** The metadata may be 124 levels deep, so every reader can take the entry and its export. The trail keeps its own copy of the metadata, so changing your dict later changes nothing.
- **A trail is read between writes.** Opening, loading or showing a trail waits while another program is adding an entry. A program waits up to a minute for another one to finish with the trail, and then stops with `TimeoutError`, on every system. `vouch history` then marks the trail as failed and shows the rest.
- **`vouch history` shows the whole timeline.** A receipt, a grant or a journal line it cannot read is marked as failed, and every other record is still shown. Times are read the same way on every Python version: a protocol time, or a date with or without a time, read as UTC when it names no time zone. Any other form shows as no time.
- **The flight recorder writes each entry at once.** Pass `buffer_size` to write several at a time. An entry it cannot write, on a full disk for example, is kept and written with the next one. Up to 10,000 such entries are kept, and at most 10,000 wait for a write. Past that, the oldest are dropped, and the log says how many. A value with no JSON form is written as text. When the log is full, only the file is renamed, and each full log gets a name of its own.

**Reputation scores (`vouch.profiles.reputation`)**

- **A signed proof or snapshot counts between its dates.** `verify_reputation_proof` and `verify_reputation_credential` check `validFrom` and `validUntil`. Too early, too late, or with a date that cannot be read, the proof is refused with `(False, None)`. Pass `at=` to check another moment, such as the day you got an old snapshot. One with no `validUntil` has no end. The two clocks may differ by 30 seconds, as elsewhere in the SDK. Pass `clock_skew_seconds=` to choose from 0 to 120. `evaluate_reputation` gives a snapshot the same 30 seconds, so the two agree.
- **A proof of the wrong shape shows nothing.** A signed proof whose subject or statements are of the wrong kind is refused, and the check never stops with an error. A predicate in a proof holds only when `satisfied` is `true`.
- **A store that cannot answer says so.** Reads raise `ReputationStoreError` when Redis is away, or holds a value the store did not write. An unknown score is never shown as a neutral one. Import the error with `from vouch.profiles.reputation.engine import ReputationStoreError`.
- **Redis clients made with `decode_responses=True` work in full.** Fading, the number of actions and the success rate are there for them too. A score with a fraction is saved in plain digits, so it reads back.
- **The memory store counts every change.** Changes that arrive at once, from tasks or threads, are all counted.
- **A slash or boost must be a finite number.** Infinity, NaN, or a whole number too large for a float is refused with a `ValueError`, and nothing is saved. An amount that is not an int or a float, such as `True` or a fraction object, is refused with a `TypeError`. A slash or boost with a fraction, such as 2.5, works.

**The Pacing Profile (`vouch.profiles.pacing`)**

- **Compute custody adds up everything it admits.** Threads may share one `AdmissionController`. The ceiling for one workload covers all the parts admitted under its `workload_id`, and `admitted` holds their total. A mandate with a ceiling that is not a whole number admits nothing, and every workload is refused with `malformed_mandate`. `compute_mandate` refuses a ceiling below zero.
- **Keep the custody total over a restart.** Save `tally` and `admitted`, and pass them to the new `AdmissionController`, so the total carries on. Saved totals of the wrong shape, or that do not add up, are refused with a `PacingError`.
- **The pace in force does not depend on the order of a list or on a clock that was set back.** When several records carry one epoch number, `select_epoch` uses the faster rate for each class, over the wider scope. If none of them is the fastest in every class, it gives back one new record that joins them, and the same set of records gives the same record in any order. The record you pass as `last_accepted` stays in force until a higher number replaces it. A `last_accepted` that is not a pace record is refused with a `PacingError`.
- **Check each pace record before you pass it on.** Run `verify_epoch` on every record, then `select_epoch`. A joined record is not one the holders endorsed, so `verify_epoch` cannot check it again. Keep the originals and their endorsements if you want to check again after a restart, and pass the joined record back as `last_accepted`.
- **A rate that cannot be read stays refused.** When one of the records with the same number has a rate that is not a finite number, zero or more, the answer of `select_epoch` carries no rate for that class, and `effective_lambda` raises a `PacingError` for it, as it does for that record alone.
- **A grant has no standing before it starts.** `effective_standing` is 0.0 before `anchored_at`. `check_load` refuses a load before `anchoredAt` with the reason `not_yet_anchored`, whatever the threshold table says.
- An observation that lies more than `max_age_seconds` in the future counts as stale in `effective_lambda`.
- **Equal values share a place.** When the highest value belongs to several participants, `evaluate_predicate` gives `None` as the result and names all of them in `tied`. An ordering lists equal values by name, with a gap of 0.0, and `tied` says which places are shared. Every predicate uses one meaning of equal: two values that agree to 12 decimal places.
- **A new sign-of-life chain has not lapsed.** `LivenessChain` lapses after a sign of life and then silence. If your service restarts, save `commitment` and `last_seen` and pass them back, or the new chain never lapses. To count from the day of the registration, start it with `LivenessChain(last_seen=registered_at)`. A sign of life with an earlier time leaves `last_seen` where it is. `last_seen` may come back as the text you saved, such as `last_seen.isoformat()`.
- **A sign of life is dated by your own clock.** Give `pulse` the time your service got it. A time with no timezone, or one more than two minutes ahead of the clock, is refused with a `PacingError`, and the chain stays as it was. A chain cannot start with a `last_seen` that far ahead either.
- **Threads may share one `NonceLedger`.** `authorize_step` checks the ratio and the class floors against what the ledger holds at that moment, and spends the receipts in the same go. The authorization states those live amounts. When another step has spent part of the same receipts in between, a step that the rest no longer covers is refused with a `PacingError`, and nothing is spent.
- **Keep the nonce ledger over a restart.** Save `remaining` and `consumed`, and pass them to the new ledger, so a spent receipt stays spent. A saved or spent amount that is not a finite number, zero or more, is refused with a `PacingError`. Spent receipts that are not a list or a set of keys are refused too. A saved amount counts for the receipt's own measure at most.
- **A chain of artifacts can be any length.** `human_distance` measures it, and gives the same number for every order of the parents.
- **A robot moves only inside limits it can read in full.** The robot scope check now refuses a scope with a member it does not know, a scope that sets no limit, and anything that is not a plain scope, such as a whole signed credential. For example, `check_physical_action({"maxForceNN": 20, "maxSpeedMps": 0.5}, action)` now gives `ok=False` with the reason `scope_malformed: unknown member "maxForceNN"`. This is the same in every language.
- **A robot action must say every value its scope limits.** If the scope limits force, speed, zones or shift times, an action that leaves that value out is refused, for example with `field_missing: zone`.
- **An action that does not say whether a person is near is checked as if one were**, so the lower speed limit for moving near people applies. This now works the same way in Python, TypeScript, Go, Rust, the ROS 2 gate, the MCP tools and the JSON calls the other languages use, for single checks and for motion summaries. In the MCP tools and the JSON calls, `"nearHumans": null` counts as not saying. What to do: to say no person is near, pass `near_humans=False` in Python, set `near_humans: Some(false)` in Rust, set `NoHumansNear: true` in Go, or send `nearHumans: false` in TypeScript and JSON. In Python, `PhysicalAction`, `MotionCollector.record` and the ROS 2 `ProposedAction` now leave `near_humans` as `None` unless you set it. In Rust, `near_humans` on `PhysicalAction` and `MotionSample` is now an `Option<bool>`, so leaving it out stays different from saying no. `None` counts as near. In Go, `PhysicalAction` and `MotionRecord` have a new `NoHumansNear` field. The ROS 2 gate's black box writes `nearHumans` as null when the planner did not say. For example, `PhysicalAction(speed_mps=3.0)` against `{"maxSpeedNearHumansMps": 0.1}` is now refused, and `PhysicalAction(speed_mps=3.0, near_humans=False)` is allowed.
- **A door or machine grant limited to one zone works only in that zone.** The robot's access request can now name its zone (`zone=` in Python, `zone` in TypeScript, `Zone` in Go). A grant with a zone allows only a request from that same zone. What to do: if you use grants with a zone, add the robot's zone to each access request, for example `build_access_request(..., zone="bay-4")`. A request that names no zone is refused by a zoned grant.
- **A hand-over counts as safe only against both a force limit and a speed limit.** A scope that limits only one of them, or only zones or times, never marks a hand-over as inside the safe envelope.
- **Every other robot check reads its limits the same way.** Leases, geoscoped grants and their regions, shift and time windows, the handover envelope, the kinematic envelope, autonomy schedules, wear and the conformance profiles all refuse a limit they cannot read in full. An operating domain must limit at least one thing.
- **Signed grants hold only the fields they define.** A geoscoped grant may hold only `id`, `grantId`, `region`, `physicalScope` and `parentGrantId`, and an access grant only `id`, `resource`, `operations` and `zone`. A grant with any other field does not verify, and a geoscoped grant subject with any other field permits no move.
- **A robot check stops when its request holds a name it does not read.** So a misspelt pin or limit stops the call with the name, instead of being skipped. For example, `"subjectDID"` in place of `"subjectDid"` when checking a scope credential, `"robotDID"` in place of `"robotDid"` in the signed action check, or `"scopee"` in place of `"scope"` in a motion summary or a hand-over. This holds for every call of the generic robotics call that .NET, Java, Swift, C, C++ and WebAssembly use, and so for Python, TypeScript and Go too.
- **In TypeScript, a limit set to `undefined` is refused the same way as Python's `None`.** A member set to `undefined` inside a scope, a domain, an envelope or any other limit goes to the shared core as `null`, for a plain object or a class instance alike. So `checkInDomain({maxSpeedMps: undefined, allowedZones}, observed)` is refused with `domain_malformed: maxSpeedMps`, the same as in Python. An option you leave out of a call is still left out.
- **In TypeScript, a motion collector given `null` as its scope counts every sample as outside the limits.** Leave the scope out for "no scope". `record({nearHumans: null})` now counts as not saying, so the sample is checked as near a person, the same as Python's `None`.
- **Building a scope, a lease or a grant stops with the reason when its input cannot be read.** A scope with no limit or an unknown limit stops the build. So does a parameter the builder does not know, such as `maxForceNN`, `zonee` or `validUntill`, in every language. A lease also needs a start and an end time it can read. In Python it raises `RoboticsError` for a bad scope. The ROS 2 `build_scope_credential` helper stops the same way.
- **An operating domain needs to see where the robot is.** If the domain limits zones, an observation with an empty zone list counts as not observed.
- **A re-issued credential keeps every field of the original**, so a limit cannot be dropped in a re-issue. Each kept value must be the same JSON value, so `true` never stands in for `1`. A number is the same value however it is written, so `100` and `100.0` match, and a credential read back from its stored form still matches. Python now asks the shared core, the same as every other language.
- **An autonomy schedule step holds only its staleness limit and its scope.** A limit placed on the step itself, outside its scope, is refused when you build it.
- **Heartbeat motion summaries say whether they were checked.** The summary now has `scopeChecked`. It is true only when the samples were checked against a scope the check can read in full. Only a checked summary with at least one sample counts for the ISO/TS 15066 monitoring requirement. The shared core now judges every sample in Python, TypeScript and Go, so the summary is the same in each, however many samples the interval holds.
- **Grant narrowing needs two real grants.** `attenuates_grant` now answers yes only for two grant credentials that each name a resource and their operations.
- **The MCP robot check says why a signed scope cannot be used**, for example a scope that sets no limit, or how many members it has that the check does not know.

### Fixed

- **`vouch init` explains an old identity.** For an identity made before 5.0 it now prints one plain message and the command that makes it again.
- **`vouch.verify` answers when it has no ML-DSA key.** In Python, it used to raise an error. Now it returns a result that says "no ML-DSA key to check the post-quantum proof with".
- **A wrong size of ML-DSA key is named.** A guard now says which two sizes differ, for example "the ML-DSA proof is ML-DSA-65 and the issuer's ML-DSA key is ML-DSA-44".
- **Publishing to npm no longer moves `latest` the wrong way.** A test version such as `6.0.0-rc.1` now goes out as `next`, and a version older than the current `latest` is refused.
- **A slow job counter no longer refuses a call it counted.** A guard waits up to its `timeout` for the vitals service's count. An answer that took more than 5 seconds, still within that wait, was refused as stale, with the slot already used. Now the guard checks the answer for the time it came. For example, with `VitalsJobStore.of(url, card, timeout=15)`, a count answered after 7 seconds is taken. This is the same in every language.
- **A vitals service keeps answering while a freeze is written.** Lifting or reading a job pass freeze waited for the disk on the service's main loop, so every other request waited too. Now that work runs on its own, and heartbeats and counts go on meanwhile.
- **The signing sidecar's `/health` counts only heartbeats the vitals service took.** A send that failed no longer counts as a beat, or moves `lastBeatAt`.
- **Ctrl-C at the "Create one now?" question stops the program at once.** Before, in a program with more than one thread, Ctrl-C could wait until the question's minute ran out.
- **The job card's look-alike warning reads right.** A full stop or comma after an address ("email asha@acme.com.") is no longer read as part of the domain, and the warning is a whole sentence: "Check the title: it names the domain ..., which only starts like a familiar one."
- **Java: a hooked check reads the peer certificate the same way as a normal check.** `TaskGrantGuard` and `InputLevels` use this check.
- **Python reads a sealed amount in one form only, like the other languages.** In the pacing profile, a sealed amount or its secret written with padding or an extra zero in front is refused. Before, Python read it and the other languages did not.
- **`Signer` now reads a key file.** Before, `Signer(private_key=open("agent.key.json").read())` failed, because it only took a JWK. Now it takes the key file that `vouch init` or the MCP demo setup writes, for example `Signer(private_key=Path("agent.key.json"))`. Given the path, it refuses a file that other users can read or change, and says to run `chmod 600`. You can leave `did` out, since the key file names it. If the file holds a post-quantum key, `sign_post_quantum` signs with it.
- `vouch run` no longer says that the process watching the agent ended early when some other process on the machine simply finished while it was looking.
- **A rule written in Go can leave part of what it allows out**, with `policy.WithExcept("reports/private/**")`. Python already had this, and TypeScript code now type checks when you write `except`.
- **The C++ build script works on a fresh copy.** It makes the `lib` folder itself.
- **Reading an agent's history works on a drive with no file locks**, such as some network shares, in Rust, Go, .NET, Java, Swift, C and C++. Before, these said the audit trail could not be read. Python and `vouch history` already read it.
- **The Rust core's tests pass on Windows.** A few tests expected Linux paths or Linux maths libraries. One example in the core's README no longer saves a test key in your own `~/.vouch` folder.
- **The Rust examples no longer leave a `vouch-audit.jsonl` file** in the project folder when you run them as tests.
- **Go now says why `PinnedDID` cannot check a signed scope.** A scope is someone's say over your robot, so the check needs the signer's key. Its name alone is not enough. Every language refuses this. Go now adds what to pass: `BareKey(key)` or `KeyFor(did, key)`.
- **`delegate` stops a grant with a `*` in it, in every language.** In a grant, `*` is an ordinary character, so a grant for `reports/**` would not cover `reports/q3`. Wildcards belong in policy rules. A grant already covers everything under its resource, so `delegate` now refuses and says what to grant instead: `reports`. `vouch delegate` says it in the same words.
- **A grant with a `*` made some other way now says why it covers nothing below it.** Signing under such a grant still fails, and the refusal now explains that `*` is an ordinary character in a grant.
- **Refusals in the .NET, Java, Swift and C++ SDKs no longer start with `json error: `.** You now see only the words, such as "* means nothing special in a grant: wildcards belong in policy rules". Text that cannot be read as JSON starts with `json: `. If your code looks for `json error: ` in a message, look for the words instead.
- **A refusal now reads the same in Python, TypeScript and the native SDKs.** The core takes `json error: ` off before any language sees the text. Before, Python and TypeScript took it off themselves, and text inside a request that could not be read as JSON lost its `json: ` start there. Now it starts with `json: ` in every language.
  - The other kinds go too: `crypto error: `, `invalid did: `, `invalid multikey: `, `unknown multicodec prefix: ` and `threshold signing error: `. Before, Go, .NET, Java, Swift and C++ showed some of them. For example, a weak key is now refused as "Ed25519 public key is a small-order point" everywhere. A key or signature of the wrong length still says `invalid key length: ` or `invalid signature length: `, because the words alone would not say what is wrong.
- **The help guide explains the `*` refusal** and what to grant instead. Its `help` now says to leave the star out.
- **In .NET, Java, Swift and C++, every error still says what to do next.** An error with no advice of its own carries one general line.
- **A badly formed motion digest or safety summary is refused in plain words,** without `json error: ` in front. The warning that a decision cannot be recorded drops it too.
- **Java: `RootOfTrust.generateDidKeyIdentity()` now gives an `AgentIdentity`,** like the other languages.
- **Rust: `CallOptions` and `CallError` can be imported from `vouch_core::sdk`,** next to the other call types.
- **An `AgentIdentity` can give its copies their own identity.** In Python, `issue_replica_identity(agent, ...)` stopped with a `TypeError` when `agent` was an `AgentIdentity`. It worked only with a `Signer`. Now both work, for example `issue_replica_identity(AgentIdentity(), action="read", target="crm", resource="customers")`.
- **TypeScript takes an `AgentIdentity` for its copies too.** `issueReplicaIdentity(agent, ...)` worked with an `AgentIdentity`, but TypeScript showed a type error for it. Now it is accepted, as the help pages show.
- **With `--lapse-requires-reset`, a lapsed heartbeat session waits for your reset.** Use it with `--session-lineage enforce`. A session that stays quiet for too long now counts as lapsed even if no late heartbeat arrives. It stays that way until you clear it with `POST /reset`, also after the vitals service restarts. A session that was still beating at the restart goes on as before. Agents you list in `heartbeat.vitalsService.agents` always have room. New agents you did not list are turned away while the room for them is full of lapsed sessions. To clear all of those at once, send `POST /reset` with `{"unlisted_lapsed": true}`.
- **The sidecar's DID document lists every key it signs with.** Before, a post-quantum signature from a sidecar without `signing.hybrid`, or an SLH-DSA signature, used a key the document did not list.
- **You can see that a guard let a call through.** In a Python program that sets up no logging, a guarded function showed a line for each call it turned down and nothing for the calls it let through. Now the first call it lets through shows one line too, with how to see every one: `logging.basicConfig(level=logging.INFO)`. This happens only when the program set up no logging at all. A program that adds a log handler or sets a log level sees no change, and so do MCP and HTTP servers.
- **Signing outside a grant says what went wrong in plain words.** Before: `Delegation violates resource-narrowing rule: child resource 'payroll/q3' is not a sub-resource of parent 'reports'`. That sentence still comes first, word for word, so code that looks for it still finds it. Plain words follow: `You asked to sign for 'payroll/q3', and the grant you sign under covers only 'reports'. Sign for a resource inside the grant, or ask whoever gave you the grant for a wider one`. Asking for another action reads the same way. The code is still `scope_exceeds_parent`. This is the same in every language.
- **The MCP signer and the sidecar say which policy file they read.** At start, each prints the file and how it was found. Both look first at `--policy`, then at `VOUCH_POLICY`. After that, the MCP signer reads your own policy (`~/.vouch/policy.json`), and the sidecar reads `vouch-policy.json` in the folder it starts in. To have both read one file, name it with `VOUCH_POLICY`. When the MCP signer sees a `vouch-policy.json` in its folder, it says so, with the `--policy` line that uses it. It still does not read that file by itself, because a folder your editor opens can be someone else's project. When the sidecar finds no policy and you have your own, it says how to use that one.
- **The sidecar says how to send the JSON header.** A request without `Content-Type: application/json` still gets status 415, which keeps a web page's form posts out. The answer's first line is the same as before. The next lines say to send that header, with a `curl` example for the address and path this sidecar uses (a token, when needed, shows as `$VOUCH_SIDECAR_TOKEN`).
- **The first `vouch revoke` says plainly what it made.** It names the new revoked list file and where it is. If you had a revoked list before, it gives the one command that keeps using that list, with the new entry moved into it: `vouch revoke --list OLD-LIST.json`.
- **`vouch policy init --root` names who signs the grants.** It said "as the company named above", even when the root was a DID. It now names the root itself.
- **A used credential stays used for every guard that shares a store, whatever clock skew each one allows.** You can run several guards or verifiers on one replay store, each with its own clock skew. A credential used at one of them is now refused as already used at all of them, for as long as any of them could still accept it. For example, a guard with no skew and a guard with 120 seconds of skew now agree. The store keeps each credential until its end plus 120 seconds (the largest clock skew allowed), whatever skew the guard uses. This is the same in Python, TypeScript and Go. The C++, .NET, JVM and Swift SDKs get it from the shared core in this release.
- **`replay_expiry` (Python) and `replayExpiryMs` (TypeScript) give that same time.** They return the credential's end plus 120 seconds for any clock skew you pass. The skew must still be from 0 to 120.
- **Tools that share a store also share one call count, whatever clock skew each one allows.** The count of calls under a task grant is now kept until the grant's end plus 120 seconds and one more minute.
- **Vitals services that share one session store agree on how long to keep a quiet session.** In Python, several vitals services can share one `MemoryHeartbeatStore`, each with its own clock skew. The store now keeps a quiet session for the longest time any of them needs, whatever order you build them in. So a heartbeat sent a second time is refused at every one of them.
- **Heartbeat sessions recover by themselves after a pause.** Say an agent's computer sleeps for five minutes, and its vitals service answers that the session lapsed. `HeartbeatScheduler` now starts a new session that follows the old one, and the next heartbeat gets a live pass again. This already worked with a quorum. Now it works with one vitals service too.
- **An agent that does a lot between two heartbeats keeps its session.** One heartbeat reports up to 10,000 actions, and the rest go into the next one. Before, more than 10,000 made each heartbeat too big for the vitals service, again and again. Actions that wait are kept as short hashes, and none is dropped. Past 40,000 waiting, the session logs a warning: record fewer actions, or send heartbeats more often.
- **A clear message when a heartbeat names no vitals service.** Most vitals services take only heartbeats that name them. The answer from `vouch vitals` now lists the names to put in the heartbeat's `audience`, and the scheduler's error says to set `audience` on the session.
- **Pass a policy with rules, and `vouch.verify` checks the call against them, as a guard does.** A call the rules don't allow is refused, with the reason. For example, under rules that allow only `read` on `customers/**`, a signed `delete` gets "no matching rule". Under rules, the credential must name the policy's `target` when the policy names one. A credential that leaves out its action, target or resource is refused under rules. So is a resource with `*` in it, unless it is all of a tool's arguments. A rule whose freshness tier needs a live session, a fresh intent seal or an authority check refuses too, because only a guard sees those. The signature is checked first, and a credential the rules refuse is not used up. `vouch verify --policy FILE` gives the same answer. A policy with no rules gets no rule or target check.
- **With a policy, `vouch.verify` accepts a delegation grant only when you check it as a grant.** A grant hands permission to another agent, which then signs its own credential for each call. So a grant is never the credential for a call. Under a policy, `vouch.verify` refuses a grant unless you pass `as_grant=True`, as a guard reading that policy does. The MCP signer's verify tool checks a grant as a grant, and its answer names the delegatee and says the grant is not a credential for a call. When you give it `expected_action`, `expected_target` or `expected_resource`, it refuses a grant.
- **With a policy, `as_grant=True` in `vouch.verify` takes a delegation grant and nothing else.** A credential that is not a grant is refused there. With `as_grant=True`, the policy checks who signed the grant and its signature. When the policy has rules and names its `target`, the grant must name that same target, or no target. Rules that allow nothing refuse every grant. The policy's rules apply to each call made under the grant.
- **`vouch verify --policy FILE` holds a grant to the policy, as `vouch.verify` does.** The size limit and `requireResource` now apply to a grant and to each grant of a grant chain, where before they applied only to a call.
- **A grant may last longer than a call.** Under a policy, `vouch.verify(grant, as_grant=True)` and `vouch verify --policy FILE` no longer hold a grant to `maxLifetime` or `chain: required`. A grant is often made for a day or more, and the first grant of a chain carries no chain. A guard reads it the same way. Each call made under the grant is still held to both.
- **`vouch connect` signs at most three rounds for each call it starts.** On the newest MCP a server can answer a call with a question. The call then goes again with a new credential. Each call it starts adds at most three such rounds. Identical calls that the server gives the same request state share them. If the server asks for more, the client gets an error that says so.
- **A guarded tool that takes arguments needs a template that names one.** A template says what a call acts on, such as `resource="calendar/{event}"`. Without a `{name}` in it, one credential would cover every call to the tool. So the guards refuse every call with arguments to such a tool, in Python and in TypeScript. Guarded functions refuse such calls too: `require` and OpenAI's `check_tool_call` in Python, and `requireGuard` in TypeScript. `vouch connect` and `SignEachCall` don't sign such a call when the server publishes the template. A template you choose yourself is signed as you wrote it. Your server still starts, and the log names the tool and shows a template that works. In a method, `self` and `cls` don't count as arguments. An HTTP route guard whose template names none of the route's path parameters logs a line that says so.
- **A template fills in one name, never a pattern.** A rule reads `*` as "any text". So when a value put into a template holds `*`, the call is refused, and the message says which argument holds it. A `resource` function whose result holds `*` is refused too. This holds in `vouch connect`, `SignEachCall` and every guard, in Python and in TypeScript. A tool that signs all its arguments takes such a value as before.
- **A credential names only whole numbers the Rust core reads exactly.** Those are the numbers from -2**63 up to 2**64 - 1. `vouch connect` and `SignEachCall` do not sign a call with a number outside that range in its arguments, and the Python guard refuses such a call. This holds whether the tool signs a template or all its arguments.
- **What a guard says to sign comes first in a tool's `_meta`.** If a tool's own `_meta` names what to sign, the guard's entry takes its place, in Python and in TypeScript. The tool's other `_meta` entries stay as they are.
- **`Policy.to_dict()` keeps whether a policy has rules.** It writes a `rules` section only when the policy has one, so a policy read back from it means the same.
- **The Go policy loader gives the same message as Python for a very large number.** It shows the number as the file wrote it, and says it is out of range where an integer goes.
- A credential that ends while it is being checked is refused. A check can take a few seconds, such as when it looks up a key or a list on the web. If the credential's time runs out in those seconds, the answer is no. The same goes for anything the check depends on, such as a grant above it or a status list. This holds in Python, TypeScript and Go. The ROS 2 gate does the same when it reads grant status lists. The C++, .NET, Java and Swift agents also say no to a credential that has ended by the time it is marked as used.
- **The FastAPI guard needs FastAPI 0.115.3 or newer.** `vouch-protocol[fastapi]` now asks for FastAPI 0.115.3 and Starlette 0.40 or newer, and the `vitals` and `media-server` extras ask for FastAPI 0.115.3 and uvicorn 0.26 or newer. With these, a route in a mounted app, or behind uvicorn's `--root-path`, sees the whole path the client asked for, and a mounted app gets the rest of the path its mount matched. With an older Starlette, `RouteGuard()` stops at once and prints the command to fix it: `pip install -U "fastapi>=0.115.3"`.

### Fixed

- **The web guards read the address the router uses.** The FastAPI guard takes a request's path and query from the request line, the same ones the router reads. The FastAPI guard and the TypeScript `checkRequest` accept only a plain host and port in the Host header, such as `api.example.com`, `127.0.0.1:8080` or `[::1]:8080`. A request with any other Host header is refused as `invalid resource` before the route runs. In TypeScript, the request's URL must also name the same host as its Host header, unless the route names its resource with a template.
- **The Host header must be in lower case.** Both web guards sign the Host header exactly as it was sent, and refuse one with an upper-case letter, such as `API.example.com`, as `invalid resource`. Browsers, Node's `fetch`, wget, httpx and requests send the host in lower case. Some clients, such as curl, Go, Java and Python's urllib, send it as it is written in the URL, so write the URL with a lower-case host. The same goes for these forms: an IPv6 address must be in its short form (`[::1]`, not `[0:0::1]`), and an IPv4 address must be four numbers from 0 to 255 (`127.0.0.1`, not `127.1` or `0x7f.0.0.1`). A name part that starts with `xn--` must be a valid encoded international name, as `xn--caf-dma` is for `café`. The TypeScript guard follows the full rules for international names here, so it refuses a few rare ones that the Python guard accepts.
- **The port in the Host header must be written the plain way.** Both web guards refuse a port with a leading zero (`:080`), a port of 0, and the scheme's own default port written out (`:80` on http, `:443` on https), as `invalid resource`. So `Host: api.example.com:443` on https is refused; send `Host: api.example.com`. Some clients keep a port that is written in the URL, so leave the default port out of the URL. An upper-case host, a port with a leading zero and a written-out default port each get a detail that says what to send instead, such as `the request's Host header must be in lower case`.
- **A GET or HEAD with a body is refused.** On a route that signs the body for POST, PUT, PATCH and DELETE (the default), both web guards refuse a request with another method, such as GET, HEAD or OPTIONS, when it carries a body: a `Content-Length` other than 0, a `Transfer-Encoding`, or any byte of a body, which HTTP/2 and HTTP/3 can send with neither header. A credential for such a request covers no body, so send it without one. An empty body stays readable by the route. A route that names its own resource, or that sets `bind_body=False` (`bindBody: false` in TypeScript), does not look at the body, as before.
- **A path or query that could be read two ways is refused.** Both web guards refuse a request whose path has a `.`, `..` or empty piece (`/a/../b`, `/a//b`), or whose query has a `.` or `..` piece (`?dir=..`, `?next=/../x`, `?file=..%2Fb`), as `invalid resource`. They read the path and query as the app does, with escapes decoded, and look for these pieces as the rules do, so a look-alike dot counts, and so does a dot written as an escape twice, such as `%252e`. A request whose escapes do not spell UTF-8 text is refused the same way. Browsers, curl and the common HTTP libraries remove dot pieces from a path before they send it, so ordinary requests pass. A query such as `?next=/home`, `?v=1.2` or `?range=1..5` passes too.
- **Both web guards sign the same path and query.** The FastAPI guard and the TypeScript `checkRequest` sign the path and query the client sent, in one form: each escape in upper case, an escaped letter, digit, `-`, `.`, `_` or `~` written plain, and a space, a quote or a letter outside ASCII written as an escape. So a client that sends `/files/my report`, `/files/my%20report` or `/files/my%20%72eport` signs `GET https://api.example/files/my%20report`, and one that sends `/files/café` signs `GET https://api.example/files/caf%C3%A9`. `http_resource` in Python and `httpResource` in TypeScript write a URL that way and leave out its fragment. So one rule serves both guards, and a request signed with either SDK passes either guard. In TypeScript, a path with an escaped letter, such as `%61`, now passes and is signed as `a`.
- **TypeScript: a URL with a `#` is refused.** `checkRequest` refuses a request whose URL holds a `#`, even with nothing after it, as `invalid resource`. Clients do not send the part after `#` to a server.
- **TypeScript: a URL that cannot be read gets a refusal.** A request whose URL cannot be parsed, such as one built from `Host: xn--a`, is refused as `invalid resource` with the answer 403.
- **TypeScript: a body that did not reach the guard is refused.** When a route signs the body and the request's headers say it carries one, while the `Request` holds none, `checkRequest` refuses it as `invalid resource`, with the detail `the request's body did not reach the guard`. This happens when code in front of the guard reads the body and passes none on.
- **TypeScript: the Express example covers routers and bodies.** The guard compares paths with case, so turn on case-sensitive routing for the app, `app.set('case sensitive routing', true)`, and for each router, `express.Router({ caseSensitive: true })`. The example also reads the body with `express.raw()` and passes its bytes on, so a POST that signs its body is checked against that body. Put that raw parser before any other body parser, such as `express.json()`. It stops at 100 kB unless you raise its `limit`.
- **FastAPI: which path to sign.** The signed path is the whole path the client asked for, also in a mounted app, in the one form above. It must decode to the path the router reads. An escaped `/`, `?` or `#` stays escaped, so a client that sends `/files/a%3Fb` signs `GET https://api.example/files/a%3Fb`, which no rule can allow. A route whose `resource=` is a function refuses a request whose `request.url` reads another path or query than the router's, such as one with `%3F` in its path.
- Path rules now read a web address in two pieces: its path, and its end from the first `?` or `#` (the query or fragment). Each piece is matched on its own, so a `*` or `**` in the path of a rule never reaches into the query. For example, `GET https://api.example/files/*.pdf` covers `/files/a.pdf`, and the `.pdf` must end the path itself. Names that are not web addresses, such as `slack/#general`, work as before.
- A rule with no query that ends in `*` or `**` covers any query and fragment. So `GET https://api.example/items/*` covers `/items/5?page=2&size=10`. Any other rule with no query covers only addresses with no query and no fragment: `GET https://api.example/report` does not cover `/report?x=1`. To allow any query there, write `GET https://api.example/report?**`. A rule part like `items*` covers no query either.
- A `/` at the end of a web address's path counts. `GET https://api.example/api` and `GET https://api.example/api/` are two different addresses, and a rule for one does not cover the other. A rule for `GET https://api.example/api/**` covers both. A rule for `GET https://api.example/api/*` covers `/api/x`, but not `/api/`. Names work as before: `reports/` is still `reports`.
- A web address with a `.` or `..` part is refused: in its path, as its host or user name, or anywhere in its query or fragment. In a query a part ends at `/`, `&`, `=`, `;`, `#` and `?`. So `https://api.example/a/../b`, `https://..:443/x`, `?file=../b`, `?next=/..&a=1`, `?dir=..` and `?x=..&y=.` are refused, while `?v=1.2` and `?range=1..5` still work. Browsers and HTTP clients clean the path before they send it, so ordinary requests do not carry such parts.
- A name that is not a web address is refused when it holds a `.` or `..` part after its first `?` or `#`, or one written with percent-encoding or a backslash anywhere. For example, `reports/a#b/../c` and `files/#a/%2e%2e/b` are refused. A `?` or `#` written `%3F` or `%23` counts too. Names like `slack/#general/msg1`, `reports/q3#draft` and `docs/a?b/c` work as before.
- A rule that ends in `?.../**`, such as `GET https://api.example/items?page=2/**`, still loads. The `/**` is dropped, so the rule allows only that exact address, and a one-time warning says so. Older versions of `vouch policy init --resource` wrote rules this way. To stop the warning, remove the `/**` from the rule.
- A web address in a rule or a call is read only in one form: `scheme://host/path?query#fragment`, with an optional method word and one space before it. A method word is a letter, then letters, digits, `_` and `-`, such as `GET` or `M-SEARCH`, and a rule may write `*` or `**` there for any method. Text that looks like a web address but is written another way is refused, such as `https:/host/x`, `https:///x`, `https:\\host\x`, two spaces after `GET`, or a `/` before `https://`. A rule written that way stops the policy from loading, and the error says what is wrong and what to write instead, such as `its port is not a number; write it as digits, as in :8443`. A drive letter, as in `C:/reports` or `C://reports`, is still a plain name.
- A web address's host is a name or an IPv6 address in brackets, with an optional port number, as in `api.example.com`, `bücher.example:8443` or `[::1]:8080`. A name holds letters and marks that Unicode 15.0 has, digits, `.`, `-`, `_` and `~`. For a newer letter, write the host in its `xn--` form. Anything else in the host is refused, such as `%`, `;` or a space, and so is a port that is not a number, as in `api.example:80x`. For `http`, `https`, `ws`, `wss`, `ftp` and `file`, a user name before the host is refused, and only `file:///` may have an empty host. A rule may write `*` in the host and the port, as in `https://*.example.com:*/**`.
- A web address is refused when it has a backslash anywhere, or `//`, `%2F`, `%5C`, `%3F` or `%23` in its path. So `file:////server/share` and `https://api.example//a` are refused. A `..` written `%2e%2e` or `..%2F` after the `?` is refused too, so `?file=..%2F..%2Fetc` is refused, while `?redirect=https%3A%2F%2Fexample.com` and `?x=/y//z` still work.
- A web address whose path holds an encoded slash, `%2F`, is always refused, so no rule can allow one. For example, `GET https://git.example/projects/group%2Fproject` is refused whatever the rules say.
- A part counts as `.` or `..` when it is one before its first `;` (plain or written `%3B`), or when it has spaces, tabs or `+` after it, also when they are written encoded, as in `..;`, `.. ` or `..%20`. Look-alike dots and slashes, such as the wide `．` and `／`, count as `.` and `/`, and so do a few more signs that some tools turn into a slash, such as `∖` and `¥`. Names like `reports/a;b`, `reports/a b`, `reports/a%20b` and `reports/¥100` work as before.
- A web address that ends with a space is refused.
- A part with spaces, tabs or control characters on either side of its dots counts as `.` or `..` too, as in `.. `, ` ..`, `..%0A` or `..%00`, in a rule and in a call. So does a part that is one once its escapes are decoded a second time, as in `..%2500`. The fullwidth `；` and `？` count as `;` and `?`, so `files/..；/secret` is refused.
- A web address that holds a control character written as an escape, such as `%0A` or `%00`, is refused. So is one that holds `%252e`, `%252f` or `%255c`. A rule like that stops the policy from loading.
- When a rule's query names a key, as `GET https://api.example/u?user=alice&**` does, the call's query must have that key exactly once, so the rule does not cover `?user=alice&user=bob`. Keys are compared in their one form, so `%75ser` is `user`. A rule of `?**`, or one with no query, still covers repeated keys.
- In a path, a `*` inside a part stops at `;` and `%3B`, as it does in a query. So `GET https://files.example/docs/*.pdf` covers `docs/report.pdf` and not `docs/secret.txt;.pdf`.
- A host pattern made of parts, such as `*.*.*.*`, does not cover an IPv6 address in brackets, such as `[::ffff:10.0.0.7]`. A host of `*` alone still covers any host, and `[::1]` covers `[::1]`.
- The method word is read in upper case, in rules and calls alike. So a rule for `get https://api.example/**` covers `GET https://api.example/x`.
- For `http`, `https`, `ws`, `wss`, `ftp` and `file`, a host that ends in a number must be four numbers from 0 to 255 with no leading zeros, as the web guards sign it. A rule for `https://127.1/**` stops the policy from loading, and the error says `write 127.0.0.1`. A rule may still write `*` for whole numbers, as in `https://10.0.0.*/**`.
- A resource or rule longer than 16384 characters is refused, so a long one can never slow a check down.
- To find a `.` or `..` part, the rules decode every escape first, as UTF-8. So a look-alike dot or slash written as an escape counts, as in `files/%EF%BC%8E%EF%BC%8E` (two wide dots), and so does an escaped `+` after the dots, as in `..%2B`. A resource or rule with an escape that does not spell UTF-8 text, such as `files/%FF`, is refused, and a rule like that stops the policy from loading. An escaped letter, as in `caf%C3%A9`, works as before.
- In a name, a part that is `.` or `..` up to a `?` or `#` counts as a `.` or `..` part, plain or written `%3F` or `%23`, as one up to a `;` already did. So `reports/..?x`, `reports/..%23x` and `reports/a/..#/b` are refused. `reports/a?x` works as before.
- A `*` in a rule's host stands for one part of the name, between dots, and never for an empty one. So `https://*.example.com/**` covers `a.example.com`, and not `a.b.example.com` or `.example.com`. A host of `*` alone covers any one host name. The port is matched on its own: a rule with no port covers only an address with no port, and a port of `*` covers any port and also no port. So `https://10.0.0.*/**` covers `https://10.0.0.7/x` and not `https://10.0.0.7:2375/x`, and `https://h.example:*/**` covers both `https://h.example/x` and `https://h.example:8443/x`. A `**` where the host goes still covers any host and port.
- A rule that ends in `?**` also covers the same address with no query, and with only a fragment or a body hash. So `GET https://api.example/report?**` covers `/report` and `/report?x=1`, and `POST https://api.example/x?**` covers a POST to `/x` with its body hash.
- A web address in a rule or a call is read in one form, so different spellings of one address mean the same thing. For `http`, `https`, `ws`, `wss`, `ftp` and `file`, the host is read in lower case, the scheme's own port is left out (`:80` for http and ws, `:443` for https and wss, `:21` for ftp), and the path and query are read the way the web guards sign them. So a rule for `https://API.example:443/my report` covers `https://api.example/my%20report`, and so does a rule for `https://api.example/my%20report`. Policy advice and `vouch policy init` show a rule in this form, so what you see is what matches. Other schemes, such as `ssh` or `s3`, keep their host, path and query as written, because the tools that read them can tell those spellings apart.
- A port is a number from 1 to 65535, written with or without leading zeros. A port of 0, or one above 65535, is refused, in a rule, in a call, and in the Host header the web guards read. A rule like `https://api.example.com:0/**` stops the policy from loading.
- For `http`, `https`, `ws`, `wss`, `ftp` and `file`, a host with an upper-case letter outside ASCII, such as `Äpi.example`, is refused, and a rule like that stops the policy from loading with `write the host in lower case`. Write `äpi.example` instead.
- A web address that is not valid text, such as one that holds half of an emoji's UTF-16 pair, is refused.
- A very long web address is read as quickly as a short one in TypeScript and Go.
- In a rule, a `**` where the host goes, as in `GET https://**/b/**`, stands for one host and then any path.
- In a query, `*` covers one value and stops at `/`, `&`, `;` and `#`, also when they are written encoded; use `**` for the rest of the query. For example, `?q=*` covers `?q=cats`, and `?q=**` covers `?q=cats&page=2` too.
- Addresses with schemes other than `http`, `https`, `ws`, `wss`, `ftp` and `file` may leave the host empty, as in `sqlite:///data/app.db`, `unix:///var/run/docker.sock` or `postgresql:///mydb`. They may also have a user name before the host, as in `ssh://git@github.com/org/repo`. A `*` in the host never stands for an empty host or a user name, and a user name in a rule must match exactly.
- A rule written as a web address applies only to web addresses.
- A rule for a name that no call could ever match, such as `jdbc:postgresql://db?x/app`, stops the policy from loading, and the error says why.
- A query right after the host, as in `https://api.example?x=1`, reads the same as in `https://api.example/?x=1`. So a rule for `https://api.example/**` covers both.
- A `*` in a rule stands for one path part. The body hash a guard adds after a POST, as in `#sha256:...`, is a fragment: a rule covers it when it ends in `#*`, `*` or `**`.
- The host of a `file:` address is its own part, also when it is empty, as in `file:///srv/a.txt`.
- A name that holds a web address inside it, such as `proxy/https://example.com/x` or `jdbc:postgresql://db.example/app`, is refused when it also has a `.` or `..` part anywhere. It is refused too when the text between `://` and the next `/` holds a `?`, `#`, `@` or backslash, written plain or encoded (`%3F`, `%23`, `%40`, `%5C`), an encoded `/` (`%2F`), or a look-alike slash or `＠`, as in `jdbc:postgresql://db.example?x/app`. A `?` after that `/`, as in `jdbc:postgresql://db.example/app?ssl=true`, works as before.
- When a grant is asked for a web address with a query, the advice first suggests asking for the same address without its query, such as `GET https://api.example/items`. Then it names a rule for that address and everything under it, such as `GET https://api.example/items/**`, because only such a rule can cover what a grant with a query covers.
- When a call to a web address with a query is refused, the advice also says how to allow any query there, such as `GET https://api.example/items?**`.
- Some errors for a rule that does not load say more plainly what to write. `file://C:/data/**` says to write `file:///C:/data/**`. A rule with several hosts, as in `mongodb://db1,db2/app`, says to write one rule for each host. A rule with a password in it says to leave the password out. `GET https://api.example/**?*` says that `**` already covers any query, so `?*` can go.

### Fixed

- **With a policy, `vouch.verify` accepts a delegation grant only when you check it as a grant.** A grant hands permission to another agent, which then signs its own credential for each call. So a grant is never the credential for a call. Under a policy, `vouch.verify` refuses a grant unless you pass `as_grant=True`, as a guard reading that policy does. The MCP signer's verify tool checks a grant as a grant.
- **`vouch.verify` now applies the allow rules of the policy you pass.** Before, it checked who signed and the credential itself, but skipped the `rules` section. So it could say a credential was valid for an action the rules do not allow. Now, when the policy has rules (a `vouch-policy.json` file, a dict or `Rules`), the credential's action, target and resource must fit them. If they do not, verify refuses it with the reason a guard gives, such as "no matching rule". Under such a policy, a credential that does not say its action, target and resource is refused too. A policy with no `rules` section works as before.
- **`vouch connect` signs at most three rounds of one call.** On the newest MCP a server can answer a call with a question. The call then goes again with the answer, each time with a new credential. Now one call takes at most three rounds, and at most one of the later rounds may come back with nothing to answer. If the server asks for more, it gets no more credentials, and the client gets an error that says so. `call` keeps to the same limit.
- **A whole number too big for 64 bits is refused in what a call is signed for.** Most languages read such a number as the nearest value they can hold, so 2**64 and 2**64 + 1 would come out the same. Now the signer refuses to sign a call with one in its arguments, and the guard refuses such a call, whether the tool signs a template or all its arguments. Numbers from -2**63 up to 2**64 - 1 work as before.
- **C++, .NET, Java and Swift: an agent's `verify` asks about cancelled credentials.** An issuer can cancel a credential before it ends. It writes that in a status list, a signed file on its website, and the credential names the file. `verify` now refuses a credential that names a status list, with the reason `status_unavailable`, unless you hand the list over. Fetch the list and pass `StatusCheck.Lists(...)`: `verify` checks the list, and refuses a cancelled credential with the reason `revoked`. If your own code checks the list, pass `StatusCheck.ByCaller`. In Java and Swift these are `lists` and `byCaller`, in C++ `StatusCheck::lists` and `StatusCheck::by_caller`. The same holds for a grant the credential comes with: hand its list over too, and the reason then starts with `delegation_`. A credential gets the same answer as before when neither it nor a grant above it names a status list.
- **C++, .NET, Java and Swift: an agent's `verify` can tell you why.** When you pass a `StatusCheck`, you get a `VerifyOutcome` with `valid` and `reason`. With the credential alone, `verify` still gives true or false.
- **C++, .NET, Java and Swift: an agent's `load` checks that the keys belong together.** The public key must be the seed's, and a did:key must be that key's own. If they are not, `load` stops with an error. Any other DID, such as a did:web, is not compared with the key. In Swift `load` does not throw, so `sign` and `verify` throw instead. If a program of yours left the public key out, or filled in another one, give it the public key that was saved with the seed.
- **C++, .NET and Java: `trust` takes only a public key in base64.** It stops with an error when the key is not 32 bytes in base64 or base64url, or when the DID is empty. Each key has one text: the last letter must be the one the key itself gives. `load` reads the public key the same way.
- **Swift: `trust` takes only a DID and a 32-byte key.** If the DID is empty or the key has another length, nothing is trusted and every later `verify` of that agent throws, with a message that says so.
- The README of each of these packages now says what `verify` checks and what it leaves to you.
- **.NET: `VouchAgent` and `VouchFleet` write times the same way on every computer**, whatever its language and region settings.

### For people working on the SDK

- **The TypeScript SDK now has a checker for common mistakes.** Run `npm run lint` in `packages/sdk-ts`. It finds things like a promise nobody waits for, or code that is left unused. It also runs on every pull request. It is only for development, so what you install from npm stays the same.

## [4.4.1] - 2026-12-24

### Upgrading to 4.4.1

Python `vouch-protocol` 4.4.1, TypeScript SDK 5.4.1 and `@vouch-protocol-official/mcp-guard` 4.4.1. Every other package keeps its number. Look through these first:

- **Your code calls a signed function on a computer with no identity, such as in a test.** It now stops with `SigningRefusedError` and says why, where before it ran unsigned. Run `vouch init` once, or set `VOUCH_KEY`. On your own computer, `vouch unsigned run` prints the one command your admin account runs to let such calls run unsigned.
- **You use OpenAI's `sign_tool_call`.** It raises `SigningRefusedError` when it cannot sign, where before it returned `None`.
- **You use the 1.x MCP Python SDK.** It needs 1.24 or newer. On Python 3.11 and newer you can move to 2.x, from 2.4.1.

### Added

- **Works with the newest MCP.** `pip install "vouch-protocol[mcp]"` now works with the MCP Python SDK 2.x, from 2.4.1, which speaks the newest version of MCP (from 2026-07-28). It needs Python 3.11 or newer; on Python 3.10 you keep the 1.x line. The 1.x line keeps working too, because many agent frameworks still ask for it. pip picks the one that fits your other packages, and your code stays the same.
- **Each call is still checked on its own.** In the newest MCP a call can come with no session, and a tool can ask the caller a question before it finishes. Each of those calls needs its own credential, used once. So one credential never covers two rounds. `vouch connect` signs every round for you. In Python, if your own code sends a later round with no new credential, the refusal says that each round of a call needs a new credential. The help guide shows how to sign each round from code.
- **A guarded tool can ask the SDK to fill in a value.** On the new SDK a parameter can be worked out for the tool, such as a question for the user (`Annotated[..., Resolve(...)]`). The SDK does that after the call is checked, so an unsigned call asks nothing. The credential covers what the client sent, so a filled-in value is not part of it.
- **Each call is checked before your tool runs.** The check comes before the tool's own checks on its arguments (a Pydantic validator, a zod `refine` or `transform`), before the server's middleware and before its extensions. All of those run only for a call that passed, in Python and in TypeScript. In TypeScript, some things can run before the check: any function zod calls to describe the schema (a default, catch or prefault function, a lazy schema, or a getter in an object shape), and a tool's `scopeChallenge` on the 2.x SDK over HTTP. The line on TypeScript defaults below says when.
- **A `resource=` or `amount=` function gets JSON values.** It sees the arguments as a client sends them, both over MCP and when your code calls the tool function itself. So for a tool `ship(order: Order)`, write `resource=lambda a: f"orders/{a['order']['id']}"`.
- **Each server checks every call itself.** A server that passes a call on to another server in the same program, such as a gateway, gets its own check, and the server behind it checks the call again with its own rules. Calls that arrive at the same time are each checked on their own.
- **TypeScript: defaults are read when you register the tool.** A call that leaves out an argument counts with the tool's default, and the tool gets that same value. A default made anew for each call, such as `() => newId()`, is filled in after the check. If `resource` or `amount` reads such an argument, registering the tool tells you to give it a fixed default or have callers send it. When you register the tool, the guard reads its schema. That can run any function zod calls to describe the schema (a default, catch or prefault function, a lazy schema, or a getter in an object shape). The SDK may run those functions too whenever it reads the schema, such as when it lists the tool or, on the 2.x SDK over HTTP, before a call. So keep them free of side effects. On the 2.x SDK over HTTP, a tool's `scopeChallenge` runs before the check too, even for an unsigned call or a tool renamed after the server started. What it returns can only end the request, so keep it free of side effects as well. Each round of a tool that asks for more input needs its own credential.
- **TypeScript: a tool renamed after the server starts is refused at once.** On a server built with `McpServer` from mcp-guard, if you rename a guarded tool with `update({ name })`, a call to the new name is refused as not protected before the tool's checks on its arguments or its body run. Only the tool last registered under a name is served under it. So a call is refused the same way when you rename a tool onto another tool's name, even one you removed, or back onto its own first name after another tool used it. If the tool under the name changes while a call is being checked, that call is refused the same way. A server guarded with `guardServer` checks a renamed tool under its new name instead.
- **TypeScript: an extension can add tools as the server starts.** On `@vouch-protocol-official/mcp-guard/server`, a tool that an extension's `setup` registers is guarded like any other.
- **TypeScript: `peerCertificate` is for `@vouch-protocol-official/mcp-guard` on the 1.x SDK.** There each request comes with its TLS connection. The `/server` entry tells you this when you build or guard a server with it.
- **A clear message for a renamed parameter.** A guarded tool takes each argument under its own name. If a parameter is renamed with `alias=`, the server says so when you add the tool.
- **`vouch connect --save` reads a server that speaks only the newest MCP.** It asks the old way first, as before, and the new way when the server says it speaks only the new one.
- **The TypeScript guard works with the newest MCP too.** `@vouch-protocol-official/mcp-guard` now runs on the 2.x line of the MCP TypeScript SDK (`@modelcontextprotocol/server`). Change one import: `import { McpServer } from '@vouch-protocol-official/mcp-guard/server'`. Servers on `@modelcontextprotocol/sdk` 1.x keep the import they have. If the SDK an import needs is not installed, the error gives the exact `npm install` line.
- **The MCP Python SDK needs to be 1.24 or newer on the 1.x line.** Older releases no longer start next to today's pydantic, and the guides use a client that came in 1.24. So the `mcp` extra now asks for 1.24 at least.
- **Old server settings still work.** `FastMCP("files", host=..., port=..., stateless_http=True)` works on the new SDK too, where those settings moved to where the web app is made. These carry over: `host`, `port`, `stateless_http`, `json_response`, `streamable_http_path`, `sse_path`, `message_path`, `transport_security`, `event_store` and `retry_interval`. `debug` and `log_level` work as before. `mount_path` has no place on the new SDK: mount the server's web app under its path, and it finds its own path there. The server tells you this if you pass `mount_path`.

### Changed

- A signed function now stops with a clear message when it cannot be signed, instead of running unsigned. Before, `@signed`, `sign_tools` and the helpers built on them (LangChain, CrewAI, AutoGen, AutoGPT, Google, Vertex AI, OpenAI `signed_tool` and LangGraph) ran such a call anyway and only wrote a warning to the log. So did every framework helper given a tool made from a function you signed with `@signed`, such as Pydantic AI, LlamaIndex, Strands and Agent Framework. Now the call is refused before it runs: you get `SigningRefusedError`, and its message says what to fix. When no identity is saved, the fix is one command: `vouch init`. Inside a framework's tool, a function you signed with `@signed` raises it, and the framework passes it on the way it passes on any error from a tool. An OpenAI Agents SDK `FunctionTool` signed with `sign_tools` also ran such a call. Now it answers the model that the tool did not run.
- When no identity is saved and you run a program yourself at a terminal, the first signed call now asks once: "No Vouch Protocol identity is saved on this computer, so pay can't be signed. Create one now and carry on? [y/N]". Type y, and it makes the identity right there, the way `vouch init` does: in files only you can read, locked with `VOUCH_KEY_PASSPHRASE` when that is set. The call then signs and runs. A short note names the files to back up. Enter alone, any other answer, or no answer within 60 seconds refuses the call, as before (or runs it unsigned, if the computer's admin account turned that on), and the program does not ask again. Ctrl-C stops the program as usual, and the call never runs. It never asks without a terminal, in a container, in CI, under a grant, or when an identity is saved but cannot be used. The question goes to your terminal, never to the model. To type a passphrase, run `vouch init` first, and the question never comes.
- You can let signed calls that cannot be signed run unsigned on your own computer. Only your computer's admin account can turn it on: `vouch unsigned run` prints the one line to run with `sudo`. Such a call then runs with no credential, and the log gets one warning for each kind of reason, such as no identity saved or a signer that fails. A call under a grant is still refused. So is a call refused for its own arguments, such as a path with a `..` part, an amount below zero, or a value the signer cannot sign, like text that is not valid Unicode. Where a program cannot use the file, such as in a container with a user namespace of its own, `vouch unsigned` says why and what to do. `vouch unsigned` prints which choice is on, and `vouch unsigned refuse` prints the line that goes back to refusing. No code argument and no environment variable turns it on. The choice is a file only the admin account can write, named after your user in `/etc/vouch/unsigned-calls`. This is for the Python helpers; the TypeScript helpers always refuse.
- Put `@signed` directly on the function, under your other decorators, so it signs the arguments the function gets. On the outside of a decorator that passes every argument on, such as `functools.lru_cache`, pydantic's `validate_call`, a retry or a tracing decorator, it reads the arguments the way the function inside names them. Arguments passed by keyword sign what the caller passes. The function gets the same values unless a decorator between them changes or converts them, as a validation decorator such as pydantic's `validate_call` does. Arguments passed by position sign what the function gets only when `@signed` sits directly on the function, or the decorator around it keeps the function's signature, as `functools.lru_cache` does. Through a decorator that takes `*args`, such as a retry or tracing decorator, pass the arguments by name: a call that passes them by position is refused, with a grant or without, and the error says to pass them by name or to put `@signed` on the function. A method gets `self` by position, so when what it signs comes from its arguments, a method signed outside such a decorator refuses every call, and the error says to put the signing directly on the method. A decorator that takes other arguments by name of its own is read the way the caller passes them. When Python cannot read a function's arguments at all and what is signed comes from them, it stops with an error when the function is wrapped.
- After `vouch init`, an agent that is already running starts signing within about two seconds. You do not have to restart it. The same goes for an OS keyring that `VOUCH_KEY` names and that is still locked when the agent starts: once it opens, the agent signs within about two seconds. Fixed another problem with the identity (it was locked or damaged, several were saved and none was named, `VOUCH_DID` named one that is not saved, or `VOUCH_KEY` was broken)? Restart the agent and it signs.
- OpenAI: `sign_tool_call` raises `SigningRefusedError` when there is no identity to sign the call, so a loop that signs each call and then runs it stops there. Before, it returned `None` and the loop ran the call anyway.
- When an identity is saved but cannot be used (it is locked, damaged, or one of several and none is named), the message says the call could not be signed, and why. It no longer says there is no identity. A `signer=` that holds no key gets its own message: "the signer it was given holds no key".
- `@signed` with a `target` or `resource` template that the call does not fill now refuses the call, and the message names the missing argument, as `sign_tools` already did. Before, the call ran, signed with the action's name as its resource.
- After `vouch init` locks the identity with a passphrase, the example it prints says to set `VOUCH_KEY_PASSPHRASE` first, so the example runs. When `vouch init --webvh` saves an identity next to another one, it says to name it in `VOUCH_DID` and prints the commands that do that.

### Fixed

- A broken `VOUCH_KEY`, such as a key with its `x` part missing, now gets a message that says what is wrong with the key, and where it came from: `VOUCH_KEY`, `--key`, or the key file or keyring entry one of them names. Before, the message was just `('x')`.
- A signer that gives back something other than a credential for that call now refuses the call the way a signer that fails does, in every helper. That covers `None`, a credential made for other arguments, one it gave before (even to a call running at the same time), and one that is not valid now. An adapter around an `Agent` hands back the very credential `Agent.sign` returned: a copy of it is refused, and the message says to hand back that object. Under a grant, the credential must name that grant. With an `Agent` or a `Signer`, `Signer.from_backend` included, it must also name the signer's own DID as its issuer and carry a proof made with the signer's key. `on_signed` and the tool get their own copy of the credential made for the call, so a later change to the signer's copy does not reach them. In TypeScript, `signAiSdkTools`, `signMastraTools`, `agent.sign`, `agent.delegate` and `sign` check what the signer gives back the same way, and the tool and `onSigned` get one copy that cannot be changed. The tool also gets one copy of its input that cannot be changed: the one the call was signed from. The input must be plain JSON values, so an input that holds a class instance, a URL, a `Date`, a `Map` or `Set`, or a typed array is refused, and the tool does not run. A tool that changes its input should change a copy of it.
- OpenAI: when the signer fails, whatever the error (a hardware key that says no, or one that is unplugged), `signed_tool` and `sign_tools` now raise `SigningRefusedError`, and a `FunctionTool` answers the model that the tool did not run. Before, the signer's own error came out. A `target=` or `resource=` template that the call does not fill now refuses the call too, and the message names the missing argument, as `@signed` does. An error from your own `target=` or `resource=` function comes out as itself, as before.
- LangChain MCP: when the signer fails (a hardware key that is unplugged, for example), `SignEachCall` sends nothing and raises `SigningRefusedError`, which says the call cannot be signed and why. Before, the signer's own error came out. A call outside the grant gets the same answer as before.
- Google ADK: the audit log names the identity that signed each call. Before, a call signed with a tool's own signer was logged under the integrator's name.
- Google ADK: with `VOUCH_KEY` and `VOUCH_DID` set, the integrator signs as `VOUCH_DID`, as every other helper does. Before, it signed as the did:key of the key.
- Google ADK: an integrator made with no key of its own signs as the identity the program uses now, looked up on each call, as `@signed` does. So after you switch `VOUCH_KEY` and reload the identity, it signs as the new one. Before, it kept the key it read when it was made.
- A call that does not fit the function, such as one argument too many, now fails with Python's `TypeError` before anything is signed, in every helper, OpenAI's `signed_tool` and the Google ADK integrator included. Before, it was signed first, and its credential stayed current.
- Google ADK: an async tool asks whether to make an identity only for a call its risk policy lets run.
- AutoGen: `autosign()` also signs a tool passed as `register_function(f=...)`.
- AutoGen: `sign_tools` given a tool object it cannot sign now says so with a `TypeError`, instead of failing with `RecursionError`. That holds for a tool object you can call, too.
- LlamaIndex: the function that `CodeActAgent` calls itself (`tool.real_fn`) is signed too.
- `on_signed` must be a plain function; an async one is refused when the tool is made, with a `TypeError` that says so. If it returns a coroutine anyway, the call is refused and does not run. A task it starts with `asyncio.create_task` is left to run, and the call runs. Anything `on_signed` signs of its own, such as an audit note or a call to another signed function, leaves the call's credential as it is: the tool, and `current_credential()` inside it, get the credential made for that call.

## [4.4.0] - 2026-12-22

### Upgrading to 4.4

Look through these before you upgrade the servers that check calls. Some words first: a grant is a signed permission. A status list is the file on your website that says which grants you took back. A DID is an agent's name. A proof is a signature.

- **Your policy has `network.allowedHosts`.** It now counts for a Python MCP server too. Make sure it lists every name your callers use, because any other name gets the answer 421. An IP address counts as a name too, such as the one a health check uses. `localhost` always works. If web pages call the server, list where they are served in `network.allowedOrigins`, such as `https://app.example.com`. The server then tells the browser that those pages may call it. If a web server in front of yours tells the browser that already, take it out there.
- **You use `vouch trust` or `vouch untrust`.** In a folder with a `vouch-policy.json` they now change that file. On 4.3.0 they always changed your own policy in `~/.vouch`.
- **You run the sidecar or the MCP signer.** On 4.3.0 a rule for `"*"` let your own signer sign too. Now it does that only when `trust` in your policy accepts the signer's own DID, or when it signs under a grant that starts at a root. Otherwise it refuses with `unknown did`. To fix it, run `vouch policy init --signer --action ACTION`, which writes a rule for your signer. Or send the grant it signs under: `parentCredential` to the sidecar, `parent` to the `sign` and `delegate` tools of the MCP signer.
- **You use the `delegate` tool of the MCP signer.** It gives a grant only to a DID that a rule names.
- **Your sidecar gives grants.** It does so only when a rule allows everything under the grant's resource, because the grant covers all of that. To let it hand on `reports`, write the rule for `reports/**`.
- **You set `VOUCH_DIR` for the sidecar or the TypeScript SDK.** Your identity may still be in `~/.vouch/keys`. Move it to `keys` in the folder you named. The TypeScript SDK stops and prints the command for it; it does not make a new key.
- **You use `vouch run`.** It does not start when the folder that `VOUCH_DIR` names, or the key file that `VOUCH_KEY` names, is inside the workspace. Move it out first.
- **Your grants have a spending limit (`maxSpend`).** Every action under such a grant must now say what it spends, in `intent.amount`. Write 0 when it spends nothing. On 4.3.0 an action that left it out was accepted.
- **You tell a guard which workspace a call came from** (`peer_spiffe_id`, `peerSpiffeId`, or Go's `CallFromRequest`). It now refuses the call when it has no bindings to compare that with. It used to let it through. Give the guard its bindings: `spiffe=SpiffeBindings("bindings.json")` in Python, `spiffe: new SpiffeBindings('bindings.json')` in TypeScript, `signer.WithGuardPeerCheck(...)` in Go.
- **You give `SpiffeBindings` a `key_resolver=`** (`keyResolver` in TypeScript, `KeyResolver` in Go). It is now asked again while your server runs, once its last answer is five minutes old. If it has no answer then, the call is refused. On 4.3.0 it was asked only when the server started. For an agent at a domain (did:web) you no longer need one.
- **You wrote a `signer.PeerCheck` of your own in Go.** It has to take one more value: the agent's key.
- **Your key is in a file.** Only you may be able to read it. Run `chmod 600` on it. On 4.3.0 you got a warning; now the file is refused. In Kubernetes, add `defaultMode: 0440` to the Secret and `fsGroup` to the pod's `securityContext`. If the same pod keeps other key files on a disk of its own, add `fsGroupChangePolicy: OnRootMismatch` too, so that Kubernetes leaves them private. The first start still opens them once: after it, run `chmod 600` on those files. Leave the top folder of that disk as it is, or Kubernetes opens them again at the next start.
- **Your tests use a status list at an `http://` address.** Give the list an `https://` address in the test, and let the fetch function you pass to the guard answer for it.
- **You keep stopped agents in Redis.** Give `RedisRevocationStore` a normal client with a time limit: `redis.Redis.from_url(url, socket_timeout=2)`. With an async client the guard does not start.
- **You put somebody's did:web key in `trust.keys`, and their DID document also lists a post-quantum key.** They must now sign everything with both keys, their calls too. Or they take the second key out of the document.
- **You publish a status list, or you signed a grant with `sign_hybrid`.** Read the next part first, also if you never chose a post-quantum key. On 4.3.0 `vouch init` made one for you, and `sign_status_list` used it by itself.

**If you publish a status list, or use a post-quantum key**

All grants and lists from one signer must now carry the same signatures: one for each key that signer publishes. Pick one of these before you upgrade your servers. Every step works on 4.3.0.

- **The normal key alone.** This is the default, and right for almost everyone. It is also the way for a did:key, and for a did:web whose document lists only the Ed25519 key.
  1. Sign your status list again and publish it: `signer.sign_status_list(lst, post_quantum=False)` on 4.3.0, `signer.sign_status_list(lst)` on 4.4.
  2. If you signed a grant with both proofs (`sign_hybrid`, `signHybrid`, `SignHybrid`), issue it again with `sign`, and the grants under it too.
  3. Leave your ML-DSA-44 key out of `trust.keys`.
- **The normal key and ML-DSA-44 together.** Keep this order. If you publish the key first, every grant that has only the normal signature is refused, on 4.3.0 too.
  1. Sign every grant with both proofs, and the list with `post_quantum=True`. On 4.4 you must write that every time you sign the list: on 4.3.0 a plain `sign_status_list(lst)` used both keys, and now it uses the normal one.
  2. Then publish the ML-DSA-44 key in your DID document, or pin it in `trust.keys`.
- **You also have an SLH-DSA key.** Keep this order.
  1. Publish a DID document with the Ed25519 key only.
  2. Issue the grants again with `suites=["mldsa44-jcs-2024"]`, and the list with `post_quantum=True`. On 4.4, give the list the same `suites=`.
  3. Publish the document with the Ed25519 and ML-DSA-44 keys. `vouch did-document --post-quantum` writes all three, so take the `#key-3` entry out.
  4. Upgrade the servers.
  5. To use the third key after that, publish it, and issue every grant and list again with all three proofs. Calls are refused while you do this. That is so whenever you add a post-quantum key after the upgrade.

If a grant or a list is refused over its signatures, the guard's log says which of the two it is. The caller is told less: `credential did not verify` for a grant, `grant status unavailable` or `revocation status unavailable` for a list.

- `a proof whose key is not known`: it was signed with a key you do not publish. Publish that key, or sign again without it.
- `a post-quantum proof is missing`: you publish a key you did not sign with. Sign again with every key you publish.

### Added

**Give an agent its permission without touching its code**

- Save the grant in a file and start the agent with `VOUCH_GRANT=grant.json`. Every call it signs is then signed under that grant. A call the grant does not cover is refused and does not run.
  - It works with the Python wrappers that sign a tool's calls, `sign_intent`, `agent.sign`, `vouch.sign`, `vouch sign`, `vouch delegate`, the MCP signer and the sidecar. In TypeScript it works with `agent.sign`, `sign`, `signAiSdkTools` and `signMastraTools`.
  - A tool says what it acts on with `resource=`. If it does not, the refusal shows you the line to write.
  - The file is read again for each call. While it is missing, damaged or out of date, every call is refused.
  - A model cannot get round it. While it is set, a request to the MCP signer or the sidecar that brings a grant of its own is refused.
  - When the agent hands part of its permission on, it gets the whole chain back, ready to give to the helper.
  - A grant given in code comes first. On the command line, `--parent FILE` uses another grant and `--no-parent` signs without one.
  - Another agent in the same program does not use it, and the log says so once.
  - The sidecar and the MCP signer tell you when they start if the grant has ended or is for another agent.

**Use a protected MCP server from Codex, Claude Code and other AI assistants**

- Run `VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp` once, for a protected MCP server (such as one for your files or GitHub), and add the line it prints to your AI assistant. Every tool call is then signed on its way to the server. The AI assistant sees ordinary tools and never touches a credential.
  - It shows you what each tool's calls will be signed for, marks what your grant does not cover, and says when your grant ends.
  - A call that cannot be signed is not sent, and the AI assistant is told why.
  - What you saw is what is signed. If the server asks for something else later, nothing changes until you run the command again.
  - If the server fills in another value than the one you saw, such as another amount, a call that leaves it out is not signed.
  - When the connection to a server breaks during a call, the AI assistant gets the answer if the server still has it, or an error that says whether the call may have run.
  - When a server at a web address is started again, the next call goes on. You do not restart the AI assistant. If the server had just asked you something, that question is closed, and your answer to it never counts for another one.
  - It tells you when the server does not say that it checks signatures.
  - It works for a server that is a program too: `vouch connect -- python3 server.py`. That program does not get your key settings, your grant or your policy.
  - It works with a server that asks for a certificate: `--cert alice.pem --cert-key alice.key`.
  - Behind a company proxy, the line it prints carries your proxy settings along. A setting with a password in it is only named.
- `vouch policy init --signer` prints one line that adds the MCP signer to Codex and one for Claude Code. Copy it and run it. The AI assistant can then sign what you allowed, in every folder you open. The line carries your own settings with it, such as the grant or the key file. It never prints a key or a passphrase.
- The Vouch Protocol skill works in Codex. Copy `claude-skill/skills/vouch-protocol` to `~/.agents/skills`.

**Stop an agent, or take a grant back**

- You can stop an agent with one command. In the folder of your server's policy, run `vouch revoke did:key:z6Mk...`. From the next call on, the server refuses that agent, and every call under a grant it gave or was given. No restart is needed.
  - `vouch revoke grant.json` stops one grant, and every grant made from it.
  - `vouch revoke` lists what is stopped, and `--undo` lets it in again.
  - The list is a file next to the policy, `vouch-revoked.json`. The guards in Python, TypeScript and Go read it at each call, and so do the sidecar, the MCP signer and the heartbeat validator.
  - If you built the policy in code, name the file in `checks.revokedList`.
  - Several servers can share one list. In the folder of the first server's policy, run `vouch revoke --list /srv/vouch/vouch-revoked.json --new-list`. For each other server, run it without `--new-list`. Then start each of these servers again, once, the first one too. Whoever is stopped at one of the servers is then stopped at all of them. The command writes `checks.revokedList` in the policy. If you deploy that file from a repository, put the line in there too.
  - If you change `checks.revokedList` by hand, a list left next to the policy no longer counts. The server names it in its log when it starts, and `vouch revoke --new-list` takes over what it holds. When a shared list goes missing, every call is refused until you put it back. `--list` never makes an empty one in its place, unless you add `--new-list`. `vouch policy init --force` keeps the line `checks.revokedList`.
  - A grant from somebody your server does not trust is never the one that let the agent in. `vouch revoke` says so when you give it such a file, and prints the command that stops the agent.
  - In a container, mount the folder your policy is in, not the file alone. The examples in the guides do that now. A server that has only the file says so in its log.
  - `vouch verify` and `vouch agent verify` refuse what the list names too.
  - You can stop a helper of your server in the same way: a heartbeat validator (it says an agent is still fine), an escrow (it keeps a sealed copy of what an agent planned) or an authority (it says whether an agent is in good standing). What it says then no longer counts, and neither does what it said before. If only that authority had suspended an agent, or ended its grants, stop that agent yourself. A validator whose own list names it gives out no more session vouchers.
  - Upgrade a server to 4.4 before you write `checks.revokedList` in its policy. A server on 4.3 does not know that line and does not start with it, and it does not read `vouch-revoked.json` at all.
- You can take a grant back on every server at once. Give it with `vouch delegate --status-list https://yourcompany.com/status/agents.json`, and put the file the command names on your web server. Later, `vouch revoke grant.json` takes the grant back: put the file on your web server again, and every server sees it within five minutes.
  - `vouch revoke` with the agent's DID takes back every grant you gave it this way.
  - `vouch revoke --refresh` signs your lists again. Do that at least once every 30 days.
  - If you ever put your `~/.vouch` folder back from a backup, run `vouch revoke --refresh`. It reads the list on your website first, and what that list takes back stays taken back. A grant the backup does not know is stopped with its file: `vouch revoke grant.json`.
  - If your website does not answer when you make the first list, the command stops, so that a new list never replaces one you already have. If there is none, add `--new-list`.

**Write the rules for a server with one command**

- `vouch policy init --root yourcompany.com` writes a policy that works as it is. An agent with a grant from that root may call, and may do what the grant allows. `--action` and `--resource` narrow it. You may give all three more than once.
- `vouch policy init --signer --action ACTION` writes what this machine's own identity may sign, for the sidecar and the MCP signer. It prints what that covers and the command that starts each. Run it again to allow more: it adds to the file and leaves the rest as it was. `--target` and `--resource` narrow what it adds, and `--did` names another identity.
- `vouch trust` and `vouch untrust` change the policy in use: the one `VOUCH_POLICY` names, then `./vouch-policy.json`, then your own. `--policy FILE` names one somewhere else.
  - They change only the lines they must, in JSON and in YAML. Your comments, the layout, the owner and the mode stay.
  - They print the file they changed, and tell you that a running server needs a restart.
  - When the change also decides who else may call, the command says who, and waits for `--yes`.
  - `vouch untrust` takes a name out everywhere the file has it: `roots`, `issuers` and `keys`.
  - A web address that you paste, such as `https://yourcompany.com/`, is read as the domain.
- When its policy does not allow a request, the MCP signer and the sidecar show the `vouch policy init --signer` command that allows it, and say how far that goes: this action on this target, for the resource and everything under it. When the resource is a call's arguments, the command allows the action for any arguments. Where no command fits, they show the rule to add. A request with a `*` in it gets neither, because a rule reads that as "any". A bare `https://` and a resource that no rule can name get neither too.
- `Guard()`, `RouteGuard()`, `HasuraWebhook(resource=...)` and `new Guard()` find the policy by themselves: the file `VOUCH_POLICY` names, else `./vouch-policy.json`. `new Guard` also takes a file name or an object, as `Guard` does in Python.

**Say what a tool acts on**

- A guarded tool can say what each call acts on: `resource="reports/{path}"`. The part in braces is filled in from the call's arguments. A grant for `reports` then covers the tool, and a rule can match the path. Without `resource`, a credential is good for exactly the arguments of one call, as before.
  - It works on Python `FastMCP` and `guard_server` tools and `require()`, and on TypeScript `registerTool`, `tool` and `requireGuard`. A function of the arguments works too.
  - The template is checked when the tool is made. A call whose argument is missing or null is refused.
- A filled-in template stays under what you wrote. A value cannot lead out of it: one with a `.` or `..` part, a whole path or address of its own, a list, an object, or the character that ends its field is refused. So is a value that makes such a part together with the text around it. The refusal says `an argument does not fit the resource template`, which argument, and why.
- For a server you already have, name the tools: `guard_server(server, resource={"read_report": "reports/{path}"})` in Python, `guardServer(server, { resource: { read_report: 'reports/{path}' } })` in TypeScript.
  - An argument that a call leaves out counts with the tool's default.
  - If you name an argument the tool does not have, the log says so and the tool's calls are refused.
  - New settings for a server that is guarded already are an error. Guarding it again with the same settings does nothing.
- A web route takes a template too. `route_guard(action="read", resource="reports/{name}")` in Python fills it from the route's path. In TypeScript, `checkRequest` has a new `params` option for it.
- A guarded MCP server tells agents about the template in its list of tools: in the tool's description, and for programs in `_meta` under `com.vouch-protocol/intent`. When your policy trusts named roots, the text also says whose grant to sign under.
  - When it starts, the server names every guarded tool that no grant for a path can cover.
  - It names each argument that a template leaves out, because the signature does not cover it.
  - It names each argument in a template that a call may leave out, because such a call is refused.
- An MCP server tells an agent that connects what each guarded call needs, in at most 512 characters after the server's own instructions (Python `FastMCP` and `guard_server`, TypeScript `McpServer` and `guardServer`). `credential_hint=False` or `credentialHint: false` turns it off.
- An MCP client may send the `credential` argument as text or as the JSON object itself.

**A spending limit that holds**

- `vouch delegate --max-spend 100` writes a spending limit into a grant. So do `agent.delegate(max_spend=100)` in Python, `agent.delegate({ ..., maxSpend: 100 })` in TypeScript and the MCP signer's `delegate` tool.
- `amount="amount"` on a guarded tool names the argument that holds what a call spends. The limit in the caller's grant then holds for what the call really does.
  - It works on `FastMCP`, `guard_server`, `require()`, `route_guard()` and `check_tool_call` in Python, and on `registerTool`, `tool`, `guardServer`, `requireGuard` and `checkRequest` in TypeScript. The list of tools tells agents which argument it is.
  - A web route takes the amount from where the route itself reads it: its path, its query or its JSON body. In FastAPI the route's own models read it, so a default or another name for the field counts as the route sees it. They run only after the caller's signature and permission were checked.
  - A request that names the amount in a second place too is refused.
  - `amount="query:total"` says that it is in the query, for a route that does not declare it.
  - A route that also takes the `Request` itself may read the amount in some other way, so there the request has to say it.
  - A FastAPI route that is sent a form or an upload says in its log that it needs `resource=` or `bind_body=False`. Before, it refused the call without a reason.
  - If a grant has a limit and the guard is not told the amount, the log says so, once for each tool.
- Every signing call takes the amount by name: `agent.sign(action="pay", target="api", resource="pay/bob", amount=50)` in Python (`Signer.sign`, `sign_hybrid`, `vouch.sign` and `sign_intent` too), and `agent.sign({ ..., amount: 50 })` in TypeScript.
- If a call would spend more than its grant allows, the signer says both numbers: `this spends 500, and the parent grant allows at most 100 (maxSpend)`.

**Check which workspace a call came from**

- An MCP server can check which workspace a call came from. If your agents run in workspaces with certificates of their own (SPIFFE), a call signed for one workspace and sent from another is refused. In Python, give `FastMCP` or `guard_server` a `peer_certificate=`. In TypeScript, give `McpServer` or `guardServer` a `peerCertificate`. The guide `docs/spiffe-bridge.md` shows the whole setup, for the server and for the agent.
  - `vouch bind alice.pem` says that this machine's agent runs in the workspace of that certificate. It writes `bindings.json`, the file the server reads.
  - `SpiffeBindings("bindings.json")` takes that file, and reads it again at every call. You can add an agent or take one out without a restart. A forged one that is added counts for nothing, the log names it, and the others go on working. Go has `spiffe.LoadBindings` for it.
  - It works for agents at a domain (did:web) with no more to set up.
  - The authority that signs your workspaces' certificates can be a file too: `PeerCertificate({"example.org": "workspaces-ca.pem"})`.
  - `FastMCP(hostname="tools.example.org")` is the name your callers use. The MCP library answers only to `localhost` until it is told one. `guard_server` takes `hostname=` too. In its place, your policy can list the names in `network.allowedHosts`.
  - A server that reads the workspace but was given no bindings does not start, and the error shows the line to add.
- `vouch.integrations.uvicorn_tls` lets the uvicorn web server tell your app which certificate a client used. Add `--http vouch.integrations.uvicorn_tls:HTTPProtocol` to the command that starts it. The MCP guard and the FastAPI guard both read it. If something in the setup is missing, calls are refused and the log says once what to add.

**Work with grants**

- `vouch delegate` prints when the grant ends. `--valid-for` takes days too, such as `30d`.
- `vouch verify` reads a grant, and a chain of grants as `vouch delegate --parent` writes it. It says in words who lets whom do what, until when, and whether you trust who gave it. When you do not, it shows the command to run.
- `vouch verify --policy` now gives the same answer as a server with that policy. It takes the keys the policy pins, asks for the proofs the policy requires, keeps the policy's limits for a call, and looks things up only where `network` lets it. If the policy trusts a company but not the agents it gave a permission to, it says so and shows the command that lets them in. The policy in your home folder sets no limits on a call. `vouch.verify` takes the hosts to look at as `fetch_hosts=`.
- `vouch verify --did-log FILE` reads that file for a chain of grants too, and also when the policy turns look-ups off.
- When `vouch verify` can't find out whether something was revoked, it says which address it tried and what to do.
- A signer checks the grant before it signs under it, in Python, TypeScript, Go and the sidecar. A grant that was changed after it was signed is refused with `Delegation refused: the parent grant's signature does not verify`.
  - Signing opens no connection. A did:key grant is always checked. A did:web or did:webvh grant is checked when you pinned its issuer's key in the policy or gave it to the signer (`key_resolver=` or `documents=` in Python, `keyResolver` or `documents` in TypeScript, `GrantKeys` in Go).
  - If a signature could not be checked, a note says so, and whoever receives the call checks it.
- `check_parent_grants` in the Rust core and every SDK checks a grant or a chain of grants the same way, without signing.
- The MCP signer's `sign` tool takes `parent`, a grant or a chain of grants, and signs under it. It takes `amount` too, for an action that spends.
- A grant can record the authority epoch of the agent it is given to, as `intent.delegateeEpoch`. Think of the epoch as a number you raise to end every grant the agent holds. A guard that knows its callers' epochs (`Guard(policy, epochs=...)`, TypeScript `epochs`, Go `WithGuardEpochs`, or an authority source that serves them) accepts a call only when the grant has the caller's current number.
- `sign_status_list` takes `suites=` together with `post_quantum=True`, as `sign_hybrid` does.
- When a grant or a status list is refused over its proofs, the guard's log line names the cause, and the verifiers report it (`VerifyOutcome.cause` in Python, `cause` in TypeScript, `Cause` in Go).

### Changed

**Signing**

- A status list is signed with your normal key alone, the same as everything else you sign. Add `post_quantum=True` to sign it with your post-quantum keys too. If you have none saved, the error shows the command that makes one.
- Signing a tool a second time changes only the settings you give. A grant, a signer or a spending limit that is already on the tool stays on it.
- A function whose template or `amount` none of its calls could fill is refused when you make it, so you see the mistake before the first call. An argument that a call leaves out counts with the function's own default. A call whose argument does not fit is signed without the template when there is no grant. Under a grant, it does not run.
- If a grant is for a path and the call was signed only for its arguments, the refusal now says what to write: a template such as `resource="{path}"`.
- A copy of a signed LangChain or CrewAI tool signs with its own settings and runs with its own fields.
- Guards and signing never take away what you put on a tool. Put your own decorator on the function first, and the guard or the signature last. In the other order, a guarded function is refused when you register it, and a signed one is refused new settings. A tool made from a signed function takes new settings by itself.
- A guarded MCP tool cannot have an argument of its own called `credential`, because that is where the signature goes. `SignEachCall` leaves such an argument out of what it signs, as every guard does.

**What you are told when a call is refused**

- The reasons are clearer. `no credential` now means that none was sent. One that was sent and cannot be read is refused as `credential not readable`. A request that is too large is refused as `request body too large`.
- The log line of a guard always holds the reason a call was refused for. Only a long detail is cut short.
- When your policy has `trust.roots`, a caller without a grant from one of them is told so. The reason is `untrusted issuer`, with the detail `with no grant from a trusted root`.
- If the file with your own identity is damaged, or you may not open it, every command and signer now says which file it is. `vouch init` makes no new identity beside it until you move that file away.
- If your policy file cannot be used, the error says where to look. It names the line where the JSON or YAML goes wrong. If other users can change the file, it shows the `chmod` command that fixes that. If you named a file that is not there, it shows the command that makes it.
- If there is no policy file at all, the message ends with the command that writes one. In TypeScript and Go it also says how to install that command.

**Rules and grants**

- `vouch delegate` refuses `*` as an action or a resource, because a grant names what it covers. It refuses `reports/**`, `reports/q*` and `./reports` too, and prints what to type instead.
- `vouch trust`, `vouch untrust`, `vouch policy init --root` and `vouch verify --trust` read a name the way the policy file does. A domain may be in capital letters. A key ID counts as the DID it belongs to. Text that is no domain and no DID is refused, and so is a did:key with a part missing.
- A rule with many `**` in it is checked at once, also against a very long name. This holds in Python, TypeScript and Go.
- A path cannot hide `.` or `..` in percent signs or behind a backslash. Such a path is refused, in Python, TypeScript and Go.
- A `"*"` rule is for the callers you trust. The sidecar and the MCP signer sign by such a rule only when `trust` accepts their own DID, or under a grant that starts at a root in `trust.roots` and whose signatures all check out. A rule for the signer's own DID works as before.
- `signing.allowAnyAction` counts for every tool of the MCP signer that signs, as it does for the sidecar.
- A policy without a `target`, the name callers sign for, is refused when you make a web guard (`RouteGuard`, `HasuraWebhook`, `require()`, TypeScript `requireGuard`), so you see it at the start. A call that is checked without one is refused with `the policy has no target, the name callers sign for`.
- A credential counts when it was signed for the arguments just as the client sent them. It also counts when it was signed for them with the tool's default values filled in. Either way it is good for that one call only.
- A credential may nest at most 64 levels deep in Python, TypeScript and Go. Its size is counted as JSON text, also when it comes as an object.

**Servers**

- If you keep stopped agents in Redis, the Python guard now works the same inside and outside an event loop. Give `RedisRevocationStore` a normal `redis.Redis` client with a `socket_timeout`. With an async client, or one without a timeout, the guard does not start, and the error shows the line to write. A redis 8 client needs nothing more, because it sets a timeout itself.
  - A lookup takes at most the time `network.fetchBudget` allows, however often the client tries again.
  - A store that answers with anything but `True` or `False` is a refusal.
- While the credential for a plain MCP tool is being checked, the server goes on answering others.
- A server that forks goes on working. The guard, the verifier and the revocation stores make new threads and locks in the child.
- The TypeScript verifier refuses an issuer whose DID document names another DID or none, also when you gave it the issuer's key. The other languages did so already.
- If you keep an identity in a folder of its own (`VOUCH_DIR`), the sidecar and the TypeScript SDK now find it there. They used to look in `~/.vouch` only.
- `vouch run` keeps the folder that `VOUCH_DIR` names, and the key file that `VOUCH_KEY` names, out of the agent's reach.
- With `trust.allowAnyIssuer`, the Go guard lets a caller in without a grant also when the policy lists `issuers`, as Python and TypeScript do.
- The first start of the Python sidecar no longer hangs for a minute when one address of the download server is down. After five seconds it tries the next one.
- `@vouch-protocol-official/mcp-guard` works with `@modelcontextprotocol/sdk` 1.24 or later, and with zod 3.25 and 4.
- Rust: `links_from_parent` takes the keys you know and the time. `IssueRequest` has `known_keys`, and a `delegation_links` request needs `now`.
- Keys that pass through the C, UniFFI and Python layers of the core are wiped from memory after use.

### Removed

- `add_personal_root`, `remove_personal_root` and `personal_roots` from `vouch.policy.personal`. Use `vouch trust` and `vouch untrust`.

### Security-relevant behaviour

**Stopped agents and grants you took back**

- When you sign a status list again and put it on your web server, a Python guard uses it at the next call that needs a newer one. On 4.3.0 it could go on saying no for up to five minutes.
- An AI assistant can now ask whether a grant, or any grant above it, was taken back, with the `check_revocation` tool. On 4.3.0 it was told that most grants are invalid, because they last longer than an hour or name no target. When a website it needs does not answer, it says so.
- Once a server has a list of stopped agents, a list that is missing, damaged or not understood refuses every call. A server does not start with a list it cannot use.
- A grant that was stopped stays stopped when its issuer signs the same grant again.
- `vouch delegate --status-list` never gives two grants the same place in a list, not even after the first one ended.

**What a credential must hold**

- A credential must hold everything the specification asks for: the Vouch Protocol context in `@context`, a DID in `credentialSubject.id`, `intent.action`, `intent.target` and `proof.created`. Everything that Vouch Protocol signs has these already.
- `intent.action` and `intent.target` must be text, or a list of texts, and never empty. If there is an `intent.delegatee`, it must be a DID. Signers refuse anything else, and verifiers refuse it too.
- A DID must be written the way the W3C rules say: the method in small letters, and an id of letters, digits, `.`, `-`, `_`, `:` and percent codes. A longer address with a path, a `?query` or a `#fragment` is refused, and so is text with a space in it.
- Only a grant may leave `intent.target` out, and only where it is checked as a grant. A credential that is used to act must name its target, even when it names a delegatee, and the refusal says why. If your own program checks a grant by itself, tell it so: `as_grant=True` in Python, `asGrant: true` in TypeScript, `WithGrantRole()` in Go, or `credentialRole: "grant"` in a decision request. `vouch verify` sees it by itself.
- JSON that names the same thing twice is refused everywhere: by the verifiers, by `vouch verify`, by the checks that look at the structure alone, and by every function of the Rust core that reads JSON, in every language. The authority freshness check refuses a policy flag that is not true or false.
- The TypeScript SDK refuses `undefined` inside a list when it signs or verifies. Before, it wrote `null` there.

**Grants made from other grants**

- Every link in a chain of grants must be complete. It holds `parentProofValue`, `validFrom`, `validUntil`, an `intent` with its `resource`, and the whole signed grant. Anything less is refused as `malformed_delegation`.
- Nobody can be in one chain of grants twice. A grant that goes back to somebody who is already in its chain is refused as `delegation_cycle`, and so is a grant to its own issuer. Signers do not make one. The same holds for a chain that is checked on its own, and for a fleet chain.
  - The same DID in another spelling counts as the same, such as a `did:web` with capital letters in its host. A verifier also refuses two different names in one chain that have the same Ed25519 key.
- A fleet chain ends at a replica. One that goes on after it is refused as `replica_chain_too_long`.
- The fleet checks in Python and TypeScript first make sure that each credential was given to the one who signed the next. Only then do they verify it or look anything up. Every credential above the last one is checked as a grant.
- A fleet chain has limits: 1 MiB for all its credentials together, and as many grants as you allow with `maxDepth`. One that is over a limit is refused as `verifier_budget_exceeded`. That refusal now says which limit it was, `size` or `depth`: in `limit` for a decision, in `chainLimit` for a credential request, and in Go's `VerifyWithOutcome` too. In Go, `WithMaxDepth` sets the number of grants.
- Spending limits compare numbers exactly, however large they are. A negative amount is refused.
- An empty list of trusted roots (`trusted_roots=[]`, `trustedRoots: []`, `WithTrustedRoots()` in Go) trusts nobody, so a credential without a chain is refused. An entry that cannot be read is an error: Python raises `ValueError`, and a decision request with such an entry in `trustedKeys` is refused. A root's key may be given as an Ed25519 Multikey.
- An agent cannot give itself an identity credential. One whose subject is its own issuer is refused, and the builders will not make one.

**Signatures and post-quantum keys**

- Every signature on a grant or a status list must check out against a key of its issuer. If one was made with a key the verifier does not know, the whole grant or list is refused. For a grant the reason is `delegation_signature_invalid`.
- `credential.requireSuites` counts for the credential itself, for every grant and for status lists. A status list must carry exactly the proofs you ask for, SLH-DSA included. The list of a grant's issuer must also carry a proof for each post-quantum key that issuer is known to have, the keys in its DID document included.
- If you pin somebody's Ed25519 key, the post-quantum keys they publish still count. The verifier reads them and asks for those proofs, on credentials, grants and status lists. For this, Python and TypeScript fetch the DID document of a pinned `did:web` or `did:webvh` issuer when DID resolution is on, and Go reads the log of a pinned `did:webvh` issuer.
- You can ask for post-quantum proofs when you check a status list by itself, too. Python takes `require_post_quantum` and `require_suites`, TypeScript takes `requirePostQuantum` and `requireSuites`, and Go has `RequirePostQuantum`, `RequireSuites` and `IssuerSLHDSA128Key`. A post-quantum key that you hand over makes its proof required on the list, and it must verify.
- A SPIFFE binding that comes with a call does not count when your policy asks for post-quantum proofs, also when it asks with `credential.requireSuites`. This holds for the guards in Python, TypeScript and Go.

**Lookups over the network**

- The Python and TypeScript guards read `network.fetchHosts` exactly. A subdomain of a host on the list, or the same host on another port, is not on the list. They use it for every DID document, log and status list they fetch.
- A status list address that is not https, or that has a user name or password in it, is refused by every guard. The guard's log says so.
- `vouch.verify` with a policy, and the checks of the MCP signer, look things up on those hosts only too.
- The MCP signer's `evaluate_freshness` and `check_intent_freshness` take a key only from where the policy lets them. A key you pinned always wins over the one on the website.
- The MCP signer's `robot_check_action` says no to a robot permission that does not name one robot by its DID.
- Your policy can ask for a second, post-quantum signature. The MCP signer's tools for robots, authority states and disconnected machines then say no to anything without it.
- A status list with more than 10,000 values in it, or a DID document with more than 100,000, is refused, in Python and TypeScript. Reading a much larger one could fill the memory of a server.
- A credential can say where to look up whether it was taken back. If that can't be looked up, the credential is refused.
- The lists that Python keeps in memory take 64 MiB at most.

**A fresh yes for the most sensitive calls**

- `intentSealMaxAge` in the policy says how fresh the sealed intent of a call must be. A guard then refuses a call with `intent not fresh` unless its credential carries a receipt for it from your escrow, signed with the key you gave the guard (`escrow_key` in Python, `escrowKey` in TypeScript). The receipt must be recent enough, and newer than the last heartbeat when the guard is told of one (`last_pulse`, `lastPulse`). A guard with no escrow key refuses every call on such a tier.
- No tier asks for this unless your policy sets it. On 4.3.0 the policy said 300 seconds for `sensitive` and 60 for `critical`, but no Python or TypeScript guard checked it. The core has no such default any more either. The two values are still there to choose (`reference_requirement` in Python, `referenceIntentMaxAge` in TypeScript, `ReferenceRequirement` in Go).

**Files and downloads**

- A private key file that other users can read or change is refused in Python, TypeScript and Go, on every system but Windows. The message shows the `chmod 600` that fixes it. Before, you got a warning and the file was used.
  - A file that belongs to root is used when only root and the file's group can open it. That is how Kubernetes hands over a key. A more open one is refused, and the message names the two settings to change.
  - The same holds for a saved identity, for the sidecar's saved token and for the media server's token. Each must be an ordinary file that belongs to you, or to root as above.
  - You can name a key file through a link. The link must belong to you or to root, and so must a link that it leads to. A link in `~/.vouch/keys` that may lead to a key is not followed, and the message says so. Put the file itself there. To sign with it where it is, convert it with `vouch keys convert` and set `VOUCH_KEY` to the new file. The new file has no passphrase.
- `vouch sidecar` and `vouch-sidecar-ts` are stricter about the program they download and run:
  - They never follow a download from https to plain http, not even to this machine.
  - They refuse a version or a pinned hash with anything after it.
  - They refuse a home folder that other users can change. They never use a download folder or a saved program that is a link or that other users can change.
  - A saved program with no pinned hash is checked before every run against the hash from its download. One with no such record is never run.

**The sidecar, agent cards and vouchers**

- The Go sidecar remembers your first approval for credentials and for grants separately, and always asks before it signs content. It checks a request for a grant before it asks you, and remembers your approval only after the grant was signed.
- A single-use agent card is used up only when every check passed, so a refused card can be used again after you fix the cause. It may live no longer than `max_lifetime`, and its check is logged once.
- A quorum that asks for more validators than you named is refused. A voucher signature that has ended, or whose times cannot be read, is refused too.
- The Go guard and verifier now do what the others do. If a key lookup fails, the DID is refused. A pinned Ed25519 key that cannot be read stops the guard from starting. The issuer's key is looked up only after its chain checked out. The trust levels are 0.5, 0.75 and 0.9 for the three tiers. A `clockSkew` or `statusMaxAge` of zero stays zero. `intentSealMaxAge` counts as in Python and TypeScript.

### Fixed

- A route record now lasts at least as long as you ask. Its end time is kept in whole seconds, and it used to be rounded down. So a record for 1 second, made at 12:00:00.98, ended at 12:00:01, only 20 ms later, and a server could turn it away as already over. Now the end time is rounded up.
- `vouch run --grant` on Linux 6.9 and newer: an agent can use process handles (`pidfd_open`) again. Before, every one was refused, so a program that uses them to stop or watch a program it started could not. An agent still cannot signal a process outside its own tree, or take its files.

## [4.3.0] - 2026-12-06

### Changed

- did:key credentials name their key the way the did:key method does. A proof signed by a did:key identity names its key as `did:key:<key>#<key>`, with the key value as the fragment, in every SDK (Python, TypeScript, Go, .NET, JVM, Swift and the Rust core). did:web and did:webvh signers keep `#key-1`, and post-quantum proofs keep `#key-2` (ML-DSA-44) and `#key-3` (SLH-DSA). Key files keep their format.
- Proofs carry the document's `@context` as eddsa-jcs-2022 describes. Every Data Integrity proof Vouch Protocol signs (eddsa-jcs-2022, mldsa44-jcs-2024 and slhdsa128-jcs-2024, each member of a proof set included) holds a copy of the credential's `@context`. The signature is the same with or without it, and proofs signed before this release keep verifying.
- An escrow receipt and a pacing record may carry a proof `@context` that is an exact copy of their own.
- New helpers name a signer's key and check a proof's key name in one place: `signerMethod` and `proofNamesIssuer` in the core's proof rules, `data_integrity.signer_verification_method` and `data_integrity.proof_names_issuer` in Python, `signerVerificationMethod` and `proofNamesIssuer` in TypeScript, `signer.SignerVerificationMethod` and `signer.ProofNamesIssuer` in Go.
- Robotics: a robot signs a custody head (`build_custody_head`) naming the sale it now follows and its owner. `verify_custody_chain` names a current owner only when that head confirms the end of the chain; `history_only=True` checks past sales alone. A wear reading and a custody head can echo a verifier's challenge, and `verify_wear_chain` takes `max_age_seconds`, `from_proof` and `challenge`.
- Robotics: `build_geoscoped_grant` takes a required `valid_seconds`, so every grant tied to a place also ends in time.
- `vouch init --yes` (and any run without a terminal) encrypts the new key with `VOUCH_KEY_PASSPHRASE` when it is set, so an unattended setup can save the key locked. `--no-passphrase` saves it without a passphrase and without asking, at a terminal too. The same holds for `vouch root init` and `vouch agent enroll`.
- `vouch agent enroll` chooses its issuer and reads the recognition before it makes a new agent key, so a failed enrollment leaves no key behind. When several identities are saved, `vouch root recognize`, `vouch root issue-identity` and `vouch agent enroll` name the flag that picks one (`--root-did` or `--issuer-did`).

### Added

- Every `vouch` command-line flag has a note on when to use it, with a real case. The notes show on the command-line reference page and in the knowledge base (`cli-flags.md`).
- Versions and upgrades: the FAQ, the Help guides, the Support page and the AI assistants explain what each of the three version numbers means and how to pin.
- A step-by-step guide to the Pacing Profile (`docs/guides/pacing-profile-guide.md`) with a walkthrough script that runs every check (`examples/pacing/pacing_walkthrough.py`).
- A draft mapping to India's Digital Personal Data Protection Act, 2023 and the DPDP Rules, 2025 (`docs/compliance/dpdpa.md`), first on the compliance page.
- Twelve guides for autonomous vehicles (`docs/guides/autonomous-vehicles/`), from vehicle identity and software updates to event recorders, resale and the in-car AI assistant, each with a script that runs (`examples/autonomous_vehicles/`).

### Security-relevant behaviour

- An Ed25519 proof by a did:key issuer is accepted only when it names `did:key:<key>#<key>` or the earlier `did:key:<key>#key-1`. A proof that names another key's value, any other label, or no fragment is refused.
- A wear history is accepted only when it is whole at both ends: its first reading starts the history (or links to the proof the verifier names), and its newest reading is no older than a day by default and carries the verifier's challenge when one is given.
- A chain of custody names a current owner only when the robot's own custody head, signed by the robot, names the last transfer and its new owner and is fresh. Without a head, the chain is refused unless only the history was asked for.
- A geoscoped grant without a `validUntil` is refused.
- A safety record checked without its ledger is accepted only when the verifier names its issuer as trusted.
- A proof that carries an `@context` is accepted only when the document's `@context` starts with every value of the proof's, in the same order; any other proof `@context` is refused. The proof configuration is then hashed with the proof's `@context`.

## [4.2.3] - 2026-12-05

### Changed

- `vouch verify --json` says why a credential was refused: `{"valid": false, "reason": "...", "iss": "..."}`, with the same reason the plain output prints (for example "the signature does not verify" or "the credential expired"). The exit code stays 1, and the output for a valid credential is unchanged.
- `vouch init` shows a key file under your home folder as `~/...`, so a screen recording or a pasted log does not show the home folder's name. The `export VOUCH_KEY=` line it prints still works as shown.
- When a verifier trusts some names and a credential comes from a signer that is neither one of them nor carries a grant from one, `vouch verify` says so in a plain sentence, with the next step (`vouch trust <DID>` or `--trust`). The `--json` reason gives the same sentence.
- `vouch verify missing.json` says the file was not found and names it, and an empty file is reported as empty. The exit code stays 1.
- `demo/vouch_demo.sh` walks the first five minutes: an identity, a signed payment, a verifier on another machine that refuses until it trusts the agent, an edited amount, and another agent signing in the trusted agent's name.

## [4.2.2] - 2026-12-05

### Changed

- On a console that cannot show emoji, the `vouch` command now leaves them out, with no `?` in their place, and a few arrows print as `->` and `<-`. A console that can show them, such as Windows Terminal, still does.

### Added

- vouch-mcp-signer is listed in the official MCP registry automatically after each PyPI release.

## [4.2.1] - 2026-12-05

### Fixed

- The `vouch` command prints on a console whose code page cannot show every character (the default on many Windows systems): a character the console cannot show appears as `?`, and `vouch init` and every other command run to the end.

## [4.2.0] - 2026-12-05

### Added

- `vouch run --grant` adds kernel enforcement from a signed grant. A new Go helper, `vouch-ebpf` (in `ebpf/`, built on `cilium/ebpf`), loads eBPF programs that check every file open, create, remove and rename and every outbound connection of the agent's process tree against the grant's `kernelScope`, refusing anything not listed. The rule set is compiled the same way every time, so anyone holding the grant can recompute its digest, and the helper refuses a rule set whose digest does not match. Single-use rules are spent on first use. A grant chain becomes nested cgroups, each grant may only narrow the one above it, and the kernel checks every level. `--audit FILE` writes each allow and deny decision as a JSON line. With a grant, `vouch run` refuses to start unless the kernel enforces both the file and the connection rules, refuses to run the agent as root or with capabilities, and checks each grant's revocation status (`--kernel-optional`, `--allow-privileged-agent` and `--grant-offline` turn these off and the report says so). `--grant` needs `--grant-issuer DID`, and `vouch run` refuses a root grant from any other issuer and a grant file that sits where the agent can write (the workspace, a `--rw` path or a path the grant itself lets the agent write, reached directly, through any chain of symbolic links or through a bind mount, or a grant file with a second hard link); `--grant-any-issuer` accepts both, for a grant the user signed for that run, and the report records `issuerPinned`. The agent may make only TCP, UDP and routing netlink sockets, cannot reach local Unix-socket services or name a Unix socket, cannot listen, cannot signal, trace, read the memory of, take open files from, renice or reschedule processes outside its tree (signal-driven I/O included), changes only its own resource limits, uses no System V IPC, POSIX message queues or kernel keyring, watches only files and folders it may read, and cannot change file flags, add or remove fscrypt keys, or make, snapshot or remove btrfs and bcachefs subvolumes; sockets handed in from outside the tree are judged by the same connection rules, and a socket on standard input or output is refused. A system call filter (x86-64 and 64-bit Arm) refuses signal-driven I/O and changing a file's owner on every kernel and stands in for the socket and process rules on kernels without BPF LSM; on other machines a grant runs only with `--kernel-optional`, and the agent always runs with no_new_privs. A grant needs the Landlock fence too, unless `--grant-without-landlock` is passed with `--allow-unfenced`. The helper runs in its own session, ignores signals and is never picked by the out-of-memory killer, the agent's tree has memory and process limits no higher than those of the cgroup `vouch run` runs in, and if the helper is killed or stops being readable `vouch run` ends the agent's whole tree at once (through the tree's `cgroup.kill`, which the helper hands to the user on Linux 5.14 and newer) and records that enforcement ended early. A full audit disk is reported as `auditComplete: false`. Shared vectors are in `test-vectors/kernel-rules`.
- `vouch run --grant` checks every packet the agent's sockets send, on its way out, by destination address and port. Packets to an address or port the grant does not list are refused, so a socket that never passes the connection checks (a ping socket sending to an address it never connected to, or a raw socket where one could be made) is still held to the grant. Packets carrying IPv4 options or IPv6 extension headers, which could route them somewhere other than their destination, and later pieces of fragmented packets are refused too. Dropped packets are written to the audit file. The packet check runs on every kernel, with or without BPF LSM, and the helper loads nothing where it cannot be attached.
- A grant's `kernelScope` takes `icmp` entries (`{"kind": "icmp", "host": "192.0.2.10"}`). ICMP is refused unless the grant has an `icmp` entry for the destination, and ping sockets are refused unless every grant in the chain has one. The shared vectors in `test-vectors/kernel-rules` cover them.
- Signals sent any way (`kill`, `tgkill`, `rt_sigqueueinfo`, `pidfd_send_signal`, to a process group or to every process) to a process outside the agent's tree are refused, and so is tracing it; the same calls work on the agent's own children.
- Rust core: `vouch-core` builds without the standard library for microcontrollers, such as the Raspberry Pi Pico (RP2040) and the ESP32-C3. With `--no-default-features --features alloc` it verifies Ed25519 credentials, canonicalizes JSON (JCS), resolves did:key, checks grant chains and checks robot commands, with the time passed in by the caller, and it gives the same bytes and verdicts as the default build. In that build, anything that needs an OS random source, the system clock, reading gzip or transcendental math is refused with an error. Writing a status list works there too, with the same bytes. JSON nested more than 32 levels deep is refused in that build before it is parsed, so a hostile input cannot run a small stack out. See `docs/microcontrollers.md`.
- Guard adapters can read the mTLS peer's SPIFFE ID from the TLS connection themselves, on request, given the trust bundle of each trust domain you accept. Python: `RouteGuard(guard, peer_certificate=PeerCertificate({"example.org": [ca]}))` reads the client certificate from the ASGI `tls` extension, and `tls_extension_from_ssl_object` builds that extension for a server hook (uvicorn, Hypercorn, Daphne and Granian do not fill in the client certificate today). TypeScript: `checkRequest(guard, request, { peerCertificate: { socket: req.socket, peer: new PeerSpiffe({ bundles }) } })`. Go: `spiffe.NewPeerReader` with `PeerFromRequest` and `CallFromRequest`, which verify the presented certificates against the bundle, so go-spiffe's `tlsconfig.MTLSServerConfig` works. Each feeds the SPIFFE bridge, and each is off unless you turn it on. Guide: `docs/spiffe-bridge.md`.
- TypeScript: the SPIFFE bridge (`SpiffeBindings`, `issueBinding`, `verifyBinding`, `peerSpiffeIdFromSocket`, `peerSpiffeIdFromCertificate`) and the Guard option `spiffe`, with the same reason codes and details as Python and Go. With no TLS or no client certificate the reason is `svid_unavailable`, and a binding key resolver that fails gives `binding_key_unresolved`, in all three languages. It reads the SPIFFE ID from the URI SAN of the certificate Node.js reports as verified, with no new dependency. The binding is byte for byte the one in the shared vector `test-vectors/spiffe/binding.json`. An SVID is not fetched from the Workload API in TypeScript, because no maintained Node.js library exists. A runnable example is in `packages/sdk-ts/examples/spiffe-peer-guard.ts`.
- Rust core: one JSON entry each for Data Integrity proofs and key formats (`vouch_proof_rules`, WASM `proofRules`), protocol times (`vouch_time_rules`, `timeRules`), the root of trust (`vouch_root_of_trust_rules`, `rootOfTrustRules`) and identity recovery (`vouch_recovery_rules`, `recoveryRules`), with the same functions in UniFFI (Swift, Kotlin) and the Python extension. WASM also gains `reasoningRules` and `authorityStateRules`.
- Root of trust: credentials can be built for any issuer DID and signed by any signer, a cloud KMS key included, and a robot's identity chain can be checked against pinned trusted roots in every SDK.
- Live authority co-sign: building the signed bytes and checking a co-sign run on the core (`cosignSigningInput`, `verifyLiveCosign`).
- Key files: reading and writing a `secretKeyMultibase` runs on the core (`secretMultikeyEncode`, `secretMultikeyDecode`).

### Changed

- Every SDK now writes a status list's `encodedList` with the same bytes. The core compresses the list exactly as zlib does at its highest level, so Python, TypeScript and Go all produce the text the shared vector pins.
- Data Integrity proofs, proof sets, Multikey and base58, the strict Ed25519 checks, ML-DSA-44 key checks, protocol times, the root of trust, identity backups and recovery, reasoned actions and the intent recheck, did:webvh log checks and DID document keys run on the core in Python, TypeScript and Go. Each SDK keeps its own fetching, caching, stores and key handling, and gives the same reason in the same words.
- A reasoned action, an escrow receipt and a resealed intent signed by the core carry the time of signing as their proof's `created`, as the Python SDK always wrote it.
- A did:webvh log is checked in one call, so a resolution deadline is checked just before and just after the log check rather than between its entries.
- Rust core: the revocation tree builds its root and its non-revocation proofs with a heap stack of its own instead of recursion, so a microcontroller with a small stack can build them. The roots and proofs are byte for byte the same. In the build without the standard library, the root of trust and robot identity builders also take an over-deep `credential_status` apart without recursion before they answer.
- Rust core: secret key text from `secretMultikeyEncode`, and the recovery shares and identity read by the recovery entry, are written into one buffer of exactly their size, so no temporary copy of a key is left behind, and that buffer is wiped when it is released.
- SPIFFE: Python `x509_svid_facts` and Go `X509SVIDFacts`, both in 4.1.0, now check the time window of the leaf certificate only, so an expired intermediate on the path to the bundle gives `svid_untrusted` (it was `svid_expired`) and an expired intermediate is accepted when no bundle is given; Go `PeerID` with no peer certificate gives `svid_unavailable` (it was `svid_malformed`).
- `vouch sidecar --help` and `vouch-sidecar-ts --help` (or `-h`) print what the command does, which sidecar release it would download and the settings it reads, with no download, when no sidecar binary is installed yet. With a binary installed, they print the sidecar's own flags as before.
- PyPI releases publish `vouch-mcp-signer` and `vouch-mcp` once the matching `vouch-protocol` version is live, so they install as soon as they appear.
- The Verified Contributor certificate is minted from the push to main that merges a pull request, and first-time pull request authors are greeted by an hourly check of the open pull requests.
- Every pull request builds the Swift SDK on macOS against the Rust core from the same commit and runs its tests.
- Website: the support, conformance and onboarding pages name the 4.2 releases, the sidecar image examples use `ghcr.io/vouch-protocol/sidecar:0.6.0`, the JVM quickstart builds the package from source, and the Go quickstart points to the ready-made sidecar binaries.

### Fixed

- A raw ML-DSA-44 public key is always read as the key, whatever byte it begins with. About one key in 256 begins with the byte that also opens a key map, and the robot credential check in TypeScript, Go and the native SDKs refused every post-quantum credential signed under such a key.

### Security-relevant behaviour

- A guard adapter reads the mTLS peer only from the TLS connection (the ASGI `tls` extension with no `client_cert_error`, a Node.js socket whose `authorized` is true, the certificates a Go request presented), and only when the leaf chains to the trust bundle of the domain its own ID names. A certificate that does not chain to the bundle, a forwarded header such as `X-Forwarded-Client-Cert`, and a request with no TLS give no peer, so a guard given `spiffe=` refuses the call.
- A guard adapter that reads the mTLS peer refuses a certificate with two SPIFFE URI SANs, with none, that is a CA, whose key usage does not allow `digitalSignature` or allows signing certificates, that a CA of another trust domain issued, that chains through a CA outside its path length or name constraints or one with a critical extension the check does not read, or whose trust domain has no bundle, and an adapter given no bundle refuses to build.
- Python, TypeScript and Go judge the chain an mTLS peer sends by the same rules. The intermediates may come in any order. A certificate on the path to the bundle must be inside its validity window, and a certificate the peer sent that is not on that path is ignored. A name constraint on a kind of name the check does not read (a directory name, an otherName) refuses the chain when its extension is critical and is ignored when it is not. The shared vector `test-vectors/spiffe/svid-chains.json` holds these cases for all three.
- The TypeScript peer chain search is bounded and strict: a chain of more than nine certificates is refused, a certificate sent twice (or re-issued with the same subject, key and issuer) counts once, the search stops after 64 signature checks, and name constraints with an empty list, an unknown kind of name, a minimum above zero or a maximum are refused.
- A live authority co-sign must carry a strict Ed25519 signature (the same rule as every other signature in the protocol).
- A signature is always checked over the credential exactly as given. A credential that holds a value with no JSON form (a NaN, an infinity, text with a lone surrogate) never verifies, in Python, TypeScript and Go alike.
- A root credential with no JSON form is checked and refused (`root_not_a_credential`) rather than skipped, and a required action with no JSON form matches no action.
- A live authority co-sign's age limit may be a whole or a fractional number of seconds. Anything else (true or false, text, an infinite value) is refused as a caller error.
- A request nested more than 128 levels deep is read on a thread with its own 8 MiB stack, so a deep credential is checked the same way on a thread with a small stack. In TypeScript, a core call that runs out of stack stops the core for the rest of the process.
- Base58 encoding takes at most 8,192 bytes.
- A DID document with a value that has no JSON form (a lone surrogate, a NaN) requires the post-quantum proofs, so a damaged key listing cannot drop them.

## [4.1.0] - 2026-12-05

The protocol's rules now run on the Rust core in every SDK: the TypeScript SDK through WebAssembly, the Python SDK through a built-in extension and the Go sidecar through cgo. Verifying, signing, delegation and grant chains, attenuation, authority state, session vouchers, the robotics profile and status lists are written once, in Rust, and every SDK gets the same answer in the same words. A proof set can carry a third proof, SLH-DSA, and a verifier can name the proofs it requires.

### Added

- TypeScript: `verifySessionVoucher` checks a SessionVoucher (one validator, or M of N with `threshold`), and `evaluateTrust` reports its decayed trust against a threshold. The types are `TrustedValidators`, `VerifySessionVoucherOptions`, `SessionVoucherVerdict` and `SessionTrustEvaluation`.
- TypeScript: `initCore(bytes)` loads the core in a browser or an edge runtime. Node loads it on first use.
- TypeScript: a verified result carries `issuerKey`, the key the proof was checked against.
- TypeScript: the guard checks session vouchers and authority state for every tier that asks for them. `AuthorityFacts` gains `state` and `trustedAuthorities`.
- TypeScript: the verifier option `chainRequiredOutsideRoots`, and in Go `signer.WithChainOutsideRoots()`, for a host that applies its own chain rule.
- Go: `signer.VerifyWithReason` returns why a credential was refused, in the same words as the Python and TypeScript SDKs.
- Rust core: WASM exports and C ABI functions for the verifier's decision, the delegation chain, trusted roots, grant chains, attenuation, authority state, lineage, session vouchers and decayed trust, all JSON in and JSON out.
- Robotics: the embodiment fork check (one robot identity attested on two bodies at overlapping times) sorts the time windows once, so a long history is checked quickly. Python, TypeScript, Go and the Rust core give the same answer, checked against the new shared vector `test-vectors/robotics/fork_vector.json`.
- A proof set may also carry an SLH-DSA proof (`slhdsa128-jcs-2024`, SLH-DSA-SHA2-128s from FIPS 205). The Ed25519 proof stays required, and every proof in the set must verify. `vouch init --add-post-quantum-key --slh-dsa` adds the key (`#key-3`), and key files and `VOUCH_KEY` carry it.
- A verifier can name the suites a credential must carry with `credential.requireSuites` in the policy file (`require_suites` in Python, `requireSuites` in TypeScript, `WithRequireSuites` in Go). A credential without one of them is refused. It is off by default.
- An SLH-DSA key can be pinned in the policy's `trust.keys` (`slhdsa128`, next to `ed25519` and `mldsa44`) or answered by your own lookup (`slhdsa128_key_resolver` in Python, `slhdsa128KeyResolver` in TypeScript, `WithSLHDSA128KeyResolver` in Go). The positional `verify_with_keys` bindings take the SLH-DSA key too: the C function `vouch_verify_with_keys` has a new `slhdsa128_public_b64` argument after the ML-DSA-44 key.
- Robotics: every robotics check and builder has one JSON entry point on the Rust core (C ABI `vouch_robotics_call`, WASM `roboticsCall`, Python `vouch._core.robotics`, Go `core.Robotics`, and `Call` in .NET, JVM, C++ and Swift). A builder can also be prepared for a signer the core does not hold, such as a cloud KMS key (`prepare:<builder>`, then `finish` with the signature).
- Robotics: long black-box, safety and perception logs and long embodiment histories are checked in segments, with bounded memory: `verify_log_stream` and `check_no_fork_stream` in Python (`vouch.profiles.robotics.segments`), `verifyLogStream` and `checkNoForkStream` in TypeScript, `VerifyLogStream` and `CheckNoForkStream` in Go. The state between segments is plain JSON, and a 32-byte `stateKey` protects it while it is stored. Shared vector: `test-vectors/robotics/segment_vector.json`.
- Robotics: the policy file's `robotics.maxInputBytes` (1 MiB to 1 GiB) and `robotics.maxItems` (10,000 to 50,000,000) raise the limits of the log and history checks; the default is 64 MiB and 1,000,000 items. The C ABI has `vouch_robotics_call_limited` and WASM `roboticsCallLimited`, which allows at most 256 MiB.
- Status lists: the rules for reading a status list run on the Rust core (C ABI `vouch_status_list_rules`, WASM `statusListRules`), and Python, TypeScript and Go use them. A fetched list is cached only after it passed these checks.
- `vouch --version` prints the installed vouch-protocol version.
- `vouch init --help` explains where identities are kept and how to make a second one: give it a domain, or keep it in its own folder with `VOUCH_DIR` (for example `VOUCH_DIR=~/.vouch-second vouch init`). A rerun of `vouch init` that keeps the existing identity says the same.
- `vouch.delegate` takes `max_spend` (written as the grant's `policy.maxSpend`) and `policy` (the grant's other policy keys).
- Framework wrappers carry what each call spends: `amount=` on `vouch.signed`, `vouch.sign_tools` (and the LangChain, LangGraph, CrewAI and AutoGen wrappers that use it), the OpenAI wrappers and the Google ADK `VouchIntegrator`. It names the argument that holds the amount, or is a function of the arguments, and is signed as `intent.amount`. Under a grant that caps spend, a call must state its amount, and a call over the cap does not run.
- OpenAI integration: `signed_tool` and `sign_tools` take `target` and `resource` as a string, a template filled from the call's arguments (for example `calendar:{user}/{day}`) or a function of the arguments. Under a grant the target defaults to the granted target.
- Google ADK: `VouchIntegrator` takes `parent` (a grant or grant chain), `resource`, `target` (string, template or function), `amount` and `valid_seconds`.
- TypeScript: `signAiSdkTools(tools, options)` signs each tool of a Vercel AI SDK tool record before it runs (versions 5 and later, an optional peer dependency). A refused call answers the model with the reason (or throws with `onRefused: 'throw'`), and the tool gets its credential as `vouchCredential` in its call options.
- TypeScript: the Guard option `log` (`true` by default, `false` for no log line, or a function that receives each line and decision).
- TypeScript: `parseKeySpec`, `keySpec`, `loadPrivateKey`, `readKeyFile`, `keyFileText` and `signerFromVouchKey` read `VOUCH_KEY` and the key file the same way the Python SDK and the sidecar do. A key file's ML-DSA-44 key comes along (new `Signer` option `mldsa44Key`).
- TypeScript: `checkIntentFreshness` (the event-triggered intent recheck, on the Rust core) and `issueReplicaIdentity` (one DID per running copy of an agent).
- Go: the `policy` package is public (`github.com/vouch-protocol/vouch/go-sidecar/policy`), and a loaded policy keeps its trust keys, delegate setting, credential limits, freshness tiers and heartbeat validators.
- Go: `signer.Guard` (`signer.NewGuard`, or `policy.Policy.Guard()`) decides one call from a policy with the same steps and refusal words as the Python and TypeScript guards, and `signer.VerifySessionVoucher` and `signer.EvaluateTrust` check a SessionVoucher on the Rust core.
- C ABI: `vouch_sign_dual`, `vouch_generate_mldsa44`, `vouch_mldsa44_sign`, `vouch_mldsa44_verify`, `vouch_sign_authority_state`, `vouch_voucher_authority_problem` and `vouch_reasoning_rules` (reasoned actions and the intent recheck, one JSON request per function).
- .NET and JVM: `VerifyDecision`, `VerifyInputsNeeded`, `IssueCredential`, `ReplayIdentity`, `AuthorityStateRules`, `EvaluateAuthorityFreshness`, `SignAuthorityState`, `VoucherAuthorityProblem`, `LineageRules`, `ReasoningRules`, `GenerateMldsa44`, `Mldsa44Sign`, `Mldsa44Verify` and `SignDual`.
- C++ (`vouch.hpp`): the same functions, and `Agent::trust(did, public_key)`.
- Swift and Kotlin (UniFFI): `verifyDecision`, `verifyInputsNeeded`, `replayIdentity`, `issueCredential`, `authorityStateRules`, `evaluateAuthorityFreshnessJson`, `signAuthorityState`, `voucherAuthorityProblem` and `reasoningRules`.
- WASM: `verifyWithRootKeys`, `verifyDelegatedChain`, `presentedChainProblem`, `fleetRevocationCandidates` and the `recovery*` functions.
- Gemini CLI extension 4.1.0: runs `vouch-mcp-signer` with its policy file, asks at install for `VOUCH_KEY`, `VOUCH_KEY_PASSPHRASE` (both kept in the keychain), `VOUCH_DID`, `VOUCH_POLICY` and `VOUCH_DIR`, and lists every tool the server registers.
- Antigravity CLI: `gemini-extension/` also installs as an Antigravity CLI plugin (`agy plugin install <path to gemini-extension>`, then `agy plugin enable vouch`). It brings `plugin.json`, `mcp_config.json` (runs `vouch-mcp-signer` with `VOUCH_POLICY`, `VOUCH_KEY` and `VOUCH_DID`), an always-on rule and three skills (`vouch-sign`, `vouch-identity`, `vouch-session`). The Gemini CLI extension files stay as they were.
- LangChain MCP adapters: `sign_adapter_tool(..., amount=)` signs what each call spends, as the other framework wrappers do.
- C++ (`vouch.hpp`): `version`, `canonicalize`, `check_json_no_duplicates`, `build_proof`, `verify_proof`, `verify_dual`, `verify_with_roots`, `verify_with_root_keys`, `verify_with_keys`, `check_credential_status`, `verify_status`, `replay_key`, `build_delegation_link`, `verify_chain_time_bound`, `verify_delegated_chain`, `fleet_revocation_candidates`, the `threshold_*` and `recovery_*` functions, and the JSON-request rules (`attenuation_rules`, `check_structure_only`, `delegation_links`, `evaluate_trust`, `grant_chain_rules`, `guard_authority_refusal`, `guard_session_refusal`, `normalize_trusted_root`, `validate_delegation_chain`, `verify_delegation_chain_request`, `verify_session_voucher`).
- .NET, JVM and Swift: `VouchAgent.Trust(did, publicKey)` (`trust` on the JVM, `trust(did:publicKey:)` in Swift) names an issuer the agent accepts.
- `require_pinned_did_key` (Python `vouch.verify`, `Verifier.verify` and `Verifier.check_vouch_credential`), `requirePinnedDidKey` (TypeScript `VerifyOptions`) and `WithoutPinnedDidKey()` (Go) turn the did:key pin rule off for code that decides which issuers to trust after the call. The refusal text is exported as `REASON_UNPINNED_DID_KEY` (Python, TypeScript) and `ReasonUnpinnedDidKey` (Go).
- Framework wrappers for Microsoft Agent Framework (`vouch-protocol[agent-framework]`), Pydantic AI (`[pydantic-ai]`), AWS Strands Agents (`[strands]`), LlamaIndex (`[llama-index]`) and the Claude Agent SDK (`[claude-agent-sdk]`), under `vouch.integrations`. Each has `sign_tools`, and the frameworks that have one also get a framework-wide entry point: `signing_middleware` (Agent Framework, Strands), `sign_toolset` (Pydantic AI) and `signing_hook` (a `PreToolUse` hook for the Claude Agent SDK). They take `parent`, `target`, `resource`, `amount`, `valid_seconds`, `on_signed` and `on_refused`. Guide: `docs/integrations/agent-frameworks.md`, examples `examples/05_integrations/11_agent_framework.py` to `16_mastra.ts`.
- TypeScript: `signMastraTools(tools, options)` signs Mastra tools (`@mastra/core`, an optional peer dependency) with the options of `signAiSdkTools`. Each tool keeps its class, and its context carries `vouchCredential`.
- ROS 2 action gate (`integrations/ros2`, `vouch_ros2` 2.3.0): proposed actions are signed action requests from planners listed in `request.trusted_planners_json`, or from planners holding a grant from an operator listed in `request.trusted_operators_json`. New helpers `sign_action_request` and `sign_operator_grant`, the `vouch_gate_selftest` command (thirteen cases), `verify_blackbox_file` for a black-box log of any size, and a CI job that builds and tests the package in the `ros:jazzy` and `ros:humble` containers.
- Ready-made wheels for 32-bit Arm (armv7, glibc and musl), so `pip install vouch-protocol` works on 32-bit Raspberry Pi OS with no compiler. Each wheel is imported on an emulated armv7 CPU before it is published.
- SPIFFE bridge (`vouch.identity.spiffe`, extra `spiffe`; Go `go-sidecar/spiffe`): an agent signs a `VouchSpiffeBinding` credential that ties its DID to the SPIFFE ID of the workload it runs as, after its current SVID is checked. `Guard(policy, spiffe=SpiffeBindings(...))` with `Call(peer_spiffe_id=...)`, and in Go `signer.WithGuardPeerCheck`, refuse a call whose mTLS peer is not the bound workload. Shared vectors: `test-vectors/spiffe/binding.json` and `svid-chains.json`. Guide: `docs/spiffe-bridge.md`.
- OpenTelemetry spans for sign, delegate, verify, guard, heartbeat and session voucher checks: `vouch.telemetry.enable()` in Python (the `tracing` extra), `enableTelemetry(tracer)` in TypeScript. The Go sidecar's span carries `vouch.operation` and `vouch.decision`. Off by default. Names: `docs/observability/opentelemetry.md`.
- `vouch history <did>` (and `vouch.accountability.history`) merges the audit trail, flight recorder, transparency log receipts, grants, a validator's revocations and session lineage, and session vouchers for one agent into one timeline, and checks every record. It exits with 1 when a record failed its check. Guide: `docs/agent-history.md`.
- Robustness checks: `tests/claims` lists every security claim of this changelog and of the specification with the tests that check it, and `tests/claims/check_claims.py` fails when one has no test. `tests/xlang` runs the same cases through Python, TypeScript, Go and the Rust core, `tests/differential` compares them on seeded random cases, and the core has cargo-fuzz targets (`core/vouch-core/fuzz`). The workflows `robustness.yml`, `fuzz.yml`, `mutation.yml`, `fresh-install-journey.yml` and `sidecar-release-recheck.yml` run them.

### Changed

- Python: `vouch-protocol` carries the Rust core as a built-in extension (`vouch._core`). `pip install vouch-protocol` is still one package, with one ready-made wheel per platform that covers Python 3.9 and later. A platform without a ready-made wheel builds from source, which needs a Rust toolchain, and so does an editable install for contributors (`pip install -e ".[dev]"`).
- Python: the verifier's decision, signing, delegation and grant chains, attenuation, trusted roots, lineage, session vouchers, decayed trust, authority state and JSON canonicalization run on the core. A credential returned by `Signer.sign` is a new object that shares nothing with the caller's intent or chain, and a `valid_from` without a time zone is refused.
- TypeScript: `@vouch-protocol-official/core-wasm` is a regular dependency of the SDK, and npm installs it with the SDK.
- Go: the sidecar and its `signer` package link the Rust core through cgo. The sidecar's HTTP API (routes, fields and status codes) stays the same.
- The Go sidecar comes as ready-made binaries, since `go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest` cannot build a program that links the Rust core. Each `sidecar-v*` release carries binaries for Linux (amd64, arm64), macOS (amd64, arm64) and Windows (amd64), a `SHA256SUMS` file and a build provenance attestation. Get the binary from a release, the container image `ghcr.io/vouch-protocol/sidecar`, or build it from source with `go-sidecar/build-native.sh`.
- `vouch sidecar` and `vouch-sidecar-ts` download the release binary for their platform when they find none, hold it to the SHA-256 hashes the package ships for that release and to the release's `SHA256SUMS` before making it executable, and keep it in `~/.vouch/bin`. A cached binary is hashed again before it runs. A binary that does not match is deleted and never run. `VOUCH_SIDECAR_NO_DOWNLOAD=1` turns the download off, `VOUCH_SIDECAR_VERSION` picks another release (checked against its `SHA256SUMS`, with a warning), and `VOUCH_SIDECAR_RELEASES` points at a mirror (https only, every redirect included).
- The Go sidecar is 0.5.0.
- The Go sidecar takes its key from `--key` or `VOUCH_KEY`: `VOUCH_KEY=ephemeral` for a random key that lasts one run, and `VOUCH_KEY=kms:aws:<key>` or `kms:gcp:<key version>` for a cloud key.
- `vouch init --add-post-quantum-key` also updates the identity's key file, so the file holds both keys. A file that holds other keys, or is a link, is left as it is and the reason is printed.
- TypeScript and Go: with trusted roots named, a credential from an issuer outside them that carries no delegation chain is refused with `delegation_chain_required`, as the Python verifier does.
- TypeScript and Go: the composite post-quantum proof is refused everywhere, matching the 4.0 rule.
- TypeScript: a value with no JSON form (NaN, Infinity) is refused before it reaches the core, as in Python.
- TypeScript and Go: a grant issuer's key is looked up, and its DID document fetched, only after every grant above it has verified, as in Python.
- TypeScript: a JWK or Multikey key goes to the core as given, so a JWK `x` with one trailing `=` is accepted, as in Python. A did:key issuer whose key does not match the signing key is refused at signing.
- Go: refusal texts match the Python and TypeScript SDKs word for word, including the sidecar's 403 answers for grant refusals ("Delegation refused ..."). Times are read to the microsecond, and credentials returned by `Sign` are decoded JSON.
- Rust core: a credential that names its parent grant by `parentGrantDigest` is accepted with trusted roots named, as in Python. A missing or malformed validity window on an authority state reads as not valid. A negative rate limit is refused. The JSON entry points read their options strictly: a member of the wrong type is an error, never a default, and the session check needs `trustThreshold` and `quorum` when validators are named. A trust value that is not a finite number is refused (`TrustEntropyError` in Python).
- Spec: section 10.4.1 lists the MCP tools by the names the server registers.
- The proof-set calls (`verify_proof_set`, `verify_dual` and their bindings in every language) refuse an array that is not a proof set: a proof of another cryptosuite, no `eddsa-jcs-2022` proof or more than one, or two proofs of one post-quantum suite.
- The Amnesia bridge's post-quantum choice is `cryptosuite="mldsa44-jcs-2024"` (`'mldsa44-jcs-2024'` in TypeScript). The composite identifier is no longer a choice.
- The Rust core takes trusted roots from the request only. The decision request member `rootsFromDefaults` is now `chainRequiredOutsideRoots`.
- The C function `vouch_verify_with_keys` has a new `slhdsa128_public_b64` argument after the ML-DSA-44 key, and the positional `verify_with_keys` bindings take the SLH-DSA key too (UniFFI `slhdsa128_public_key`, a last optional argument in WASM, .NET and Swift, an overload on the JVM, a defaulted argument in C++).
- Robotics: a safety record or perception log entry carries the entry number it is given (`seq`). Before this, every appended entry was written as number 0.
- Robotics: the threshold checks (count consistency, confirmed location, cross-checked perception, node standing, quarantine, custody chain, conditional revocation) take the signed credentials, keys and trust settings, and the core verifies each credential. Lists of results checked elsewhere are no longer taken.
- Robotics: with member credentials and no trusted issuers set, node standing and quarantine trust nobody: standing is 0 and nothing counts toward a quarantine.
- Robotics: reasons that quote a number or a list use the core's formatting in every language (for example `3`, not `3.0`).
- The short-link service (the `vch.sh` worker) treats every record the same: each signature and each paper gets a random short ID, and a stored signature expires after `FREE_TIER_EXPIRY_DAYS` days. No request header or requested ID changes that.
- `vouch sign --key`, `vouch delegate --key` and `vouch media sign --key` take where the key is, in the `VOUCH_KEY` forms: a key file path, `keyring:<did>` or `ephemeral`. A key typed on the command line (a JWK, a private Multikey or raw key material) is refused, since it would be kept in shell history and shown in the process list; the refusal never repeats it. `VOUCH_KEY` still takes a key inline.
- `vouch sign "<free text>"`: a message that is not an action name is signed as the action `sign_message` with the text as its resource, and a note says so. An empty message, or a `--json` message that is not a JSON object, is refused with a clear error.
- `vouch init` warns once, not twice, when a key is saved without a passphrase.
- Google ADK: `VouchIntegrator` never runs a tool unsigned. A call that cannot be signed (no identity, a call outside the grant, a signer that fails) raises `SigningRefusedError` and the tool does not run. Cloud Logging is off by default (`enable_cloud_logging=True` turns it on).
- OpenAI Agents SDK: a `FunctionTool` call that cannot be signed answers the model with the refusal instead of raising out of the run.
- A2A: `check_agent_card` accepts an agent whose card credential carries a valid delegation chain from one of `trust.roots` (when the policy accepts delegates, the default with roots set), and an issuer listed in `trust.roots`. An a2a-sdk 1.x card, which has no top-level `url`, binds to the url of its first `supportedInterfaces` entry. A card changed after signing is refused with "the card does not match its credential".
- Guard (Python, TypeScript, Go): a chain whose delegating grant has expired is refused with "a delegating grant has expired" (and "a delegating grant is not valid yet", and "validity window reaches outside the delegating grant's" for a credential that outlasts its grant), in place of "scope exceeds the delegating grant".
- Amnesia integration (Python and TypeScript): the attestation is a VC 2.0 with `validFrom` (and `validUntil` with `valid_seconds` / `validSeconds`) in place of `issuanceDate`, and `mldsa44-jcs-2024` asks for the post-quantum proof set.
- MCP signer: the `sign` tool describes `post_quantum` as a proof set (an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024` proof).
- Go sidecar: `-s` / `--sensitive` stops the start with "sensitive mode is not available in this release".
- TypeScript: `resolveDefaultStore` is renamed `openKeystore`.
- C++: `Agent::verify` decides on the Rust core (`vouch_verify_decision`): the issuer must be the agent itself or one it trusts with `Agent::trust`, a did:key is accepted only once named there, and a short-lived credential is accepted once. A core error now reaches the caller with its message.
- The media server's API title is "Vouch Protocol media server"; the generated API clients follow.
- The shared policy rules vectors moved from `test-vectors/shield/` to `test-vectors/policy-rules/`, and the rule set is `rules.json`.
- CLI messages name the policy key `signing.hybrid` in place of the removed `--hybrid` flag.
- With no key source, a did:key issuer is trusted only when the caller pins it or lists it: its key is passed, the key resolver or trusted keys name it, or it is in the trusted roots. Otherwise `vouch.verify`, `Verifier.verify`, `Verifier.check_vouch_credential`, TypeScript `Verifier.verify` and Go `VerifyWith` / `VerifyWithReason` refuse it with "the issuer is a did:key that was not pinned or listed: pass its key, or list its DID in the trusted roots". A policy that names the issuer (or sets `allowAnyIssuer`) pins it. `vouch verify` accepts a did:key identity saved in the local keystore, and for any other did:key says to pass `--key` or `--trust <DID>`.
- .NET, JVM and Swift: `VouchAgent.Verify` decides on the Rust core. The issuer must be the agent itself or one it trusts with `Trust`, the proof must verify under that key, and a short-lived credential is accepted once.
- Go: a replay store that cannot answer is refused with "the replay store could not answer", the same words as Python and TypeScript.
- Go: `Sign` with a value that has no JSON form names where it is: "the intent is not plain JSON: NaN and Infinity are not permitted" for the intent, the parent-grant message only for the parent grant.
- Python: `evaluate_trust` and `check_trust_threshold` with a threshold that is not a finite number say "the threshold is not a finite number".
- Decayed trust (`evaluate_trust`, Specification 11.5) is the same to the last bit in every SDK: the Rust core computes the exponential with its own fixed routine, so the native builds and the WebAssembly build agree.
- The C ABI and UniFFI signing functions wipe their copies of a seed or secret key when they return.
- `vouch.identity.threshold` runs on the core built into the installed package (`vouch._core.threshold`) and loads no other library.
- The ROS 2 gate's launch file passes only the arguments you set, so the parameter file is no longer overridden by launch defaults.
- The autosign warning for a missing identity says that calls under a grant and calls through a framework integration are refused, and that only a call wrapped with `@signed` and no grant runs unsigned.
- The short-link service shows "Verified Paper" only for a record the project wrote with `"source": "project"`. Every other paper record shows as registered, with details that have not been checked.
- `sign_intent` and the tool wrappers take `post_quantum=True` to sign each call with the post-quantum proof set.

### Security-relevant behaviour

- `vouch run` now installs a small system call filter inside its Landlock fence (x86-64 and 64-bit Arm). It refuses what Landlock does not check: changing a file's owner or extended attributes (and io_uring, which could), making, snapshotting or removing btrfs and bcachefs subvolumes, adding or removing fscrypt keys, changing a file's flags, version number, project id or encryption through a read-only descriptor, `file_setattr()` on Linux 6.17 and newer, System V IPC, POSIX message queues, the kernel keyring, and Unix sockets other than connected pairs, so the agent cannot ask a local service such as `systemd --user` to act outside the fence. `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS` and `GPG_AGENT_INFO` are removed from the agent's environment; `--allow-local-services` keeps local services open. On Linux 6.12 and newer the fence also keeps signals and abstract Unix sockets inside it. 32-bit programs no longer run inside the fence. When the agent ends, `vouch run` says if it changed the workspace's `.git/config`, `.git/hooks` or `.gitmodules`, and records them as `gitChanged`. `docs/fenced-run.md` now says what the fence leaves open: the network, and the mode and times of files the agent can name. When the agent ends, `vouch run` stops every process the agent started that is still running, through a supervisor process of its own for each run that stops only those, so concurrent runs and the host program's own child processes are left alone. The agent cannot signal the launcher or the supervisor, and signal-driven I/O is refused. The git check also covers the folders `.git` files and `commondir` name, submodule git folders, `core.hooksPath` and included files in the workspace, and repositories nested in it. A socket on the agent's standard streams is refused unless local services are allowed. On machines the system call filter is not written for, `vouch run` stops unless `--allow-local-services` is given. `/etc/passwd`, `/etc/group`, `/etc/os-release`, `/etc/debian_version` and `/etc/mime.types` are readable inside the fence. The git check has one budget (time and configuration reads), records the files that make git run something first, and says "treat them as changed" when it cannot finish. Where an ordinary user may make one, the agent runs in a PID namespace of its own, so it cannot name `vouch run`, its supervisor or any other process outside, and the kernel ends everything it started when it ends; the report says `processIsolation`. In every mode the agent cannot change another process's resource limits, nice value, disk priority or scheduling. A supervisor that cannot look for leftover processes reports the run as lost rather than clean, and only processes still running are counted. The git check also stops after 64 MiB read. The agent never gets the user's terminal: whenever a standard stream is a terminal it gets a pseudo-terminal that `vouch run` owns and closes when the agent ends, with output only and `/dev/null` for input when `vouch run` is not in the foreground. Only what draws on the screen reaches the user's terminal: text, colours and styles, cursor movement, erasing and scrolling, the alternate screen, bracketed paste and OSC 8 links to `http` and `https` addresses. Every other escape sequence, string and control character is removed, a sequence too long to read is removed whole, and what the agent left switched on is switched back when it ends.
- The Agent Framework, Pydantic AI, Strands, LlamaIndex, Claude Agent SDK and Mastra wrappers never run a tool unsigned: with no identity, outside the grant, over the grant's `maxSpend`, or under an expired grant, the tool does not run and the model gets the refusal as the tool's answer.
- The Claude Agent SDK hook denies a call it cannot sign, and it never raises, so the SDK cannot read a failure as no decision.
- The ROS 2 gate refuses an unsigned request by default, and it refuses to start with no trusted planner and no trusted operator.
- The ROS 2 gate refuses a request that was tampered with, expired, valid for longer than `request.max_valid_seconds`, signed for another robot or resource, or already accepted, including after a restart.
- Under an operator's grant, the ROS 2 gate refuses a chain that does not start at a listed operator, a grant that widens the robot's scope or the grant above it, a grant valid for longer than `request.max_grant_valid_seconds`, an expired grant, and a revoked one.
- The ROS 2 gate sends actuators only the fields it checked, in one spelling, and puts every other key the planner sent under `extra`. An action that sends both spellings of one field, or leaves out a field a limit applies to, is refused.
- The SPIFFE bridge refuses an expired SVID, one not yet valid, one its trust bundle did not sign, and one from a trust domain that is not accepted, so an agent cannot bind itself to an identity it does not hold.
- A guard given `spiffe=` refuses a credential whose mTLS peer is missing, malformed, outside the accepted trust domains, or not the workload the verified issuer bound itself to.
- A span never carries the call's arguments, the intent's resource, keys or proof values, and the issuer of a refused credential is left off unless it is exactly one of the DIDs named with `record_refused_issuers` (`recordRefusedIssuers` in TypeScript).
- `vouch history` marks a record ok only against a key you gave or the agent's own did:key, and an audit head the agent signed itself never counts.
- A post-quantum key that your own lookup answers for a DID (an ML-DSA-44 or SLH-DSA key resolver) counts the same as a pinned key: that DID's credentials, and every grant it issues, must carry the matching proof. A lookup that answers nothing for a DID requires nothing of it.
- A pinned post-quantum key in a policy's `trust.keys` reaches the grants that DID issues, in the guards and in `vouch.verify(policy=...)`.
- `credential.requireSuites` (`require_suites`, `requireSuites`, `WithRequireSuites`) holds for every grant in a delegation chain as well as for the credential.
- With trusted roots named, a credential that names a parent grant by digest and carries no chain is accepted only from a root. A did:key issuer is pinned or listed, or is a root, or carries a chain from one, whether or not roots are named.
- A verifier that requires post-quantum proofs reads revocation only from a status list that carries the ML-DSA-44 proof too. `sign_status_list` signs a list with the proof set when the issuer holds a saved ML-DSA-44 key (from 4.4 on, only with `post_quantum=True`).
- A decision request that writes a setting which tightens a check (`requirePostQuantum`, `requireSuites`, `requireTrustedIssuer`, `expectedResource`, `checkStatus`, `chainRequiredOutsideRoots`, the post-quantum keys, `maxDepth`) as null is an error. Leave a setting out for its default.
- The Rust core reads a credential given as text with one strict reader: a member named twice is refused. The Go guard, and Python and TypeScript for a credential given as text, hand the core the text as received; Go adds `signer.WithCredentialText`.
- A robotics segment state made without a `stateKey` is sealed with a random key made once per process, so it resumes only in the process that made it. `historyId` names the history a state belongs to, and a state of another history is refused.
- The MCP signer's `verify` and `check_revocation` apply the whole policy (pinned keys, `network.didResolution`, the credential limits and checks); `check_intent_freshness` checks no issuer the policy does not name, a did:key included; `delegate` issues grants only with `signing.allowGrants`, as the sidecar does.
- `vouch-mcp-signer --policy ""` reads your own policy (`$VOUCH_DIR/policy.json`), never a policy file in the working folder. The Gemini CLI extension no longer starts the server in the workspace.
- The Hasura webhook takes every role from the `RoleMapping` you write. A credential's `reputationScore` is the issuer's own claim, so it no longer picks a role and is not passed on as a session variable.
- The Go guard refuses a policy whose freshness tier checks authority state (it has no authority source), reads an unknown tier name as `critical`, and applies each tier's `statusMaxAge` to the status lists it fetches.
- A private key file that other users can change is refused, and one they can read is used with a warning, in Python, TypeScript and the Go sidecar.
- A post-quantum key a lookup answers stays required when the caller also hands over the issuer's Ed25519 key. A lookup that fails, or answers something that is not a key, refuses the credential; in Go a resolver returns nil, nil for a DID it has no key for.
- With a policy, a caller's key that is not the key the policy pins for the issuer is refused.
- A status list signed with Ed25519 alone does not decide revocation for an issuer whose post-quantum key is pinned, handed over or looked up.
- A credential given as bytes must be UTF-8, and the core reads the bytes or text a verifier or a guard received, so a member named twice is refused there too.
- In a decision request, `trustedRoots`, `trustedKeys`, `publicKey`, `mldsa44Keys` and `slhdsa128Keys` written as null are errors, and so is a null `historyId` for a robotics segment. Every trusted key value is that DID's only key, an unusable one included.
- A whole number outside the 64-bit range has no exact reading, so a credential that carries one is refused.
- In the guards, a status list with no `validFrom` cannot meet a tier's `statusMaxAge`, so it is refused.
- A key file is held to the policy file's rule: a file that anyone other than its owner can change is refused, with group write allowed only on the owner's private group.
- The Go guard refuses a policy whose pinned post-quantum key does not decode, and a partly written authority section keeps the tier's defaults for what it leaves out, as in Python and TypeScript.
- The MCP signer's `check_intent_freshness` applies the policy's post-quantum rules, takes an escrow key only when the policy pins it for another party, refuses an agent's own key as its escrow, and reads an unknown tier as `critical`. `vouch-mcp-signer` with no `--policy` reads `VOUCH_POLICY` or your own policy, never a policy file in the working folder.
- Recovering an identity under a did:key checks that the recovered key is that DID's key, so wrong or too few shares are refused.
- The ROS 2 action gate refuses a `request.max_valid_seconds` above 12 hours at start, so every request it accepts is accepted once. It hands the core the request text it received, so a member named twice is refused, and `RequestVerifier(post_quantum_keys=...)` makes a planner's or operator's ML-DSA-44 proof required and checked.
- A SPIFFE binding sent with a call does not count for an issuer whose post-quantum key is pinned or under `requirePostQuantum`: only a binding the guard loaded does.
- `vouch history` never marks a post-quantum proof set verified on its Ed25519 proof alone, and a proof set that is not well formed fails.
- The Rust core reads a JWK's `x` with no padding or exactly the padding its length needs, as the Python reference does, so `x` with extra `=` signs is not a usable key in any SDK.
- A JWK's `x` is read only in the base64url alphabet: the Python verifier, `did_key_from_public_jwk` and the TypeScript intent-freshness check refuse `+` and `/`, as the Rust core and Go do.
- `did_key_from_public_jwk` reads a JWK's `x` with no padding or exactly the padding its length needs, as the verifier and the Rust core do, and refuses any other padding.
- A span carries a credential id or a session id only as plain printable text of at most 160 characters, as it does an action or a delegatee. Anything else goes on the span as `<credential>` or `<session>`.
- Given a signer's ML-DSA-44 key (`vouch history --key DID=mldsa44:MULTIKEY`, `mldsa44_keys` in Python), `vouch history` checks that signer's Ed25519 and ML-DSA-44 proofs together (an SLH-DSA proof in the same set stays unchecked, and the record then reads as unchecked), and fails a grant, log entry or session opening from it that carries no ML-DSA-44 proof. Without that key it cannot know a post-quantum proof was expected, so a proof set cut down to its Ed25519 proof reads as a plain signed record.

### Removed

- Go: `SupportedVouchVersions`, and the `frost` build tag (threshold signing builds by default).
- Go sidecar: the `--dev` and `--kms` flags. Use `VOUCH_KEY=ephemeral` and `VOUCH_KEY=kms:...` (or `--key`).
- The composite proof emitters: Python `build_hybrid_proof`, TypeScript `buildHybridProof`, Go `BuildHybridDataIntegrityProof` and Rust `build_composite` / `sign_composite`, with the composite verify exports of the C ABI, UniFFI, WASM, .NET and JVM.
- Default trusted roots in the Rust core (from the environment or a file), with `vouch_default_trusted_roots`, WASM `defaultTrustedRoots`, Go `DefaultTrustedRoots` and the `trusted-roots-list` vector. Roots come from the request only.
- The short-link service's tiers: `PRO_SIGNER_KEYS`, `PRO_API_KEYS`, custom paper IDs, the `X-Vouch-API-Key` and signed-request paths that granted them, and the tier shown on a record.

## [4.0.0] - 2026-12-04

Release 4.0 is a simplification. The protocol is the same, and there are fewer ways to do each thing: one guard engine behind every receiving side, one policy file for every service, one signing sidecar, one key variable, and one package with extras. `import vouch` now gives 42 names and loads in a few milliseconds, and everything else lives at its full module path under `vouch.crypto`, `vouch.did`, `vouch.keys`, `vouch.identity`, `vouch.delegation`, `vouch.status`, `vouch.heartbeat`, `vouch.accountability`, `vouch.profiles`, `vouch.servers`, `vouch.tools` and `vouch.integrations`. This release also carries the hardening of heartbeats, accountability, robotics, media and the guards. Nothing is kept as a shim, so read "Upgrading to 4.0" below before you update. The Python package is 4.0.0, the TypeScript SDK is 5.0.0, and `@vouch-protocol-official/mcp-guard` is 4.0.0 and needs the 5.0 SDK. The Rust crates, `@vouch-protocol-official/core-wasm`, the NuGet and JVM packages and `vouch-mcp-signer` are 4.0.0, the Go sidecar is 0.4.0, and the heartbeat validator image is `ghcr.io/vouch-protocol/heartbeat:4.0.0`.

### Added

#### Guards and the policy file

- One guard engine, `vouch.guard.Guard(policy).check(credential, call)`. It decides every call, and these adapters are thin layers over it: `vouch.guard.require` and `require_all` for plain functions, `vouch.guard.mcp` (`FastMCP`, `guard_server`), `vouch.guard.fastapi` (`RouteGuard`), `vouch.guard.hasura` (`HasuraWebhook`), `vouch.guard.a2a` (`check_agent_card`) and `vouch.guard.openai` (`check_tool_call`). TypeScript gets the same engine in the SDK (`Guard`, `checkRequest`, `requireGuard`, `requireAll`), and `@vouch-protocol-official/mcp-guard` is its adapter for MCP servers.
- One policy file, `vouch-policy.json` (JSON everywhere, YAML also in Python and TypeScript), read by every guard, the MCP signer server, the validator and the sidecar. Its sections are `target`, `trust`, `credential`, `checks`, `rules`, `freshness`, `network`, `heartbeat` and `signing`. A JSON Schema ships in the package and at `schemas/vouch-policy-1.json`.
- Rules take `"*"` DID blocks, `"*"` action and target, and a consequence tier per rule.
- `vouch policy check [file]` prints every problem in a policy, one line each, naming the file and the place in it. A policy that loads gets one line, `the policy loads: <path>`, and `--show` also prints the policy as it was read. `vouch policy init [file]` writes a starter. `vouch trust` and `vouch untrust` write `trust.roots` in `$VOUCH_DIR/policy.json`, the personal policy that only the command-line tools read.
- `vouch.verify(credential, policy=...)` applies a policy's trust, credential, checks and network sections, and `vouch verify --policy` does the same on the command line.
- `VOUCH_KEY` is the one place the environment names a signing key: a key file, `keyring:<did>`, `kms:aws:<key>`, `kms:gcp:<key version>`, the key itself, or `ephemeral` and `ephemeral:<domain>` for a throwaway development key (`vouch sign` says when it signs with one). `VOUCH_KEY_PASSPHRASE` unlocks an encrypted key file.
- `vouch init` also writes the new identity as a key file in `$VOUCH_DIR/keyfiles` and prints its path, so `VOUCH_KEY=<that file>` works straight away. An identity locked with a passphrase gets none.
- `vouch media sign` signs as the saved identity, the way the other commands do. With no identity saved and no `VOUCH_KEY`, it says plainly that it signs with a throwaway identity.
- A removed setting such as `VOUCH_TRUSTED_ROOTS` or `VOUCH_PUBLIC_KEY` stops `vouch verify`, naming what replaces it. A missing extra names the extra to install, such as `pip install "vouch-protocol[media]"` or `"vouch-protocol[yaml]"`.
- `vouch.resolve_did(did)` resolves did:key (offline), did:web and did:webvh.
- `vouch.exceptions` holds `VouchError`, `PolicyError` and `Refused` (a `PermissionError` that carries the decision).
- `vouch.verify`, `Verifier.verify` and `Verifier.check_vouch_credential` accept a credential with no chain from a trusted root only, when the caller names trusted roots (the new reason is `delegation_chain_required`). `Verifier.averify` and `Verifier(...).acheck_vouch_credential` are the async forms.
- With trusted roots set, an agent that acts under a grant from a root is accepted within its grant (`trust.acceptDelegates`, on by default when roots are set).
- A did:webvh section, `vouch init --webvh`, `vouch did-log`, and `vouch verify --did-log` (see "Identity" below).

#### Heartbeats, sessions and authority

- Session chains. Each new session names the one it follows (`predecessor`, `genesis` for the first). A validator keeps a chain per agent, a newer session supersedes the head, and two sessions that follow the same session prove a copied key: the validator freezes that key and shows a proof anyone can check (`vouch.heartbeat.lineage.verify_equivocation_proof`). `--session-lineage` is `off`, `report` (default) or `enforce`.
- An agent keeps its chain on disk with `AgentLineageStore`, and a new agent identity gets its lineage file when it is made, so its first session starts at `genesis` with a known history. `vouch init` and `vouch agent enroll` do this. Running copies of one agent use replica identities (`vouch.delegation.replica`), so each has its own chain under one grant.
- Authority state by reference. A heartbeat signs the digest of the authority state it carries. The validator records the state's digest, epoch, status and issuer in the voucher only from a state it verified under a trusted authority, and verifiers check the attached state themselves. `verify_authority_state` binds a state to its issuer's key (`trusted_authorities=`, `issuer_did=`).
- Validator: a refused heartbeat gets a 4xx answer with the reasons in the body, heartbeats may name their validator in a signed `audience`, `POST /reset` and `reset_session` clear a lapsed or broken session, `POST /authority-state` pushes a state, `GET /equivocations/{did}` and `GET /lineage/{did}` show the chain, and a validator locks its data directory and answers `revoked_not_saved` when a revocation could not be saved. It reads what it accepts from `heartbeat.validator` in the policy.
- Quorum mode: validators run apart under different operators and issue the same voucher, and a verifier counts the signed copies as one quorum (`heartbeat.validator.quorumMembers`, `verify_session_voucher_quorum`, `heartbeat.trustedValidators` and `heartbeat.quorum` for the guard).
- `HeartbeatSession.retry_request()` resends the last heartbeat with a fresh time, so a lost send leaves the canary chain intact. Heartbeats repeat the canary reveals of the beats just before them (`earlier_reveals`, 2 by default), so a validator that missed beats still checks the chain. `HeartbeatScheduler` takes one answer per validator, learns its validator's DID, reports a broken chain (`HeartbeatChainBroken`) or a missed quorum (`HeartbeatQuorumNotMet`), and keeps the latest voucher.
- A guard checks live trust by tier (`freshness`): a session voucher, a trust threshold and authority freshness, with equivocation proofs refusing a copied key on every tier.

#### Identity

- `did:webvh` v1.0 in every language: parse, resolve, verify a log, create a log, pre-rotation, version queries, and a record of the highest version seen per DID so a rolled-back log is refused. `vouch init --webvh DOMAIN` makes an identity with a log, `vouch did-log` writes the `did.jsonl` to host, and `vouch verify cred.json --did-log did.jsonl` checks against a log that is not hosted yet. Shared vectors live in `test-vectors/did-webvh/`.
- One key file format, Multikey: a JSON object with `id` and a `verificationMethod` list of Multikey entries with `secretKeyMultibase`. `vouch keys convert` turns an older key (a JWK, an identity file, a keystore identity, or the old signing daemon's keyring key) into it, once.

#### Signing sidecar

- The sidecar signs under a grant the way the SDK does. `POST /sign` takes the grant, or the grant chain (root first), as `parentCredential` (or `parent_credential`), builds the delegation links itself after the SDK's own check, and refuses anything outside the grant with the SDK's reason. A request with an unknown field is a 400 that names it.
- `vouch.delegation_links`, `delegationLinks` (TypeScript) and `signer.DelegationLinks` (Go) give a keyless agent the same links and checks.
- Desktop options, set in the policy: `signing.consent` (`never`, `first-use`, `always`) asks the person before signing, `network.allowedOrigins` lets listed browser origins call it (every browser request needs the token), and `POST /sign/content` signs a page's content for the browser extension. `--key keyring:<did>` reads a key saved in the operating system's keyring.
- The sidecar also answers `network.allowedHosts`, and reads `VOUCH_SIDECAR_PORT`.
- `vouch sidecar` and the TypeScript launcher (`vouch-sidecar-ts`) find the Go binary and run it with the flags given. `vouch.servers.sidecar.SidecarClient` and the TypeScript `SidecarClient` ask a running sidecar to sign.

#### Media

- C2PA with trust anchors: `MediaVerifier(trust_anchors=...)`, `vouch media verify --c2pa --trust-anchors FILE`, and `vouch media sign --c2pa --save-test-ca FILE` for local testing. Nothing is trusted by default, and a manifest from a certificate that chains to no trusted authority is refused.
- C2PA identity version 2: the identity covers the DID, display name, email, tier, dates, what the image shows, the signing certificate, the title and the claim generator, so an identity copied into another manifest reads as unverified. Results carry `title`, `identity_version` and `unverified_fields`.
- `vouch media verify IMAGE --min-version {3.0,3.1,3.2}` for native records (3.2 accepts only records that cover the whole file).
- `vouch media serve` runs the media server. It reads `VOUCH_MEDIA_HOST`, `VOUCH_MEDIA_PORT` and `VOUCH_MEDIA_TOKEN`, the key from `VOUCH_KEY`, and `network.allowedOrigins` and `network.allowedHosts` from the policy.
- Media signing accepts a PEM certificate chain with text around the certificates in any language.

#### Accountability, profiles and tools

- Accountability: `verify_commitment_reasons` and `verify_attestation_reasons` return the reasons a check fails. Audit trails verify a reopened file and continue from its head, show `signed_head` and `verify_against_head`, and `truncate_torn_tail(path)` removes a partly written last line on request.
- Pacing Profile: `TrustedLog`, `log_evidence`, `scan_evidence`, `proven_positions`, sampled restraint with a verifier seed committed in the log (`new_sample_seed`, `seed_commitment`, `sample_seed_for`), and `RestraintPolicy` limits. Docs: `docs/pacing-profile.md`.
- Budgets: payment checks take `scope=`, credentials list the scopes they grant, and `verify_mandate_within_budget` takes `agent_did=`.
- Robotics: the verifiers share one issuer-binding rule in every language, with shared binding vectors (`test-vectors/robotics/binding_vector.json`, 101 cases) and a trust-policy vector. Python takes pins such as `issuer_did=`, `robot_did=` and `trusted_issuers=`, Rust takes `Keys::Pinned`, Go `PinnedDID`, TypeScript `pinned`. The black box has a format 1.1 with an authenticated header (1.0 still opens). Docs: `docs/robotics.md`.
- Rust core: `decision::fetch_plan` (C ABI `vouch_verify_inputs_needed`, WASM `verifyInputsNeeded`) names what a host must fetch in two phases, documents then status lists, and stops at the first refusal.
- A test revocation registry at `https://revocation.vouch-protocol.com` with ready-made samples, a live API to mint and revoke test credentials, and `examples/04_enterprise/04_revocation_registry.py`. It is a test registry, and its lists cover only test identities.
- MCP signer: every tool that signs checks the policy's rules for the server's own DID, `verify` takes `expected_action`, `expected_target` and `expected_resource`, and the server takes `--policy`, `--allow-caller-time`, `--traceback`, `--aat-chain`, `--aat-holder-key` and `--aat-root-key`. It keeps its last authority epochs in `$VOUCH_DIR/mcp`.
- Framework signers: `SignEachCall` for `langchain-mcp-adapters`, async tools and graph nodes, `on_signed=` hooks and `resource="invoices/{invoice_id}"` templates, all under `vouch.sign_tools` (`vouch.signed` for one function). `vouch.current_credential()` holds the credential right after a tool call.
- The browser extension shows "Unknown signer" for a key you have not trusted and talks to the sidecar at `http://127.0.0.1:8877`.

### Changed

- Every guard applies the same defaults: a credential lives at most 1 hour (`credential.maxLifetime`, at most 12 hours), the action, target and resource are always compared exactly, a credential is accepted once, and rules are always required. A credential is marked used only after every other check passed, in one atomic step, and no refusal uses a credential up.
- One replay store per process by default, shared by every guard, adapter and `vouch.verify`, unless a store is passed. `VOUCH_REPLAY_STORE=redis://...` shares it across replicas, and a store that cannot answer refuses the call.
- HTTP guards read only the `Vouch-Credential` header. The resource is `METHOD <url>` with an upper-case method, and POST, PUT and PATCH bodies (and a DELETE with a body) are bound by default (`POST <url>#sha256:<hex>`; `bind_body=False` gives `METHOD <url>`, see `vouch.guard.http_resource`), a credential over `credential.maxBytes` is a 413, and refusals map to 401, 403 and 503. `vouch.autosign.current_token_header()` returns `Vouch-Credential`.
- Protected MCP servers read the credential from the request's `_meta` under `com.vouch-protocol/credential`, so the model never sees it. The `credential` argument stays as a fallback, and `_meta` wins.
- A trusted root may sign a call itself. `checks.chain: "auto"` with roots set requires a chain except from a root, and `"required"` requires it of a root too.
- A policy that does not load stops the component, with every problem listed. The sidecar refuses to start without rules for its own DID unless `signing.allowAnyAction` is set. The validator's `requireAudience` is on by default.
- Signing refuses a lifetime of zero or less, or one that is not a whole number of seconds, for every signed object in Python and TypeScript. Go refuses a negative lifetime, and zero still means the default. Rust refused it already. A sidecar request with `validSeconds` set to anything but a whole number above zero is a 400, and leaving it out means the default.
- The post-quantum profile is a dual proof: two separate Data Integrity proofs, `eddsa-jcs-2022` and `mldsa44-jcs-2024`, over one credential. The earlier composite proof (`hybrid-eddsa-mldsa44-jcs-2026`) is refused in every language.
- Verifiers check a delegation chain from the trusted root down before they look up the issuer's key, in Python, TypeScript, Go and the Rust core. A credential whose chain and own proof are both broken reports the chain's reason.
- A credential verifier given no key source trusts a did:key issuer only when you pin it or name it in a trusted set (robotics verifiers follow the same rule).
- A handshake trust policy that names a domain trusts that domain only. Name the path to trust a DID under it (`partner.example.com:path`).
- Go: an identity chain's `ClockSkewSeconds` is `*int64` (nil is the 30 second default, `signer.ClockSkew(0)` is exactly zero), and the required action must be named. `EvaluateAuthorityFreshness` takes the status as `*string` and returns an error, Rust returns a `Result`, and TypeScript throws a `RangeError` on an epoch outside 0 to 2^53 - 1.
- The C ABI's black-box head, perception segment and robot credential checks take the moment to check at (`now_iso`, NULL for the host clock), like the Swift binding. .NET, JVM and C++ expose it.
- Robotics in the Rust core takes `now` as a required string, and the wrappers default to the host clock. Robotics JSON inputs over 1 MiB, or with a list over 10,000 items, are refused.
- The Rust core's `verify_with_keys` and `verify_explained` read the same trusted keys as Python (`trustedKeys` is JWK text, and `requireTrustedIssuer` replaces `allowedIssuers`), and a verifier's `now` is truncated to microseconds.
- Heartbeats: a lapsed or broken session is kept until it is reset. A second, different heartbeat for the interval accepted last breaks the chain, an out-of-order heartbeat is refused as `stale_interval_index` only, and quorum members refuse a heartbeat dated more than 2 seconds ahead of their clock or more than 15 seconds before it. A voucher never carries an agent-reported epoch, and a lone `authorityEpoch` counts as no epoch.
- Budgets: amounts are exact decimals above zero, every payment names its currency, `check_and_record` checks and records under one lock, and names with invisible characters are refused. Reputation: `evaluate_reputation(value, policy, subject=...)` judges one subject, and the ledger counts each signed receipt once. Rate limits: the memory limiter is a sliding window, and the Redis limiter denies when Redis cannot be reached.
- Pacing: records are identified by their content, ordering-dependent checks need a trusted log (or `allow_asserted_ordering=True`), and a sampled restraint attestation needs a verifier-supplied seed committed before the period.
- Audit trails read the file again before each append, refuse a file that was cut short, rewritten or forked, and write new files owner-only with a lock.
- Model credentials (`model:safetensors:v2` and MLflow `model:v2`) are bound to the whole file or file tree, and verifying one needs `expected_issuer=`, `public_key=` or trusted roots.
- The MCP signer server takes an issuer's key from the issuer: a did:key carries it, a trusted did:web issuer's comes from its DID document, and its own DID uses its own key.
- `vouch onboard` writes `vouch-policy.json` and starts the sidecar with `--policy`. The generated verifiers read the policy's rules.
- AI-session attribution keys live in `$VOUCH_DIR/attribution`.
- `vouch.protect` and every framework adapter's `protect` are now `sign_tools`, so the sending side has one verb. `vouch.resolve_default_store` is `vouch.open_keystore`.
- Required dependencies are `jwcrypto`, `cryptography`, `httpx` and `pqcrypto`. `python-dateutil` and `pydantic` are no longer required. Console scripts are `vouch` and `vouch-mcp-signer`.

### Removed

- Every module path that moved (see the table in "Upgrading to 4.0"), and 223 names from the top of `vouch`. Each is still reachable at its module path. No shim is left behind, so an old import fails with `ModuleNotFoundError`.
- Python entry points: `require_signed`, `guard_tools`, `guard_mcp`, `CredentialGate`, `GateResult`, `vouch.mcp`, `vouch.gate`, `vouch.mcp_guard`, `vouch.trust_check` (`verify_agent_call`), `vouch.shield`, the FastAPI `VouchGate`, the Hasura `HasuraAuthWebhook`, `verify_tool_call` and `verify_agent_card`.
- TypeScript entry points: `requireSigned`, `guardTools`, `guardMcp`, `ToolGuard`, `GuardConfig`, `protect` in `@vouch-protocol-official/mcp`, and `src/shield.ts`.
- `vouch.async_verifier` (`AsyncVerifier`, `VerificationResult`) and `vouch.seal`.
- The Python sidecar and the TypeScript sidecar server. The Go sidecar is the one sidecar. The signing daemon (`vouch-bridge`, `packages/bridge`) and the `vouch-sdk` package (`packages/sdk-py`) are folded into it.
- The sidecar flags `--allowlist`, `--default-validity`, `--max-validity`, `--hybrid`, `--consent` and `--allow-origin`, and the validator flags `--agent`, `--accept-any-did-key`, `--interval`, `--max-missed`, `--voucher-validity`, `--require-audience`, `--quorum-validator` and `--allowed-host`. Their settings live in the policy file.
- Settings: `VOUCH_TRUSTED_ISSUERS`, `VOUCH_TRUSTED_ROOTS`, `VOUCH_TRUSTED_ROOT`, `VOUCH_RULES`, `VOUCH_TARGET`, `VOUCH_REQUIRE_CHAIN`, `VOUCH_MAX_CREDENTIAL_SECONDS`, `VOUCH_CHECK_REVOCATION`, `VOUCH_AUTHORITY_EPOCH_MAX_STEP`, `VOUCH_MCP_STATE_DIR`, `VOUCH_AAT_CHAIN`, `VOUCH_AAT_HOLDER_KEY`, `VOUCH_AAT_ROOT_KEY`, `VOUCH_PUBLIC_KEY`, `VOUCH_PRIVATE_KEY`, `VOUCH_ED25519_SEED`, `VOUCH_PRIVATE_SEED`, `VOUCH_KEYSTORE`, `VOUCH_SIDECAR_KMS`, `VOUCH_AUTO_IDENTITY`, `VOUCH_AUTO_IDENTITY_DOMAIN`, `VOUCH_KEY_PASSWORD` and the rest listed in the settings table below. A removed name that is still set stops the start, by name, with its replacement.
- The saved trusted-roots list `~/.vouch/trusted_roots`. Library verifiers read only the roots they are given.
- The extras `server`, `enterprise`, `pq` and `udna`, and the console scripts `vouch-mcp` and `vouch-media-bridge`.

### Security-relevant behaviour

- A credential must name exactly the call it is presented for, and it is accepted once. It is used up only after every other check passed.
- With no key source, a did:key issuer is trusted only when the caller pins it or lists it. A credential signed by a freshly made did:key and given no key source is refused.
- Delegation is checked from the trusted root down before an issuer's key is looked up, and a DID that no trusted party named is never fetched.
- A trusted root, a delegation chain and an issuer list are compared exactly. A domain a policy names covers that domain only, and a did:webvh root is the exact DID.
- A credential's lifetime is capped on every guard, and signing refuses a lifetime of zero or less.
- A refusal always carries a fixed reason. The log line shows a digest of the call's arguments, never the arguments.
- A policy file that other users can change is refused, and so are unknown keys, duplicate keys and numbers that are not numbers.
- Removed settings fail loudly. VOUCH_KEY and the replay store address never reach a fenced agent.
- The sidecar signs only what the policy's rules allow for its own DID, refuses a request with a field it does not know, and, when browser origins are allowed, needs its token on every browser request. The consent question names the origin the browser sent.
- A session chain makes a copied key visible: two sessions that follow the same session freeze the key and show a proof anyone can check. Only a key rotation clears the freeze.
- Authority state reaches a verifier only from an authority it trusts. A state that does not verify under that authority's key, or whose digest the voucher does not carry, counts as no state.
- A C2PA manifest is valid only when the reader says Valid or Trusted with no failures, and only certificate authorities you give it are trusted. Only a manifest embedded in the file is read.
- The robotics verifiers share one set of rules for who is trusted, which moment to check at, and what a malformed field means: a malformed field refuses, and never counts as absent.

### Upgrading to 4.0

Update the main package first (`pip install -U vouch-protocol`, then the extras you use), then work through the tables.

#### Install: packages and extras

| Before | Now |
|---|---|
| `vouch-langchain`, `vouch-langgraph`, `vouch-crewai`, `vouch-goose`, `vouch-a2a`, `vouch-openai`, `vouch-mlflow`, `vouch-safetensors` (PyPI) | `pip install "vouch-protocol[langchain]"` (and `langgraph`, `crewai`, `goose`, `a2a`, `openai`, `mlflow`, `safetensors`). Each old package has a last release with no code, and importing it raises an `ImportError` that names the new import path |
| `vouch-mcp` (PyPI), the `vouch-mcp` command | `vouch-mcp-signer`, or `pip install "vouch-protocol[mcp-signer]"`. The command is `vouch-mcp-signer` or `vouch mcp-signer`. `vouch-mcp` is a last release with no code |
| `@vouch-protocol-official/mcp` (npm) | `@vouch-protocol-official/mcp-guard`, with `@vouch-protocol-official/sdk` 5.0 or newer as a normal dependency |
| `vouch-bridge` (`packages/bridge`), `vouch-sdk` (`packages/sdk-py`, `VouchClient`) | The Go sidecar. `vouch sidecar` runs it, and `vouch.servers.sidecar.SidecarClient` asks it to sign |
| `vouch-media-bridge`, `vouch.bridge` | `vouch media serve` (`pip install "vouch-protocol[media-server]"`), `vouch.servers.media` |
| `pip install "vouch-protocol[server]"` | `[fastapi]`, `[hasura]`, `[validator]` or `[media-server]`, by what you run |
| `[enterprise]` | `[redis]` and `[metrics]` |
| `[pq]` | Nothing. The post-quantum profile is in the base package |
| `[udna]` | `[transport]` |
| The Python sidecar (`vouch sidecar` as a Python program), the TypeScript sidecar server | `vouch sidecar` and `vouch-sidecar-ts` start the Go binary: `go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest`, the container image `ghcr.io/vouch-protocol/sidecar`, or `VOUCH_SIDECAR_BIN` |

Extras now: `mcp`, `fastapi`, `hasura` (guards), `mcp-signer`, `validator`, `sidecar`, `media`, `media-server`, `robotics`, `pacing`, `budgets`, `reasoning`, `reputation`, `reputation-kafka`, `transport`, `langchain`, `langgraph`, `crewai`, `autogen`, `openai`, `a2a`, `goose`, `adk`, `vertex`, `streamlit`, `n8n`, `mlflow`, `safetensors`, `yaml`, `redis`, `metrics`, `tracing`, `aws`, `gcp`, `openvla`, `dev` and `all`.

#### Guards and checks (Python)

| Removed | Use instead |
|---|---|
| `vouch.require_signed`, `vouch.mcp_guard.require_signed` | `vouch.guard.require(guard, action=, resource=)` |
| `vouch.guard_tools` | `vouch.guard.require_all(guard, functions)` |
| `vouch.guard_mcp` | `vouch.guard.mcp.guard_server(server, guard=)` |
| `credential argument` names `vouch_credential`, `PASSPORT_INJECT_ARG`, `inject_passport`, `pass_credential`, `on_reject` | The `credential` keyword, `vouch.guard.current_passport()`, and a refusal always raises `Refused` |
| `vouch.CredentialGate`, `GateResult`, `vouch.gate.*` | `vouch.guard.Guard`, `Decision`. Busy limits and the DID document cache are inside the engine |
| `vouch.mcp.FastMCP`, `MCPServer` | `vouch.guard.mcp.FastMCP`, `MCPServer` (`policy=` or `guard=`) |
| `vouch.mcp.protect` | `vouch.guard.mcp.guard_server` |
| `vouch.mcp.build_guard`, `ToolGuard`, `GuardConfig`, `GuardConfig.from_env` | `Guard(load_policy())` and `vouch.policy.Policy` |
| `vouch.mcp.Refusal`, `VouchMcpConfigError` | `Decision` (`Decision.refusal(name)`), `vouch.exceptions.PolicyError` |
| `vouch.mcp.compute_resource`, `request_meta_credential` | `vouch.guard.call_resource`, `vouch.guard.mcp.request_meta_credential` |
| `vouch.mcp.CREDENTIAL_ARG`, `CREDENTIAL_META_KEY`, `DEFAULT_MAX_CREDENTIAL_SECONDS` | `vouch.guard.CREDENTIAL_ARG`, `CREDENTIAL_META_KEY`, `vouch.policy.DEFAULT_MAX_LIFETIME` |
| `vouch.integrations.fastapi.VouchGate` | `vouch.guard.fastapi.RouteGuard` |
| `HasuraAuthWebhook`, `RoleMappingConfig`, `create_webhook_handler`, `VOUCH_TRUSTED_DIDS` | `vouch.guard.hasura.HasuraWebhook(guard, resource=)`, `RoleMapping`, `create_webhook_app`. Pinned keys are Multikeys in `trust.keys`, and DID revocation is `Guard(..., revocation_registry=)` |
| `vouch.integrations.openai.verify_tool_call` | `vouch.guard.openai.check_tool_call(guard, tool_call, credential)` |
| `vouch.integrations.a2a.verify_agent_card` | `vouch.guard.a2a.check_agent_card(guard, card, single_use=False)` |
| `vouch.trust_check` (`verify_agent_call`, `TrustVerdict`, `DEFAULT_TRUST_THRESHOLDS`) | Guard step 8: `policy.freshness`, `heartbeat.trustedValidators` and `heartbeat.quorum`, and `AuthorityFacts` from an `authority_source` |
| `vouch.shield.Shield`, `ShieldConfig`, `InterceptResult` | `vouch.guard.Guard` |
| `vouch.shield.rules` (`Decision`) | `vouch.policy.rules` (`RuleDecision`) |
| `vouch.shield.trust_registry` | `trust` in the policy. Blocking a DID is revocation |
| `vouch.shield.flight_recorder` | `vouch.accountability.flight_recorder` |
| `AsyncVerifier`, `VerificationResult` | `Verifier.averify(...)` and `Verifier(...).acheck_vouch_credential(...)` |
| `vouch.seal` | `vouch.integrations.streamlit.seal` |
| `vouch.protect`, and each adapter's `protect` | `vouch.sign_tools` (the adapter's `sign_tools`) |
| `vouch.resolve_default_store` | `vouch.open_keystore` |

A guard now needs a policy: `Guard(vouch.load_policy())` reads `./vouch-policy.json` or the file `VOUCH_POLICY` names. `Hasura` and the other adapters take the guard.

#### Guards and checks (TypeScript)

| Removed | Use instead |
|---|---|
| `requireSigned`, `RequireSignedOptions`, `DEFAULT_CREDENTIAL_ARG` | `requireGuard(guard, handler, {action, resource})` |
| `guardTools` | `requireAll(guard, handlers)` |
| `guardMcp` | `guardServer(server, {guard})` from `@vouch-protocol-official/mcp-guard` |
| `src/shield.ts` (`Decision`) | `RuleDecision`, `ANY`, `TIERS`, `loadPolicyRules` in the policy module (`loadRules` and `parseRules` read v2 rules files) |
| `ToolGuard`, `GuardConfig`, `GuardOptions`, `guardConfigFrom`, `checkGuardConfig`, `computeResource`, `loadRulesFromFile`, `VouchMcpConfigError`, `Refusal` | `Guard`, `Policy`, `policyFromObject`, `loadPolicy`, `callResource`, `PolicyError`, `Decision` |
| `protect` in the MCP package | `guardServer` |
| `VouchRefusedError.refusal` | `.decision` and `.tool` |
| `defaultTrustedRoots`, `savedTrustedRoots`, `envTrustedRoots`, `trustedRootsFile`, `TRUSTED_ROOTS_ENV_VAR` | `trust.roots` in the policy |
| `VOUCH_KEYSTORE`, `VOUCH_KEY_PASSWORD` in the keystore | `VOUCH_KEY=ephemeral`, `VOUCH_KEY_PASSPHRASE` |

#### Settings, flags and files

| Removed | Use instead |
|---|---|
| `VOUCH_TRUSTED_ISSUERS`, `VOUCH_TRUSTED_ROOTS`, `VOUCH_TRUSTED_ROOT`, `~/.vouch/trusted_roots` | `trust.issuers`, `trust.roots` (and `--root` or the personal policy for the command line) |
| `VOUCH_RULES`, `rules.yaml` | `rules` in the policy |
| `VOUCH_TARGET` | `target` in the policy |
| `VOUCH_REQUIRE_CHAIN` | `checks.chain` (`"auto"`, `"required"`) |
| `VOUCH_CHECK_REVOCATION` | `checks.revocation` |
| `VOUCH_MAX_CREDENTIAL_SECONDS` | `credential.maxLifetime` (guards), `signing.maxValidity` (signers) |
| `VOUCH_AUTHORITY_EPOCH_MAX_STEP` | `freshness.authorityEpochMaxStep` |
| `VOUCH_MCP_STATE_DIR` | `$VOUCH_DIR/mcp` |
| `VOUCH_MCP_ALLOW_CALLER_TIME`, `VOUCH_MCP_TRACEBACK` | `--allow-caller-time`, `--traceback` |
| `VOUCH_AAT_CHAIN`, `VOUCH_AAT_HOLDER_KEY`, `VOUCH_AAT_ROOT_KEY` | `--aat-chain`, `--aat-holder-key`, `--aat-root-key` |
| `VOUCH_PUBLIC_KEY` (`vouch verify`) | `--key`, or `trust.keys` |
| `VOUCH_PRIVATE_KEY`, `VOUCH_ED25519_SEED`, `VOUCH_PRIVATE_SEED` | `VOUCH_KEY` |
| `VOUCH_KEYSTORE` | `VOUCH_KEY=keyring:<did>`, or leave `VOUCH_KEY` unset to use `$VOUCH_DIR/keys` |
| `VOUCH_SIDECAR_KMS` | `VOUCH_KEY=kms:aws:<key>` or `kms:gcp:<key version>`. The sidecar's `--kms aws:<key>` flag is kept, and does the same as `--key kms:aws:<key>` |
| `VOUCH_AUTO_IDENTITY`, `VOUCH_AUTO_IDENTITY_DOMAIN` | `VOUCH_KEY=ephemeral` or `ephemeral:<domain>` (explicit, no longer a silent fallback) |
| `VOUCH_KEY_PASSWORD` | `VOUCH_KEY_PASSPHRASE` |
| `VOUCH_SIDECAR_DEFAULT_VALIDITY`, `VOUCH_SIDECAR_MAX_VALIDITY`, `--default-validity`, `--max-validity` | `signing.defaultValidity`, `signing.maxValidity` |
| `VOUCH_CONSENT_MODE`, `--consent` | `signing.consent` |
| `--hybrid` | `signing.hybrid` |
| `--allow-origin` | `network.allowedOrigins` |
| `--allowlist`, `vouch-allowlist.json` | `rules` in the policy (`vouch onboard` writes them) |
| `VOUCH_VALIDATOR_AGENTS`, `--agent` | `heartbeat.validator.agents` |
| `VOUCH_VALIDATOR_ACCEPT_ANY_DID_KEY`, `--accept-any-did-key` | `heartbeat.validator.acceptAnyDidKey` |
| `--interval`, `--max-missed`, `--voucher-validity` | `heartbeat.validator.interval`, `maxMissed`, `voucherValidity` |
| `VOUCH_VALIDATOR_REQUIRE_AUDIENCE`, `--require-audience` | `heartbeat.validator.requireAudience` (on by default) |
| `VOUCH_VALIDATOR_QUORUM`, `--quorum-validator` | `heartbeat.validator.quorumMembers` (every member, this validator included) |
| `VOUCH_VALIDATOR_ALLOWED_HOSTS`, `--allowed-host` | `network.allowedHosts` |
| `VOUCH_VALIDATOR_TRUSTED_AUTHORITIES`, `VOUCH_VALIDATOR_SESSION_LINEAGE` | `--trusted-authority`, `--session-lineage` |
| `VOUCH_DISPLAY_NAME`, `VOUCH_EMAIL` (`vouch media sign`) | `--name`, `--email` |
| `VOUCH_MEDIA_BRIDGE_HOST`, `_PORT`, `_SECRET` and `VOUCH_BRIDGE_SECRET` | `VOUCH_MEDIA_HOST`, `VOUCH_MEDIA_PORT`, `VOUCH_MEDIA_TOKEN` |
| `VOUCH_MEDIA_BRIDGE_KEYS_FILE`, `_DEFAULT_DID`, `_DEFAULT_DISPLAY_NAME` | `VOUCH_KEY` and `VOUCH_DID` (one identity), a display name per request |
| `VOUCH_MEDIA_BRIDGE_MAX_BODY_BYTES`, `_TRUST_ANCHORS`, `_TOKEN_FILE` | `--max-body-bytes`, `--trust-anchors`, and `$VOUCH_DIR/media-token` |
| `VOUCH_BRIDGE_TOKEN`, `VOUCH_BRIDGE_ALLOWED_ORIGINS`, `VOUCH_BRIDGE_PORT` | `VOUCH_SIDECAR_TOKEN`, `network.allowedOrigins`, `VOUCH_SIDECAR_PORT` |
| `VOUCH_SHORTLINK_DOMAIN`, `VOUCH_VERIFY_DOMAIN`, `VOUCH_VERIFY_PATH`, `VOUCH_API_DOMAIN` | Constants |
| `VOUCH_ATTRIBUTION_KEY_DIR` | `$VOUCH_DIR/attribution`. Keys left in `~/.vouch/attribution-keys` are no longer read |
| `examples/*/vouch-policy.yaml`, `rules.yaml` | `vouch-policy.json` |

What the environment still names: `VOUCH_POLICY`, `VOUCH_KEY`, `VOUCH_KEY_PASSPHRASE`, `VOUCH_DID`, `VOUCH_DIR`, `VOUCH_REPLAY_STORE`, `VOUCH_SIDECAR_HOST`, `VOUCH_SIDECAR_PORT`, `VOUCH_SIDECAR_TOKEN`, `VOUCH_MCP_TRANSPORT`, `VOUCH_MCP_HOST`, `VOUCH_MCP_PORT`, `VOUCH_VALIDATOR_HOST`, `VOUCH_VALIDATOR_PORT`, `VOUCH_VALIDATOR_REVOKE_TOKEN`, `VOUCH_VALIDATOR_DATA_DIR`, `VOUCH_MEDIA_HOST`, `VOUCH_MEDIA_PORT`, `VOUCH_MEDIA_TOKEN`, `VOUCH_ATTRIBUTION_SESSION` and `VOUCH_AI_MODEL`.

To move a key file: `vouch keys convert <file> --out <new file>`, or `--from-keystore <did>`, `--from-keyring <did>`, `--from-bridge-keyring` with `--to-keyring`. The sidecar's `--key <file>` reads only the Multikey key file, and `--key` wins over `VOUCH_KEY`.

#### Where each module is now

| Old | New |
|---|---|
| `vouch.jcs`, `multikey`, `data_integrity`, `data_integrity_hybrid`, `ed25519_check`, `mldsa_check`, `merkle` | `vouch.crypto.<same>` |
| `vouch.did_web`, `did_webvh`, `transport.did_key` | `vouch.did.web`, `vouch.did.webvh`, `vouch.did.key` |
| `vouch.ssrf`, `status_list_fetcher` | `vouch.net.ssrf`, `vouch.net.fetch` |
| `vouch.keystore`, `kms`, `keyfile`, `key_source` | `vouch.keys.store`, `vouch.keys.kms`, `vouch.keys.keyfile`, `vouch.keys.source` |
| `vouch.root_of_trust`, `recovery`, `fleet`, `threshold` | `vouch.identity.<same>` |
| `vouch.vc` | `vouch.credential` |
| `vouch.nonce`, `nesting` | `vouch.replay`, `vouch._limits` |
| `vouch.grant_chain`, `attenuation`, `replica` | `vouch.delegation.grants`, `vouch.delegation.attenuation`, `vouch.delegation.replica` |
| `vouch.status_list`, `revocation`, `authority_state` | `vouch.status.list`, `vouch.status.registry`, `vouch.status.authority` |
| `vouch.heartbeat` (the module) | `vouch.heartbeat.session`, `.scheduler`, `.validator` |
| `vouch.trust_entropy` | `vouch.heartbeat.trust` (decay, thresholds), `vouch.heartbeat.voucher` (voucher and quorum checks) |
| `vouch.canary`, `quorum`, `lineage` | `vouch.heartbeat.canary`, `.quorum`, `.lineage` |
| `vouch.behavioral_attestation`, `liveness_conformance`, `intent_recheck` | `vouch.heartbeat.behavioral`, `.conformance`, `.intent` |
| `vouch.accountability` (the module) | `vouch.accountability.outcomes` |
| `vouch.audit_trail`, `transparency`, `flight_recorder` | `vouch.accountability.<same>` |
| `vouch.robotics`, `pacing` | `vouch.profiles.robotics`, `vouch.profiles.pacing` |
| `vouch.budget` | `vouch.profiles.budgets` |
| `vouch.reputation`, `reputation_aggregate`, `_disputes`, `_ledger`, `_policy`, `_portability` | `vouch.profiles.reputation.engine`, `.aggregate`, `.disputes`, `.ledger`, `.policy`, `.portability` |
| `vouch.grade`, `receipts`, `auditor` | `vouch.profiles.reputation.<same>` |
| `vouch.media`, `audio`, `attribution`, `attribution_cli`, `provenance`, `config` | `vouch.profiles.media`, `.audio`, `.attribution`, `.attribution_cli`, `.provenance`, `.config` |
| `vouch.transport` | `vouch.profiles.transport` |
| `vouch.reasoning`, `deliberation`, `caveats` | `vouch.profiles.reasoning`, `.deliberation`, `.caveats` |
| `vouch.bridge` | `vouch.servers.media` |
| `vouch.validator_server`, `validator_flags` | `vouch.servers.validator.server`, `.flags` |
| `vouch.integrations.mcp` and `.server` | `vouch.servers.mcp_signer` |
| `vouch.fence`, `scan`, `trifecta`, `tool_registry`, `proof_of_integration`, `onboard`, `conformance`, `cache`, `ratelimit`, `metrics` | `vouch.tools.<same>` |
| `vouch.verification`, `registry` | `vouch.tools.git_verify`, `vouch.tools.key_registry` |
| `vouch.cli` | `vouch.cli` (a package, and `python -m vouch.cli` works) |
| `vouch.integrations.claude-code` (data folder) | `vouch.integrations.claude_code` |

#### Names no longer at the top of `vouch`

`import vouch` gives exactly these 42 names: `__version__`, `Agent`, `KeyPair`, `generate_identity`, `KeyStore`, `open_keystore`, `resolve_did`, `Signer`, `sign`, `sign_intent`, `signed`, `sign_tools`, `current_credential`, `Verifier`, `verify`, `Passport`, `VerifyOutcome`, `delegate`, `grant_chain`, `grant_digest`, `StatusList`, `build_status_list_credential`, `verify_status`, `RevocationRegistry`, `Guard`, `Call`, `Decision`, `Policy`, `load_policy`, `HeartbeatSession`, `HeartbeatScheduler`, `HeartbeatValidator`, `verify_session_voucher`, `evaluate_trust`, `AuditTrail`, `commit_outcome`, `verify_commitment`, `attest_outcome`, `verify_attestation`, `VouchError`, `VerificationError` and `PolicyError`. Every other name that used to be there is imported from its module:

| Import from | Names |
|---|---|
| `vouch.accountability.outcomes` | `AccountabilityError`, `OUTCOME_COMMITMENT_TYPE`, `PRECEDENCE_EXISTENCE`, `PRECEDENCE_PRE_OUTCOME`, `accountability_pointer`, `claims_precedence`, `commitment_digest`, `timestamp_anchor` |
| `vouch.accountability.transparency` | `SIGNED_TREE_HEAD_TYPE`, `TransparencyError`, `TransparencyLog`, `check_consistency`, `check_inclusion`, `consistency_proof`, `entry_digest`, `inclusion_proof`, `merkle_tree_hash`, `sign_tree_head`, `verify_consistency`, `verify_tree_head` |
| `vouch.autosign` | `SigningRefusedError`, `current_token_header`, `resolve_signer` |
| `vouch.credential` | `Credential` |
| `vouch.crypto.merkle` | `verify_inclusion` |
| `vouch.delegation.grants` | `GrantDigestError`, `delegation_links` |
| `vouch.exceptions` | `Refused` |
| `vouch.heartbeat.conformance` | `CONFORMANCE_RECEIPT_TYPE`, `LivenessError`, `build_conformance_receipt`, `consumable_trust`, `last_conformant`, `revocation_entry`, `should_revoke`, `verify_conformance_receipt` |
| `vouch.identity.fleet` | `DeviceRegistry`, `FleetResult`, `enroll_device`, `verify_delegated_chain` |
| `vouch.identity.recovery` | `combine_shares`, `recover_identity`, `split_identity`, `split_secret` |
| `vouch.identity.root_of_trust` | `IdentityChainResult`, `build_agent_identity`, `build_identity_bundle`, `build_recognized_issuer`, `build_root_of_trust`, `generate_did_key_identity`, `verify_bundle`, `verify_identity_chain` |
| `vouch.identity.threshold` | `GenerateKeyResult`, `GroupPublicKey`, `KeyShare`, `ThresholdError`, `ThresholdSigner` |
| `vouch.keys.kms` | `AWSKMSProvider`, `AzureKeyVaultProvider`, `CloudKMSProvider`, `GCPKMSProvider`, `KeyConfig`, `RotatingKeyProvider` |
| `vouch.keys.store` | `EncryptedFileKeyStore`, `KeyringKeyStore`, `MemoryKeyStore` (and `open_keystore`, which replaces `resolve_default_store`) |
| `vouch.net.fetch` | `StatusListFetchError`, `StatusListFetcher` |
| `vouch.profiles.media.audio` | `AudioSigner`, `SignedAudioResult` |
| `vouch.profiles.media.provenance` | `PROVENANCE_TYPE`, `ProvenanceError`, `check_replay`, `context_root`, `output_digest`, `sign_inference_provenance`, `verify_context`, `verify_inference_provenance`, `weights_hash` |
| `vouch.profiles.reasoning` | `LocalEscrow`, `REASONED_ACTION_TYPE`, `ReasonedActionError`, `artifact_digest`, `build_escrow_receipt`, `build_justification`, `check_reasoned_action`, `evidence_anchor`, `justification_digest`, `sign_reasoned_action`, `verify_escrow_receipt`, `verify_justification`, `verify_reasoned_action` |
| `vouch.profiles.reasoning.caveats` | `CAPABILITY_TYPE`, `CaveatError`, `allowlist`, `build_capability`, `caveat`, `chain_caveats`, `evaluate_caveat`, `flag_true`, `incident_gate`, `rate_limit`, `running_total_ceiling`, `time_window`, `value_ceiling`, `verify_capability` |
| `vouch.profiles.reasoning.deliberation` | `CLASS_IRREVERSIBLE_DESTRUCTIVE`, `CLASS_IRREVERSIBLE_EXTERNAL`, `CLASS_IRREVERSIBLE_FINANCIAL`, `CLASS_REVERSIBLE`, `CLASS_REVERSIBLE_COSTLY`, `DeliberationError`, `EXECUTE_TYPE`, `INTENT_TYPE`, `VETO_TYPE`, `check_execution`, `commit_intent`, `execute`, `verify_execution`, `verify_intent`, `veto_intent` |
| `vouch.profiles.reputation.aggregate` | `AGGREGATION_VERSION`, `aggregate`, `aggregate_receipts` |
| `vouch.profiles.reputation.auditor` | `Auditor` |
| `vouch.profiles.reputation.disputes` | `DISPUTE_RESOLUTION_TYPE`, `DISPUTE_TYPE`, `build_dispute`, `build_dispute_resolution`, `verify_dispute`, `verify_dispute_resolution` |
| `vouch.profiles.reputation.engine` | `KafkaReputationConsumer`, `KafkaReputationStore`, `MemoryReputationStore`, `RedisReputationStore`, `ReputationEngine`, `ReputationEvent`, `ReputationScore` |
| `vouch.profiles.reputation.ledger` | `LedgerError`, `REPUTATION_CREDENTIAL_TYPE`, `ReputationLedger`, `build_reputation_credential`, `verify_reputation_credential` |
| `vouch.profiles.reputation.policy` | `ReputationDecision`, `ReputationPolicy`, `evaluate_reputation`, `policy_for_stakes`, `reputation_pointer` |
| `vouch.profiles.reputation.portability` | `REPUTATION_PROOF_TYPE`, `build_reputation_proof`, `verify_reputation_proof` |
| `vouch.profiles.reputation.receipts` | `OUTCOME_ATTESTATION_TYPE`, `ReceiptError`, `Signal`, `build_penalty_receipt`, `build_state_receipt`, `normalize_receipt`, `receipt_subject`, `verify_penalty_receipt`, `verify_state_receipt` |
| `vouch.replay` | `MemoryNonceTracker`, `NonceTrackerInterface`, `RedisNonceTracker` |
| `vouch.status.authority` | `AUTHORITY_FRESHNESS_POLICY`, `AUTHORITY_STATE_TYPE`, `AuthorityFreshnessVerdict`, `AuthorityStateError`, `AuthorityStatePassport`, `DEFAULT_COSIGN_MAX_AGE_SECONDS`, `FreshnessRule`, `LIVE_COSIGN_TYPE`, `LiveCosignResult`, `STATUS_ACTIVE`, `STATUS_EXPOSURE_BREACHED`, `STATUS_INCIDENT`, `VALID_AUTHORITY_STATUSES`, `build_authority_state`, `build_live_authority_cosign`, `cosign_signing_input`, `evaluate_authority_freshness`, `read_authority_epoch`, `sign_authority_state`, `verify_authority_state`, `verify_live_authority_cosign` |
| `vouch.status.list` | `CONSEQUENCE_CRITICAL`, `CONSEQUENCE_ROUTINE`, `CONSEQUENCE_SENSITIVE`, `DEFAULT_STALENESS_BUDGETS`, `FilesystemStatusListStore`, `FreshnessVerdict`, `STATUS_REVOKED`, `STATUS_SUSPENDED`, `StatusListError`, `build_status_list_entry`, `evaluate_freshness` |
| `vouch.status.registry` | `MemoryRevocationStore`, `RedisRevocationStore`, `RevocationRecord` |
| `vouch.tools.cache` | `CacheInterface`, `MemoryCache`, `RedisCache`, `TieredCache` |
| `vouch.tools.key_registry` | `AgentInfo`, `KeyRegistry`, `get_registry` |
| `vouch.tools.metrics` | `VouchMetrics`, `get_metrics` |
| `vouch.tools.proof_of_integration` | `CHALLENGE_TYPE`, `ProofOfIntegrationError`, `RESPONSE_TYPE`, `answer_integration_challenge`, `build_integration_challenge`, `proof_of_integration_block`, `verify_integration_response` |
| `vouch.tools.ratelimit` | `CompositeRateLimiter`, `MemoryRateLimiter`, `RateLimitResult`, `RedisRateLimiter` |
| `vouch.verifier` | `DelegationLink` |

#### Behaviour you may notice

- A `vouch-policy.json` is required by every guard, the MCP signer, the validator and the sidecar. `vouch policy init` writes one, and `vouch policy check` finds its problems. `vouch onboard` writes the sidecar's rules for you.
- A guard accepts each credential once and caps its lifetime at 1 hour. Clients sign a new credential per call and keep `validSeconds` at or below the cap.
- A call that carries its credential in a body field named `vouch_credential`, or an HTTP call that used `Vouch-Token`, sends it as the `credential` keyword, in `_meta`, or in the `Vouch-Credential` header instead. POST, PUT and PATCH credentials bind the body (and a DELETE with a body), so sign for `vouch.guard.http_resource(method, url, body)`.
- With trusted roots set, every credential must come from a root or carry a delegation chain from one. A credential that signs for itself under no chain is refused.
- Signers: pass a lifetime that is a whole number of seconds above zero.
- The MCP extras (`mcp`, `mcp-signer`, `goose`) install the 1.x line of the MCP SDK, which needs Python 3.10. On Python 3.9 the `media` extra installs without C2PA, since current C2PA releases need Python 3.10 too.
- The sidecar's `--hybrid` no longer adds a post-quantum key to an older identity. Run `vouch init --did <did> --add-post-quantum-key`, then set `signing.hybrid`.
- A sidecar caller that sent `delegationChain` sends the grant as `parentCredential` instead. Hand-built links are never signed as sent.
- Robotics: pass a key map, a trusted set or a pin to every verifier (a bare key still works for the did:key it encodes). Give chain verifiers their origin, `expected_robot` to lease checks, `seen_nonces` to `authorize_access`, `hello` to `verify_accept` and `accept` to `verify_confirm`, and `task_id` to custody chains.
- Heartbeats, pacing, budgets and reputation: see "Changed". The calls that gained required arguments are `BudgetVerifier(credential, public_key=, agent_did=)`, `evaluate_reputation(..., subject=)`, `TrustedLog(public_key, log_id)`, `check_ordering(..., policy_history=, log_entries=, operator_public_keys=)` and `verify_restraint(..., sample_seed=, log=, log_entries=, device_public_keys=)`. A lapsed session is cleared with `reset_session` or `POST /reset`, and every member of a heartbeat quorum should be upgraded together.
- Go: pass `signer.ClockSkew(n)` for a skew, name `RequiredAction`, and handle the error `EvaluateAuthorityFreshness` returns. C callers pass `now_iso` (or NULL) to the three black-box and robot credential checks. Rust callers handle the `Result` and pass `now` to the robotics verifiers.
- Models and media: sign model files, MLflow models and native media again with this release. Earlier credentials are refused with a reason that says so, or verify with a warning (native records in format 3.0).
- `did:webvh`: a `did:webvh` issuer that could not be resolved before now resolves wherever DID resolution is on. The Go verifier fetches no log unless you pass `WithDIDLogFetcher`.
- Install `@vouch-protocol-official/mcp-guard` with `@vouch-protocol-official/sdk` 5.0 or newer.

## [3.3.0] - 2026-12-01

This release makes the first run work as the docs describe, with nothing hosted. It ships as
`vouch-protocol` 3.3.0 and `vouch-mcp` 3.3.0 on PyPI, `@vouch-protocol-official/sdk` 4.3.0 on npm,
and the Go sidecar 0.3.0. The upgrade notes are under "Upgrading" below.

### Added

- `vouch whoami` prints the DID of the saved identity on one line, ready to hand to
  `vouch delegate --to` on another machine. `vouch whoami --did <DID>` checks that identity is
  saved and prints it.
- `vouch did-document` prints the DID document a did:web identity hosts at
  `https://<domain>/.well-known/did.json`, or writes it with `--out did.json`. It lists the
  Ed25519 signing key, and `--post-quantum` adds the post-quantum key for an identity that
  signs with both proofs.
- `vouch.autosign.identity_problem()` returns the reason `protect()` and `autosign()` could not
  find an identity to sign as (none saved: "no identity is saved: run `vouch init`", several
  saved and none named, a locked identity with no passphrase set, a damaged identity file, a
  did:key in `VOUCH_DID` that is not the key in `VOUCH_PRIVATE_KEY`), or `None` when an
  identity was found.
- `vouch onboard --post-quantum` lists the identity's post-quantum key (`#key-2`) in the
  `did.json` it writes, the sidecar commands it prints then carry `--hybrid`, and the
  verifier it generates (Python, TypeScript or Go) carries the same ML-DSA-44 public key and
  checks both proofs.
- `CredentialGate` and `VouchGate` take `mldsa44_keys={did: ML-DSA-44 public key}` for
  issuers that sign with both proofs. A credential from a listed issuer must carry the
  post-quantum proof, and it is checked with that key.
- `examples/run_all.sh` runs every Python example with a time limit and a temporary home
  folder, and `.github/workflows/examples.yml` runs it in CI. The few examples that need a
  server or network are skipped by name, each with its reason, and still checked for syntax.
  An example that stops only because an optional module is not installed is reported as
  skipped with the module's name; `VOUCH_EXAMPLES_STRICT=1` (set in CI) counts it as a failure.

### Changed

- TypeScript SDK: post-quantum support is included. `@noble/post-quantum` is now a regular
  dependency, so hybrid credentials sign and verify with no extra install, and a chain
  whose issuer publishes an ML-DSA-44 key verifies out of the box.
- `vouch init` without `--domain` makes a did:key identity, its DID made from the key the
  same way `vouch.Agent()` makes it. The DID carries its own public key, so what it signs
  verifies offline with nothing hosted, and a fresh `vouch init` goes straight on to
  `vouch sign`, `vouch delegate`, `vouch verify` and the sidecar. Running it again keeps the
  saved identity. `vouch init --domain example.org` makes `did:web:example.org` as before,
  and now says where its DID document is served and how to make it.
- `vouch init --add-post-quantum-key` with no `--did` adds the key to the only saved identity.
- `vouch.Agent()` with a password (or `VOUCH_KEY_PASSWORD`) saves its identity to the
  encrypted file store in `~/.vouch/keys` when the OS keyring is not usable, as its docstring
  describes, so the CLI and the sidecars find it.
- `vouch verify` reads the key of a did:web identity saved in your local keystore, for the
  credential's issuer and for the issuers of its grants, and says so: "Key from your local
  keystore for <DID>; other machines resolve it from <URL>". When no key can be found, the
  refusal names the DID and the fix: host the DID document (`vouch did-document`), use a
  did:key identity, or pass `--key`. A grant chain that ends at a root you have not trusted
  names that root: run `vouch trust <root DID>`.
- The untrusted-root refusal of `vouch.verify` and the TypeScript `verify` names the chain's
  root DID: "the chain's starting point is not trusted: run `vouch trust <root DID>`", with
  "(it is not one of the trusted roots)" added when trusted roots were given. The reason codes
  are unchanged, and `untrusted_root_reason()` / `untrustedRootReason()` build the text.
- `vouch init --env` prints the saved identity's key as environment variables, creating and
  saving an identity first when there is none. It never makes a second key for a DID.
- `vouch sign` and `vouch delegate` warn when the key from the environment or `--key` differs
  from the key saved for the same DID.
- With several saved identities, every command (CLI, `protect()`, `autosign()` and the
  sidecars) asks for `--did` or `VOUCH_DID` and lists the identities, with no menu and no
  traceback. `VOUCH_KEY_PASSPHRASE` and `VOUCH_KEY_PASSWORD` are both read everywhere, and
  `VOUCH_KEY_PASSPHRASE` wins when both are set.
- The Go and TypeScript sidecars read `VOUCH_DID` to name the saved identity (and the DID of
  `VOUCH_ED25519_SEED`) when `--did` is not given, as the Python sidecar does. `VOUCH_PRIVATE_KEY`
  is read by the Python sidecar only, and the other two refuse it with a message that says what
  to use instead.
- `vouch init --domain` checks the domain the way `vouch trust` does (a lower-case host, with
  optional path segments, no scheme and no `did:`) and says what is wrong. A port is written the
  did:web way: `--domain agent.example.org:8443` makes `did:web:agent.example.org%3A8443`, the
  DID `vouch trust agent.example.org:8443` saves. `localhost` (and any `*.localhost` name) is
  refused, since verifiers elsewhere cannot fetch its DID document.
- `protect()` and `autosign()` sign nothing and log the reason when the saved identity is
  ambiguous, locked or damaged. `current_credential()` is `None` after a call that could not
  be signed.
- The MCP `sign` tool, when a call is refused for lack of rules, answers with a `fix` that
  names `VOUCH_RULES` and gives a minimal JSON rules file. A YAML rules file without PyYAML
  says "YAML rules need PyYAML: pip install pyyaml". A rules file with no rules for the server's
  DID gives a `fix` that names that DID and the entry to add.
- `vouch onboard` writes a `did.json` that lists the Ed25519 key (`#key-1`) only, and its
  sidecar commands match. The post-quantum key (`#key-2`) is listed with `--post-quantum`.
- `Signer` and `Signer.from_backend`, `resolve_signer()` (and so `protect()`), `vouch sign` and
  `vouch delegate` refuse a did:key DID with a key that is not the one it names, and say which
  did:key the key has: "<DID> is the did:key of a different key; this key's did:key is <DID>".
  `resolve_signer()` then signs nothing and never falls back to a saved identity.
- `vouch init` prints a `protect()` example that runs as printed. With several identities saved,
  it names the new one with `--did` in the commands it suggests, and says to set `VOUCH_DID` for
  `protect()`.
- `generate_identity()` with no domain returns a did:key identity.
- `trust_check` reads the key of a did:key issuer from the DID, offline, as `vouch.verify` does.
- `vouch git init` says commits show Verified on GitHub once the signing key is uploaded there.

### Upgrading

- `vouch init` without `--domain` now makes a did:key identity. Pass `--domain example.org`
  for a did:web identity. Identities already saved keep their DIDs.
- `vouch onboard` lists the post-quantum key (`#key-2`) in `did.json` only with
  `--post-quantum`. Add the flag to keep listing it, and start the sidecar with `--hybrid`
  (the printed command has it).
- `protect()` and `autosign()` sign nothing when the saved identity is ambiguous (several
  saved and `VOUCH_DID` unset) or locked (no `VOUCH_KEY_PASSPHRASE`). Set `VOUCH_DID` or the
  passphrase, and check `vouch.autosign.identity_problem()` to see why a call went unsigned.
- `generate_identity()` with no domain returns a did:key identity. Pass the domain to get a
  did:web identity as before.
- A `Signer` for a did:key DID needs that DID's own key. Code that built one with another key
  gets a `ValueError`; to make a forged credential for a test, sign with the other key's own DID
  and edit the result.
- `REASON_UNTRUSTED_START` and `REASON_START_NOT_LISTED` (Python and TypeScript) read
  "<root DID>" where a refusal names the chain's root. Compare against
  `untrusted_root_reason(root, roots_given=...)` (`untrustedRootReason(root, rootsGiven)` in
  TypeScript), or check that the reason starts with "the chain's starting point is not trusted".

## [3.2.0] - 2026-11-30

This release makes delegation chains flat. It ships as `vouch-protocol` 3.2.0 and `vouch-mcp` 3.2.0
on PyPI, `@vouch-protocol-official/sdk` 4.2.0 and `@vouch-protocol-official/core-wasm` 3.2.0 on npm,
`vouch-core` and `vouch-core-uniffi` 3.2.0 on crates.io, and the .NET package `VouchProtocol.Core`
3.2.0. The upgrade notes are under "Upgrading" below.

### Added

- Flat delegation chains. A grant made by a delegatee names its parent by a SHA-256
  digest (`credentialSubject.parentGrantDigest`) instead of copying the chain above it,
  and the delegatee receives the grant chain, a list of grants with the root first. A
  credential's chain grows by one grant per step, and every grant is tied to its exact
  parent. Chains built the older nested way keep verifying, and each embedded chain
  agrees with the credential's own chain. A grant that does not match its parent is
  refused with `delegation_parent_mismatch`.
  - Python: `vouch.grant_digest`, `vouch.grant_chain`, `Agent.delegate(..., parent_credential=)`,
    and `parent_credential=` on sign (a grant or a grant chain). The verification passport
    carries `parent_grant_digest` for a sub-grant.
  - CLI: `vouch delegate --to DID --action A --resource R [--target T] [--parent FILE]
    [--valid-for D] [--out FILE]` and `vouch sign --json INTENT --parent FILE`. `vouch verify`
    on a sub-grant prints "This is a sub-grant: verify it with its grant chain." and returns
    `parent_grant_digest`.
  - TypeScript: `grantDigest`, `grantChain`, and `parentCredential` (a grant or an array).
    The passport carries `parentGrantDigest` for a sub-grant.
  - Go: `GrantDigest`, `GrantChain` and `SignOptions.ParentChain`. The passport carries
    `ParentGrantDigest` for a sub-grant.
  - MCP: the `delegate` tool takes an optional `parent` and returns the grant chain to hand on.
  - Rust core: `vouch_core::grant_chain` (`grant_digest`, `grant_chain`, `parent_grants`,
    `chain_binding_problem`, `presented_chain_problem`). The core's chain check applies the
    binding rule before any key is looked up, so every binding that verifies through the
    core gets it.
  - C ABI: `vouch_grant_digest`, `vouch_presented_chain_problem`, `vouch_verify_delegated_chain`
    and `vouch_fleet_revocation_candidates` (C and C++: `grant_digest` and
    `presented_chain_problem` in `vouch.hpp`).
  - WASM: `grantDigest`. UniFFI: `grant_digest`, `presented_chain_problem`,
    `verify_delegated_chain` and `fleet_revocation_candidates`.
  - .NET, JVM and Swift: `Vouch.GrantDigest` / `Vouch.grantDigest` and
    `PresentedChainProblem` / `presentedChainProblem`. Their fleet verifiers now run the
    core's check, so a fleet gives the same answer in every language.
  - Fleet chains (credentials presented one by one, root first): each credential is checked
    against its neighbour before any credential is verified. Every entry must be a JSON
    object. The first credential carries no `parentGrantDigest` and no non-empty
    `delegationChain`, and each later one carries the digest of the one before it (or, in
    the older nested form, ends its chain with the credential before it). A mismatch is
    refused as `credential {i}: delegation_parent_mismatch`, and a binding field of the
    wrong type as `credential {i}: malformed_delegation`. Python, TypeScript, Go and the
    .NET, JVM and Swift fleet verifiers apply it.
  - A credential's own binding fields are checked wherever it is verified: a
    `parentGrantDigest` that is not a string, a `delegationChain` that is not a list, or a
    digest together with a non-empty `delegationChain` is `malformed_delegation`.
  - Shared vectors: `test-vectors/delegation-chain/flat.json`.

### Changed

- Go: `VerifyDelegatedChain` checks each credential's status list by default, the way the
  Python fleet does. Give it the lists with `StatusFetcher`, or turn the check off with
  `WithoutStatusCheck`. With neither, a credential that carries `credentialStatus` is refused.
- Every fleet verifier reads an issuer given as an object by its `id`, and the first entry of
  an issuer list.
- Python: `Credential.delegation_chain` and `trifecta.capabilities_from_credential` read each
  link's values from its signed grant, so a link's `intent` is the grant's own intent.
  `Credential.verify` takes `trusted_roots`.

### Upgrading

- Delegation chains are flat. A grant handed on alone as a sub-grant is refused at
  signing ("this grant names a parent grant; pass the whole grant chain"). Pass the
  grant chain, a list of grants with the root first: `parent_credential=chain` in
  Python, `parentCredential: chain` in TypeScript, `SignOptions.ParentChain` in Go.
  `vouch delegate --parent chain.json --out sub-chain.json` writes one. A single root
  grant, and chains built the older nested way, still work as before.
- Verifying nested chains. A chain built the older nested way verifies when each grant's
  embedded chain matches the links before it in the credential. Verifiers read
  both forms with no change. Upgrade signers and verifiers together: a sub-grant made
  by a newer signer carries `parentGrantDigest`, which the newer verifiers read.
- Fleets. Credentials presented one by one, root first, are checked for their
  `parentGrantDigest` or embedded chain before any credential is verified (see Added). A fleet
  that presents sub-grants passes them in order, each right after the credential it was
  made under.

## [3.1.0] - 2026-11-30

This release makes verification stricter and the same in every language. It ships as
`vouch-protocol` 3.1.0 and `vouch-mcp` 3.1.0 on PyPI, `@vouch-protocol-official/sdk` 4.1.0,
`@vouch-protocol-official/core-wasm` 3.1.0 and `@vouch-protocol-official/mcp` 3.1.0 on npm,
`vouch-core` and `vouch-core-uniffi` 3.1.0 on crates.io, and the .NET package
`VouchProtocol.Core` 3.1.0. The C library and the Swift package follow in a later build.
Before this, on npm, the SDK 4.0.0 and core-wasm 3.0.1 carried the keystore, recovery,
sidecar and canonical-form changes below for TypeScript and the browser. The upgrade notes
are under "Upgrading" below.

### Changed

- Verification is stricter by default, the same way in Python, TypeScript, Go and
  the Rust core (with its WASM, C, .NET, JVM and Swift bindings):
  - A verifier never reports a credential valid without checking its proof.
    Called without a key, it finds the issuer's key itself (a did:key directly, a
    did:web through its DID document), and otherwise refuses: "no key to check the
    signature with". `Verifier.check_structure_only` (TypeScript
    `Verifier.checkStructureOnly`) checks only shape and dates, and never says who
    made a credential. Python's answer carries `.reason`.
  - Every proof, each member of a proof set included, must be made for
    `assertionMethod` by a verification method of the issuer's DID. For a did:web
    issuer, the DID document's `id` and the method's `controller` must be that DID
    and the method must be listed under `assertionMethod`. The key used is the one
    the proof names.
  - Python and TypeScript check `credentialStatus` by default. The status list
    must be signed by the credential's issuer, be current and follow the strict
    BitstringStatusList profile, or the credential is refused with
    `status_unavailable`; a set bit refuses it with `revoked` or `suspended`.
    `check_status=False` (`checkStatus: false`) turns the check off. Delegation
    grants that carry `credentialStatus` are checked the same way.
  - A credential that carries a delegation chain needs the chain's trusted
    starting points: `vouch trust yourcompany.com` once, then `vouch verify
    credential.json`; or `vouch.verify(credential, trusted_roots=["yourcompany.com"])`,
    TypeScript `{ trustedRoots: ["yourcompany.com"] }`, Go
    `signer.VerifyWith(cred, signer.WithTrustedRoots("yourcompany.com"))`, and
    `VOUCH_TRUSTED_ROOTS` for services. A bare domain means its did:web. With none,
    the credential is refused: "the chain's starting point is not trusted: run
    `vouch trust yourcompany.com`".
  - There is no fixed depth limit on delegation chains. An encoded chain larger
    than 1 MiB is refused before any signature is checked
    (`verifier_budget_exceeded`).
  - Narrowing is checked on every dimension the same way: a dimension written as
    `null` or with the wrong type is refused, a malformed parent bound refuses the
    step, a child resource with a `.` or `..` segment, a backslash, `%2F`, `%5C` or
    a control character is refused, and a rate can never allow a burst the parent
    forbids (`cl <= pl` and `cl * ceil(pw / cw) <= pl`). The verified passport's
    chain links come from the signed grants.
  - `vouchVersion` must be present and supported, `intent.resource` must be a
    non-empty string, and both validity bounds must be present, in order.
  - Every protocol time follows one strict grammar (`vouch.timefmt`), a `now`
    without a time zone is refused, and the clock skew must be 0 to 120 seconds.
  - Ed25519 is checked strictly: a public key or signature `R` that is not
    canonical or has small order is refused. Base58 input longer than 8,192
    characters, private-key codecs as public keys and wrong key lengths are
    refused, and a `proofValue` must decode to exactly 64 bytes (Ed25519, `z`) or
    2,420 bytes (ML-DSA-44, `u`, canonical base64url without padding).
  - A credential must carry its post-quantum proof when the caller supplies the
    issuer's ML-DSA-44 key (that key applies to the credential itself) or
    requires the post-quantum profile, or when the issuer's DID document
    publishes an ML-DSA-44 key; a classical proof alone is then refused. A
    delegation grant needs its post-quantum proof when the post-quantum profile
    is required or the grant issuer's own ML-DSA-44 key is known. The earlier
    composite `hybrid-eddsa-mldsa44-jcs-2026` proof still verifies with the
    ML-DSA-44 key.
- Replay protection is on by default. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store. Python's
  `Verifier`, `AsyncVerifier` and `vouch.verify`, the TypeScript `Verifier` and
  `verify()`, and Go's `VerifyWith` keep an in-memory store holding up to
  1,000,000 live credentials, and a second presentation is refused with "this
  credential was already used" (Go returns `ErrCredentialAlreadyUsed`). Share
  one store across servers with `replay_store=RedisNonceTracker(...)`
  (TypeScript `replayStore`, Go `WithReplayStore`), or turn it off for one check
  with `replay_store=False` (`replayStore: false`, `WithoutReplayStore()`).
  `AsyncVerifier` takes its store when it is made, not per call:
  `AsyncVerifier(nonce_tracker=RedisNonceTracker(...))`, or `nonce_tracker=False`
  to turn it off. Single
  use covers credentials valid for 12 hours or less, which is every action
  credential; a longer-lived one, such as a badge or a certificate, is meant to
  be shown many times and is neither refused nor remembered
  (`max_replay_window=`, TypeScript `maxReplayWindowSeconds`, moves that line). A credential is remembered under the SHA-256 of its
  issuer, a zero byte and the SHA-256 of its proof value, until `validUntil`
  plus the skew. The `vouch.nonce` stores record it in one `check_and_mark` step
  (Redis `SET NX EX`), refuse when the store cannot answer, and refuse new
  entries rather than forget live ones when full. The Rust core keeps no state.
- DID revocation fails closed: `RevocationRegistry.is_revoked` raises
  `RevocationUnavailable` when its store or a published list cannot answer, a
  failure is never cached, and `verify_agent_call_async` and the validator
  service refuse with `revocation_unavailable`.
- At the high and critical tiers, the intent recheck needs a seal witnessed by an
  escrow receipt that names the agent. The seal time is the receipt's
  `depositedAt`, which must come after the last heartbeat and no later than the
  action, and the action's time must be the verifier's own, give or take the
  skew. `verify_intent_freshness` takes `now=` and `clock_skew_seconds=`.
  Liveness-conformance trust counts only receipts that verify with
  `prober_public_key` and name the `holder`, and both are required.
- ML-DSA-44 keys use the registered multicodec `mldsa-44-pub` (`0x1210`) and
  `mldsa-44-priv` (`0x1317`) in every language, so an ML-DSA-44 Multikey starts
  with `z4sd`. Saved identity files written with the earlier code keep loading
  and are written with the new one. The published DID documents and the shared
  vectors carry the new code.
- The MCP guard and the `check_revocation` tool check that the issuer is trusted
  before fetching anything, and verify the status list the issuer signed;
  refusals use fixed words. `check_intent_freshness` verifies the reasoned
  action's signature before it judges the seal.
- The Hasura webhook resolves the issuer's key or refuses, takes roles only from
  verified data, refuses when its stores fail, and marks replays in one step. The
  safetensors, MLflow and A2A verify helpers need a key or resolve the issuer's.
  Git commit verification trusts git's own answer and requires the `Vouch-DID`
  trailer to be the did:key of the key that signed the commit, so the trailer
  binds to the signing key itself. `vouch git init` writes that full did:key
  trailer; an older short `did:vouch:` trailer is reported as legacy, never as
  verified.
- Conformance: the L1 replay check presents one credential twice to a
  verifier. The hosted worker ties every answer to its session: its replay
  check presents six credentials, valid and invalid, in a sequence of nine and
  takes the answer as `{ "accepted": [...] }`. A conformance credential proves
  that the named implementation answered every challenge correctly in that
  session; the repository and commit it names are as the client reported them.
  `python -m vouch.conformance` runs from an installed package.
- The TypeScript verifier reports a refused grant with `delegation_<reason>`
  codes (`delegation_revoked`, `delegation_suspended`,
  `delegation_status_unavailable`), spends at most 20 seconds fetching in one
  verification (`maxFetchMs`), and fetches only from public addresses: private,
  loopback and link-local addresses and `localhost` are refused.
- A status list entry with a `statusSize` other than 1 is refused.
- Go's `WithKeyResolver` resolves the credential's own issuer as well as grant
  issuers.
- UniFFI's `VerifyResult` gains `chainValid` and `chainReason`. Swift's
  `Vouch.verify(trustedRoots:)` defaults to `nil` instead of `[]`. WASM takes the
  clock skew only as a whole number from 0 to 120 and booleans only as real
  booleans.
- Recovery shares carry the whole identity. `split_identity` (and
  `splitIdentity`, `signer.SplitBackup`, `recovery_split_identity` and
  `recovery_split_identity_keys` in the Rust core and its C, C++, .NET, Java and
  Swift wrappers) now write `vouch-recovery-2:` shares with a check value. They
  hold the Ed25519 key and, when given (a `KeyPair` or identity, `SplitBackup`,
  `recovery_split_identity_keys`), the DID and the ML-DSA-44 key in `#key-2`.
  Too few shares, a damaged share, a share at index 0 or shares from two
  backups give an error. Shares from earlier releases still recover when you
  pass the DID, because they do not hold it. Earlier releases cannot read the
  new shares, so recover them with this release or a later one. `vouch-recovery-2:`
  shares made without a DID, with none from the caller, name the identity by
  its did:key.
- Identity files are read by the same rules in Python, Go and TypeScript:
  `encrypted` must be true or false, the stated public key must match the
  private key, the file must be a regular UTF-8 file of at most 1 MiB, and its
  scrypt settings must be well formed and within limits. The file must be
  strict JSON: no repeated member names, no NaN or Infinity (in the file or in
  its key texts), no number longer than 4300 digits, and no nesting deeper than
  64 levels, which is checked first. A file that breaks a rule is reported as
  damaged, with the reason ("it is nested too deeply (more than 64 levels)",
  "it holds a number that is too long").
- Making and reading recovery shares needs no post-quantum library. The
  ML-DSA-44 key check recomputes the public key from the private key (FIPS
  204) the same way in Python, TypeScript, Go and the Rust core. Signing with
  ML-DSA-44 in Python still uses `pqcrypto`.
- The Rust core and everything built on it (WASM, Swift, Kotlin, C, C++, .NET
  and Java) refuse to sign with an ML-DSA-44 key pair whose public key does not
  match its private key: "the ML-DSA-44 public key does not match its private key".
- The TypeScript keystore reads and writes the identity file `vouch init` writes,
  and never replaces a saved identity. Files in its earlier layout still open,
  and `EncryptedFileKeyStore.migrate(did)` moves one to the new layout. Saving an
  identity that is already saved changes nothing, and `Agent.create` keeps an
  identity already saved for its domain. `getPublicKey` answers for the current
  layout only.
- The Python, Go and TypeScript sidecars give the same answer to the same
  signing request. All three refuse, with a 400 answer, a request that holds a
  number beyond plus or minus 9007199254740991 (2^53-1), text that is not valid
  Unicode, objects or lists nested more than 64 levels deep, or an object that
  repeats a member name, so every sidecar signs exactly what was sent. The
  nesting depth is checked first, and after that the first problem in the body
  decides the answer. They serve only their exact paths (`//sign` gets 404,
  with no redirect). A request sends one Host header and at most one
  Content-Type, Content-Length and Authorization header, and sends its body
  with a Content-Length header. A body sent with Transfer-Encoding is refused,
  and so is a body shorter than its Content-Length. A Content-Length above the
  1 MiB limit gets 413 before anything is read.
  All three sign `credentialStatus` on `/sign/hybrid`,
  and all three answer a missing post-quantum key with 409 and the same
  advice: run `vouch init --did <did> --add-post-quantum-key`.
- The `aws` extra installs boto3 and the `gcp` extra google-cloud-kms; the
  `azure` extra is gone, because Azure Key Vault has no Ed25519 keys.
- `vouch grade`, the Agent Trust Index, and the web grader report the extra
  signals from evidence that checks out. Post-quantum counts a well-formed
  ML-DSA-44 key in `assertionMethod`; revocation counts a `BitstringStatusList`
  service whose list is issued by the same DID, current, decodable, and signed
  by an `assertionMethod` key; the agent card is `verified` when its
  `vouchCredential` verifies against the domain's DID document, `declared` when
  it only names a DID. Each signal carries its reason, in the text output and in
  `--json` (`signals.reasons`), and JSON adds `card_identity`. The score is
  unchanged. The shared vector `test-vectors/grade` pins the signals and reasons
  for Python and the web grader.

### Added

- `vouch trust <domain or DID>`, `vouch untrust` and `vouch verify --trust`: name
  the trusted starting points for delegation chains. The list lives in
  `~/.vouch/trusted_roots` (one per line, readable only by you), and
  `VOUCH_TRUSTED_ROOTS` overrides it for services.
- `vouch.timefmt` (the one protocol-time parser), `Verifier.check_structure_only`,
  and `vouch.status_list.check_credential_status`, the full status check.
- `Signer.sign_status_list(status_list)` signs a status list as the issuer, ready
  to publish (`post_quantum=True` for a proof set; for a did:key issuer, use it
  only when its credentials carry both proofs, or classical-only credentials
  read `status_unavailable`).
- Rust core and bindings: `verify_with_roots`, `verify_with_keys` and
  `check_credential_status` (C `vouch_verify_with_roots`, `vouch_verify_with_keys`,
  `vouch_check_credential_status`; WASM `verifyWithRoots`, `verifyWithKeys`,
  `checkCredentialStatus`). Go: `signer.VerifyWith` with options
  (`WithTrustedRoots`, `WithPublicKey`, `WithKeyResolver`, `WithReplayStore`,
  `WithStatusFetcher`, ...) and `signer.CheckCredentialStatus`.
- The replay key in every language, for verifiers that keep their own store:
  Python `vouch.nonce.replay_key`, C `vouch_replay_key`, WASM `replayKey`, the
  UniFFI, Kotlin, Swift, .NET and Java bindings (`replayKey` / `ReplayKey`),
  TypeScript `replayKey` and Go `signer.ReplayKey`. The Rust core keeps no
  replay state itself.
- Shared vectors that every language runs: `test-vectors/time`,
  `test-vectors/ed25519-strict`, `test-vectors/proof-set` (the two-proof
  post-quantum form), `test-vectors/data-integrity-eddsa-jcs-2022`, the
  BitstringStatusList strict profile, and more delegation cases (including the
  1 MiB size guard).
- Cloud keys: `AWSKMSProvider` and `GCPKMSProvider` sign with Ed25519 keys held
  by AWS KMS or Google Cloud KMS, and `RotatingKeyProvider(backend=...)` picks
  one by name. The Python and Go sidecars take `--kms aws:<key>` or
  `--kms gcp:<key version>`. Every signature the service returns is checked
  against the key's public half before it is used.
- The Go sidecar opens passphrase-locked identities from the keystore, with
  `VOUCH_KEY_PASSPHRASE` or a prompt on the terminal.
- `vouch validator` runs a heartbeat validator as a service, and the image
  `ghcr.io/vouch-protocol/heartbeat` packages it. The `vouch onboard` heartbeat
  manifest is a Kubernetes StatefulSet with one validator per pod.
- The TypeScript sidecar matches the Python sidecar: loopback by default, a
  token for wider hosts, the saved identity, caller-chosen validity with a
  default and a ceiling, the allow-list, `/sign/hybrid` with the saved
  post-quantum key, and the DID document endpoints.
- `vouch run -- <command>` and `vouch.fence`: start an agent inside a
  file-access fence on Linux. The kernel (Landlock) limits the agent, and every
  process it starts, to its workspace, the system runtime folders, and the paths
  you list. The Vouch Protocol key store always stays outside, secret-bearing
  `VOUCH_*` variables are removed from the agent's environment, and `--report`
  writes a JSON record of the fence that was applied. No administrator rights
  and no new dependencies. See `docs/fenced-run.md`.
- `vouch.ssrf.fetch_json` and `fetch_bytes`: https-only fetches pinned to the
  validated public address, with every redirect re-checked and limits on size
  and total time. The grader uses them for every document it fetches.

### Fixed

- RFC 8785 canonical form in every language: Python and Go write every number
  as ECMAScript does (`1e-7`, `1e+21`, `10000000000000000`), TypeScript writes
  large whole numbers the same way, the Rust core reads every decimal number
  exactly, and Go orders members by UTF-16 code units and writes U+2028 and
  U+2029 as themselves, so a credential canonicalizes the same in every
  language. `test-vectors/jcs` pins the cases.

### Upgrading

- Python 3.1.0 verification:
  - `vouch.verify` and `Verifier.verify` without a key resolve the issuer or
    refuse. For a did:web issuer checked offline, pass `public_key=`.
  - A credential with `credentialStatus` is refused when its status list cannot
    be fetched or checked. Publish a list signed by the credential's issuer, or
    pass `check_status=False`.
  - A credential that carries a delegation chain needs trusted roots: run
    `vouch trust yourcompany.com` once, pass `trusted_roots=`, or set
    `VOUCH_TRUSTED_ROOTS`.
  - `now` must carry a time zone, `clock_skew_seconds` must be 0 to 120, and
    protocol times must follow the strict grammar.
  - Replay protection is on: code that verifies the same credential twice in
    one flow reuses one verifier, or passes `replay_store=False` to the inner
    check. Several servers share one store
    (`replay_store=RedisNonceTracker(redis.Redis.from_url(...))`). A custom
    store implements `check_and_mark` (and
    `check_and_mark_sync` for the synchronous verifier).
  - Treat `RevocationUnavailable` from `RevocationRegistry.is_revoked` as a
    refusal.
  - `verify_intent_freshness` needs an escrow receipt at tiers 3 and 4: pass
    `escrow_public_key=`. The liveness-conformance functions need
    `prober_public_key=` and `holder=`.
  - A DID document that publishes an ML-DSA-44 key with the earlier code should
    publish it again with `0x1210` (a Multikey starting `z4sd`).
- TypeScript SDK 4.1.0: the same verification changes
  (the no-key refusal, status on by default, trusted roots for chains, strict
  times). The full status check is exported as `verifyCredentialStatus`, with
  `STATUS_RESULT_*` for its answers.
- Go: `signer.VerifyWith(cred, signer.WithTrustedRoots("yourcompany.com"))` is
  the one-call verifier. `VerifyIntentFreshness` now takes the escrow's public
  key, the verifier's time and the clock skew. Status checking runs with
  `WithStatusFetcher` or `CheckCredentialStatus`, and did:web keys come from
  `WithPublicKey` or `WithKeyResolver`.
- Rust core, C ABI, WASM and UniFFI: `verify` refuses a credential that carries
  a delegation chain, because it names no trusted roots; use `verify_with_roots`.
  `verify_with_keys` takes the ML-DSA-44 key for a proof set or the earlier
  composite proof. A verifier built on the core calls `check_credential_status`
  for a credential that carries `credentialStatus`.
- Conformance clients answer the worker's `nonce_replay` challenge as
  `{ "accepted": [...] }`.
- Git: re-run `vouch git init` once, so new commits carry the full did:key
  trailer. Older `did:vouch:` trailers are reported as legacy; the new trailer
  binds to the signing key itself.
- The sidecar image is `ghcr.io/vouch-protocol/sidecar:0.2.0`.
- `AzureKeyVaultProvider` and `RotatingKeyProvider(backend="azure-kv")` raise
  `KMSError`, because Azure Key Vault has no Ed25519 keys.
- `AWSKMSProvider` takes its region from the key ARN, `AWS_REGION` or the AWS
  config file, instead of defaulting to us-east-1.
- Recovery shares from before the `vouch-recovery-2:` format need the DID:
  `recover_identity(shares, did=...)`.
- `--key` follows symlinks, so a key file mounted from a Kubernetes Secret
  works. The file it points to must still be a regular file of at most 1 MiB.
- The Python sidecar gives a client 5 seconds to send its headers and 15
  seconds for the whole request, and serves at most 64 connections at once;
  more get 503.
- The TypeScript package (it was 3.0.0):
  - Keystore files: `EncryptedFileKeyStore` writes the same identity files as
    the Python CLI, and 3.0.0 cannot read them. Files from 3.0.0 still load,
    and `migrate(did)` converts one once. The TypeScript sidecar refuses them
    and says to run `migrate`.
  - Saving: `save` never writes over a saved file. A different identity under
    an existing name throws `IdentityExistsError`, and saving the same one
    again does nothing. `Agent.create` with persistence loads the identity
    already saved for its DID, and asks a custom store's `list()` first.
  - Key files: `--key` is resolved by the operating system's realpath, with a
    trailing slash dropped. base64url values take no padding or only the
    padding their length needs, and `load` hands on `"d"` without padding.
  - Errors carry Python's texts: `IdentityNotFoundError`, `IdentityLockedError`,
    `WrongPasswordError` (also for a password given for an identity that is not
    locked) and `IdentityDamagedError`. `MemoryKeyStore.load` throws
    `IdentityNotFoundError`.
  - Store methods: `identities()`, `getPublicKey()`, `isLocked()`,
    `ensurePostQuantumKey()` and `migrate()` are new, and `filename()` is
    public. `StoredIdentity` gains `additionalKeys` and `otherKeys`. `delete`
    removes a damaged file under the name, refuses a folder or a readable file
    that names another DID, and keeps a file it cannot read.
  - Sidecar requests: it signs intents only, so `/sign` and
    `createSidecarServer` no longer take `credential`, `validFrom` or
    `created`. It adds `/sign/hybrid`, `/did`, `/pubkey` and
    `/.well-known/did.json`. The validity comes from `validSeconds`: 300
    seconds when it is left out, and at most `--max-validity` (3600 seconds by
    default). It needs `Content-Type: application/json` (only spaces and tabs
    are trimmed from it) and answers errors as text. It refuses a body shorter
    than its Content-Length and HTTP versions other than 1.0 and 1.1, answers
    HEAD with the headers only, and refuses an allow-list whose issuer is not a
    string.
  - Sidecar start: it takes `VOUCH_ED25519_SEED` in hex only, and needs a saved
    identity or a key, in place of making a temporary one. It listens on
    127.0.0.1, and there it answers only requests whose Host names a local
    host; to listen on another address, pass `--host` and set
    `VOUCH_SIDECAR_TOKEN`. `/health` reports mode `"standard"`, and an unknown
    flag exits with code 2.
  - Recovery: `splitIdentity` writes `vouch-recovery-2:` shares.
    `recoverIdentity` takes 3.0.0 shares only with `opts.did`, and gives the
    did:key for new shares made without a DID. `combineShares` refuses a share
    at index 0.
  - JCS: whole-number doubles at or above 2^53 are written with ECMAScript's
    shortest digits (`1.8017545327810408e16` is `18017545327810410`), which
    changes the signed bytes of credentials holding such numbers. Bigints are
    accepted. `canonicalize` throws `RangeError` for text with a lone surrogate
    and for a bigint too large for a double, so `verifyProof` and the other
    proof verifiers throw it for such a credential instead of verifying it
    (`Verifier.verify` reports it as not valid).

## [3.0.0] - 2026-11-10

This release makes verification stricter by default across the SDKs. Each item
under Changed lists what to do when upgrading.

### Changed

- Delegation chains are verified end to end. Each link carries the signed grant
  it came from (`parentCredential`), and `vouch.verify` checks every grant's
  signature, that each grant names the next delegate, that every grant is
  current, and that no step is broader than the one before it on action,
  target, resource, time, rate, or policy. `Signer.sign(parent_credential=...)`
  issues a child only for the delegate the grant names and only within the
  grant. Upgrading: issue grants with the delegatee's DID
  (`vouch.delegate(..., to=did)`), keep each child's action and target inside
  the grant's set, re-issue delegated credentials with this release, and pass
  `trusted_roots=` or `key_resolver=` to resolve grantors that are not
  `did:key`. The TypeScript SDK, the Go sidecar, and the Rust core apply the
  same rules, pinned by the shared vector `test-vectors/delegation-chain`.
- Numeric policy limits narrow by name: a `max*` limit can only be lowered and a
  `min*` limit can only be raised by a sub-delegation, and other numeric limits
  are carried unchanged. `policy.maxSpend` caps the `amount` of every action
  under the grant. A dimension a link leaves out is inherited from its parent,
  so a later link is held to it. All SDKs apply these rules identically.
- `verify_agent_call` verifies the SessionVoucher's proof, validity window, and
  subject before it uses the voucher's trust value, and evaluates the
  credential and the voucher at the same `at_time`. Upgrading: pass the issuing
  validator's key as `voucher_public_key=`. When no `trust_threshold` is given,
  the threshold follows the consequence tier: 0.5 routine, 0.75 sensitive, 0.9
  critical. The vouch-mcp `check_trust` tool applies the same voucher checks.
- Heartbeat requests are signed by the agent and carry the leaf hashes of the
  actions they commit to. The validator checks the signature, the request
  time, and the action Merkle root before it renews a SessionVoucher, and a
  session that misses more than the configured number of intervals lapses
  until it is reset. Upgrading: create sessions with
  `HeartbeatSession(subject_did=..., signer=...)`, and give the validator a
  `key_resolver=` for subjects that are not `did:key`.
- Merkle trees promote an unpaired node to the next level unchanged, following
  the RFC 6962 tree shape, so a list of leaves and the same list with its last
  leaf repeated have different roots.
- Capability links carry a validity window, and a child link is kept inside its
  parent's. `verify_capability` checks that each link was issued by the
  delegatee its parent names, that its attenuation stays within its parent's,
  and that it is current, and it accepts a `revoked=` oracle for link ids and
  DIDs.
- The reference validator server accepts revocation only from an authorized
  caller: configure `revoke_token` (sent as a bearer token) or a
  `revoke_authorizer`. With neither, revocation over HTTP is off.

### Added

- `vouch.verify` verifies post-quantum credentials. Pass the issuer's ML-DSA-44
  key as `mldsa44_public_key=`, or publish it in the issuer's DID document, and
  both the Ed25519 and the ML-DSA-44 proof must verify. Without an ML-DSA-44
  key, verification raises `MissingMLDSA44KeyError` with a clear message. The
  TypeScript `Verifier.verify` accepts `mldsa44PublicKey` the same way.
- SessionVouchers issued by a validator quorum carry the authority epoch of the
  heartbeat they renew.
- `vouch.verifier.verify_delegation_chain`, `vouch.vc.sign_session_voucher`,
  `vouch.trust_entropy.verify_session_voucher`, and
  `vouch.merkle.root_from_leaf_hashes`.
- `examples/ccg_demo/`: three offline demos of delegation that only narrows,
  trust that decays until renewed, and heartbeat renewal.

## [2.2.1] - 2026-09-08

### Fixed

- `vouch.mcp` works against both lines of the MCP Python SDK. It imported only
  `FastMCP`, which mcp 2.x renamed to `MCPServer`, so a fresh
  `pip install 'vouch-protocol[mcp]'` that resolved to mcp 2.x could not import
  it at all. The base class is now chosen from whichever SDK is installed, and
  `vouch.mcp.MCPServer` is exported alongside `vouch.mcp.FastMCP` as the name
  the newer SDK uses. Both refer to the same protected server.
- `@vouch-protocol-official/mcp` exposes `package.json` through its exports map,
  so tooling that reads the package version at runtime no longer fails with
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Published as npm 2.2.1.

## [2.2.0] - 2026-09-08

### BREAKING

- Vouch Shield's capability-level rules are removed. `check_permission`,
  `Capabilities`, `PermissionManager`, `TOOL_REQUIREMENTS`, and the
  `vouch/shield/permissions.py` module are gone, replaced by rules that match
  an action, a target, and a resource. Rules files must be rewritten in the new
  format; see `docs/design/shield-v2-and-protected-mcp.md` for the schema and a
  worked example.

### Added

- `@vouch-protocol-official/mcp`, the TypeScript counterpart of
  `vouch.mcp.FastMCP`. `McpServer` is a drop-in replacement for the MCP SDK's
  own, in which every registered tool is protected by default: a call must
  arrive with a Vouch Credential that verifies, comes from a trusted issuer,
  authorises that exact call, and passes Shield, before the tool body runs. A
  tool opts out with `unprotected: true`, and a server missing `VOUCH_RULES` or
  `VOUCH_TRUSTED_ISSUERS` refuses to start. `examples/mcp_server_ts/` is a
  working filesystem server built on it.
- Vouch Shield rules in the TypeScript SDK: `RuleSet`, `loadRules`,
  `parseRules`, and the normalisation and glob primitives, with reason strings
  identical to the Python reference.
- `test-vectors/shield/`, 77 shared decision vectors that both the Python and
  TypeScript implementations run, covering glob depth, normalisation,
  traversal, unusable resources, exact matching, and every load failure.

- `vouch.mcp.FastMCP`, a drop-in replacement for the MCP SDK's `FastMCP` in
  which every registered tool is protected by default. Changing one import makes
  a server refuse to run any tool unless the call arrives with a Vouch
  Credential that verifies, comes from a trusted issuer, authorises that exact
  call, and passes Shield. A tool opts out with `@mcp.tool(unprotected=True)`,
  which warns at registration and on every call. By default a credential
  authorises one call with one set of arguments; `@mcp.tool(resource=...)`
  loosens that to a chosen value when a coarser policy unit such as a path or a
  table name is wanted. A server missing `VOUCH_RULES` or
  `VOUCH_TRUSTED_ISSUERS` refuses to start rather than starting unprotected.
  `vouch.mcp.protect(server)` applies the same checks to a low-level `Server`.
- `docs/Vouch-MCP-Demo-Guide.md`, a four-scene walkthrough whose commands are
  the ones that actually run, and `docs/design/shield-v2-and-protected-mcp.md`,
  the rule schema with the glob and normalisation rules written out.
- `examples/mcp_server/`, a Vouch-protected MCP server over the filesystem, and
  `examples/mcp_server_sqlite/`, the same one-line integration where the
  resource is a table name rather than a path.

### Changed

- The AAT interop adapter maps a leaf's path constraints onto Shield resource
  globs, so Shield refuses an out-of-scope path itself rather than leaving every
  argument decision to the token's own evaluator. The two glob languages differ,
  so patterns are translated rather than copied, and a test asserts the derived
  Shield rule is never wider than the constraint it came from. Constraint forms
  Shield cannot express fall back to the evaluator, and both must allow.
- The `vouch-mcp` server consults Shield before it signs. An intent your rules
  forbid never becomes a credential; the caller gets a structured refusal
  instead, so a denied action is distinguishable from a signing error. Its
  `check_action` tool now takes an action, a target, a resource, and a DID, and
  reports the reason behind its decision. Rules come from `VOUCH_RULES`.
- Vouch Shield rules now match `action`, `target`, and `resource`, the same
  three fields a credential binds in `credentialSubject.intent`, so the policy
  asks the question the evidence answers. `Shield.check(did, action, target,
  resource)` returns a decision carrying a stable reason string you can log and
  alert on. Rules load from YAML or JSON. In a resource pattern, `*` matches
  exactly one path segment and `**` matches any number, and resources are
  normalised before matching, so a path that climbs above its root is refused
  rather than resolved. Anything that does not match a rule is denied, and so
  is a missing or malformed rules file.

### Removed

- The AAT interop adapter's dependence on the removed capability model. It now
  derives Shield rules directly, so nothing in it refers to capability levels.

### Fixed

- `Shield.intercept` called a `Verifier.check_vouch` method that does not exist,
  so signature-checked interception always raised. It now calls
  `check_vouch_credential`.
- `vouch.threshold` raised `AttributeError` instead of `ThresholdError` when the
  native library was present but too old to export a symbol it binds, which
  aborted test collection rather than skipping cleanly. A stale library is now
  detected, reported by name, and skipped in favour of a usable one.
- The trust registry no longer assumes a preset event loop, so it works once
  anything in the process has used `asyncio.run()`, and it leaves the loop as it
  found it.
- The Shield demo signed intents missing `target` and `resource`, so it raised on
  its first credential. It now runs end to end.
- The TypeScript SDK's `Verifier.checkVouchCredential` now resolves a `did:key`
  issuer offline, as the Python reference and this SDK's own `verify()` already
  did. It previously accepted only issuers pinned as trusted roots, so a
  self-certifying `did:key` credential was rejected as an unknown issuer.

## [2.1.0] - 2026-08-02

### Added

- Authority Freshness treats a change in authority state as a first-class input
  to trust freshness, alongside elapsed time and the consequence of the action.
  An authority publishes a signed `AuthorityState` credential carrying a
  monotonic `authorityEpoch` and a status. SessionVouchers and heartbeat
  requests record the epoch they were minted under, and for an action that calls
  for state freshness a verifier refuses a voucher minted under an older epoch,
  even when its time-decay trust still passes. The epoch comparison is local and
  needs no network call at action time; the top consequence tier stops trusting
  cached state and requires a live M-of-N co-sign read at the moment of the
  action. Available in the Rust core and the Python, TypeScript, Go, and
  WebAssembly bindings, signed with `eddsa-jcs-2022` and pinned by a shared
  interop vector. The design came out of a public discussion with Sudip
  Chatterjee ([@aiconsulting4future](https://github.com/aiconsulting4future)),
  who argued that freshness has to account for both elapsed time and authority
  state change, and who supplied the treasury and trading scenario where a
  credential stays cryptographically valid while no longer representing current
  authority.
- Reasoned Action Proofs are now in the Rust core (`core/vouch-core/src/reasoning.rs`):
  justification build, the canonical JCS justification digest, reasoned-action
  sign and verify, and escrow receipt build and verify. The core matches the
  Python reference (`vouch/reasoning.py`) byte for byte, including the stable
  reason strings, and is mirrored to the WASM build and the Go sidecar.
- Event-triggered intent recheck (the secondary seal). A heartbeat proves an
  agent is still running; it does not prove the agent's intent is current at the
  moment of a sensitive action. Someone who knows the pulse interval could line
  up a sensitive action to land in the gap between two heartbeats, riding on an
  intent sealed earlier in the interval. A sensitive action now reseals its
  stated intent at execution time: for a sensitive consequence tier a verifier
  requires a seal made after the last heartbeat boundary and within a
  configurable max age, and rejects a stale seal with a stable reason string
  (`intent_seal_stale:...`). Routine actions are unaffected. This composes with
  the existing justification and escrow primitives and adds no new cryptography.
  Shipped in the Rust core, the Python SDK (`vouch.intent_recheck`), the WASM
  build, and the Go sidecar, with shared cross-language interop vectors under
  `test-vectors/intent-recheck/`. The idea came from a public discussion
  contribution by Sriram Iyer, who described how a sophisticated actor could time
  malicious behavior to land between two heartbeats and proposed re-locking the
  current intent at execution time.

### Changed

- Data Integrity proofs use the W3C hashing algorithm for their signing input:
  the SHA-256 digest of the JCS-canonicalized proof configuration joined with
  the SHA-256 digest of the JCS-canonicalized document, proof configuration
  first. Proofs issued this way verify under conformant `eddsa-jcs-2022` and
  `mldsa44-jcs-2024` implementations. Verification also accepts the earlier
  signing input, so credentials issued before this change keep verifying.
- The post-quantum profile is a Data Integrity proof set. A post-quantum
  credential's `proof` is an array of two independent proofs, one
  `eddsa-jcs-2022` and one `mldsa44-jcs-2024`, each computed over the same
  document with only its own proof configuration. Each proof verifies on its
  own, so a verifier that understands one cryptosuite can still check that
  proof, and both must verify for the credential to be accepted.
- The ML-DSA cryptosuite identifier is `mldsa44-jcs-2024`, matching the W3C
  Quantum-Resistant Cryptosuites identifier. The earlier `mldsa44-jcs-2026`
  identifier is accepted on verification.
- ML-DSA proof values use base64url-nopad Multibase (`u`), the encoding the
  Quantum-Resistant Cryptosuites specification defines. The classical
  `eddsa-jcs-2022` proof value stays base58btc (`z`).
- The MCP server's `verify` tool resolves the issuer's key from the
  credential's DID (`did:key` offline, `did:web` over the network) and confirms
  the signature before returning a verdict. Callers that already hold the
  issuer key can pass it directly for fully offline verification.

### Deprecated

- The composite cryptosuite `hybrid-eddsa-mldsa44-jcs-2026`, whose single
  `proofValue` concatenated the two signatures, is retired. It is accepted on
  verification and is never emitted, so credentials issued before this change
  keep verifying.

## [2.0.0] - 2026-07-05

### Changed (BREAKING)

- Renamed the credential API to `sign` / `verify` across every SDK and the Rust core. `Signer.sign_credential` is now `Signer.sign`, `Verifier.verify_credential` is now `Verifier.verify`, and `sign_credential_hybrid` is now `sign_hybrid`. The same rename applies in the TypeScript, Swift, JVM, .NET, C++, and Go SDKs, and in the C ABI (`vouch_sign_credential` becomes `vouch_sign`, `vouch_verify_credential` becomes `vouch_verify`).

### Removed (BREAKING)

- Removed the legacy v0.x JWS credential path (`Signer.sign()` returning a JWS token, and the JWS `Verifier.verify()` / `check_vouch()`). Credentials are W3C Verifiable Credentials with `eddsa-jcs-2022` Data Integrity proofs.

### Added

- `vouch-mcp`: a Model Context Protocol server that lets any MCP client issue and verify Vouch Credentials (`sign`, `verify`, `create_session`, `check_revocation`, `get_identity`), over stdio or Streamable HTTP, with an optional post-quantum profile.

#### Robotics: living trust, revocation, and accountable safety record

The Python reference adds three robotics capabilities on the same
`eddsa-jcs-2022` credentials:

- `vouch.robotics.liveness`: a robot heartbeat carrying a per-interval motion
  digest (peak force, speed, speed near humans, zone breaches) with trust that
  decays unless a fresh, in-envelope heartbeat keeps arriving.
- `vouch.robotics.revocation`: surgical per-credential revocation via
  BitstringStatusList plus whole-DID kill via the existing registry.
- `vouch.robotics.safety_record`: a tamper-evident incident and near-miss ledger
  summarized into a portable, signed safety-record credential.
- `vouch.robotics.perception`: signed, hash-linked provenance for captured sensor
  frames (camera, lidar, audio, and more), so a robot can prove what its sensors
  saw and a substituted frame is detectable.
- `vouch.robotics.lease`: a short-lived, scope-bounded delegation lease a
  disconnected robot verifies and acts on offline, nesting across vendors.
- `vouch.robotics.physical_quorum`: a cryptographic two-person rule requiring M of
  N attested approvers before a high-consequence physical action is authorized.
- `vouch.robotics.lifecycle`: ownership transfer (chain of custody), key rotation
  (key history), and a signed decommission credential for a robot's whole life.
- `vouch.robotics.conformance`: machine-checkable profiles mapping robot credentials
  to ISO 10218/15066, the EU Machinery Regulation, the EU AI Act, and UL 3300, a
  deterministic conformance checker, and a signed conformance attestation.
- `vouch.robotics.pq`: hybrid post-quantum signing for robot credentials
  (hybrid-eddsa-mldsa44-jcs-2026), backward-compatible dual verification, and a
  re-signing migration path for a robot's decade-long service life.
- `vouch.robotics.embodiment`: cross-embodiment identity continuity, an embodiment
  credential binding an agent to a body and its hardware root, a continuity chain
  proving one accountable agent persisted across bodies, and a fork check.
- `vouch.robotics.custody`: a physical custody handoff chain across human and robot
  actors, a holder-at-time lookup, and condition localization of a state change to
  the responsible hop.
- `vouch.robotics.access`: bounded, revocable robot access to physical
  infrastructure, an operator-signed grant naming a resource, its operations, an
  optional zone, and a time window, paired with a robot-signed request the resource
  authorizes offline, plus shrink-only attenuation of a sub-grant.
- `vouch.robotics.fusion`: fused-sensor provenance, a signed attestation binding a
  robot's fused world model to the ordered set of input frame hashes and the fusion
  method that produced it, with an input digest that makes the input set
  tamper-evident and a check of each input against the robot's perception log.
- `vouch.robotics.wear`: wear and degradation attestation, a robot-signed wear level
  bound to its identity and hash-linked over time, with a deterministic rule that
  narrows its physical capability scope as it degrades, so the derated scope stays a
  valid attenuation of the original.
- `vouch.robotics.consent`: bystander-consent evidence, a robot binds the basis for a
  capture to the capture hash and its identity, holding only hashes, and a bystander
  signs a consent token bound to one capture and robot so it cannot be replayed.

Implemented in Python, TypeScript, Go, and the Rust core (flowing to the Swift,
Kotlin/JVM, .NET, C/C++, and WebAssembly wrappers), byte-identical and pinned by
the robotics interop vector.

#### Robotics: control, operating domain, swarm, and human handover

The Python reference adds four forward-looking robotics capabilities, each with an
interactive website demo and defensive disclosures:

- `vouch.robotics.teleop`: accountable teleoperation handoff, a signed chain of
  control-authority transfers between an autonomous policy and human teleoperators,
  with a controller-at-time lookup and a control-continuity check.
- `vouch.robotics.odd`: operating-domain conformance, an operator-certified operating
  domain and a robot-signed attestation that it stayed inside it, with a deterministic
  in-domain check.
- `vouch.robotics.swarm`: multi-robot swarm accountability, verifiable swarm membership
  and attribution of a collective action to its admitted members.
- `vouch.robotics.handover`: safe robot-to-human handover, a signed handover with the
  force and speed envelope at the release and a recipient acknowledgement bound to it.

Disclosed as PAD-095 through PAD-102. Cross-language ports follow.

## [1.6.3] - 2026-06-15

### Added

#### Claude Code integration for per-region attribution (PAD-061)

The editor wiring and demo for `vouch attribute`: a PostToolUse hook
(`vouch/integrations/claude-code/`) that records the AI assistant's Edit, Write,
and MultiEdit operations automatically, plus the `who_wrote_this` runnable
example. The attribution engine itself shipped earlier; this release adds the
Claude Code integration and the example on top of it.

## Notes recorded after 1.6.3 (shipped in the 2.x releases)

### Added

#### Robotics primitives across every language SDK (PAD-064 through PAD-070)

Six capabilities for robots and embodied agents, implemented once in the Rust
core (`core/vouch-core`, module `robotics`) and exposed through the UniFFI and
WebAssembly wrappers (Swift, Kotlin/JVM, .NET, C/C++, and the browser), plus
byte-identical reference implementations in Python (`vouch.robotics`), TypeScript
(`packages/sdk-ts/src/robotics`), and Go (`go-sidecar/robotics`):

- **Hardware-rooted identity**: a `RobotIdentityCredential` binding the robot key
  to a TPM or secure element, so the identity cannot be cloned to other hardware.
- **Model and config provenance**: a re-signable attestation of the model, weights
  hash, safety policy, and config hash, surviving over-the-air updates.
- **Physical capability scope**: force, speed, near-humans, zone, and shift-window
  limits, checked before each actuation, with narrow-only delegation.
- **Robot-to-robot handshake**: a three-message bounded-trust session gated by a
  `did:web` domain trust policy.
- **Black box and kill switch**: an AES-256-GCM encrypted, hash-linked, tamper-evident
  log, plus a verifiable emergency stop constrained to an attested authority.
- **Scannable passport**: a `vouch-passport:` URI for offline QR or NFC verification.

A shared interop vector (`test-vectors/robotics/vector.json`) pins the hardware-root
binding and the config hash, so a robotics credential signed in any language
verifies in every other.

#### Root-anchored hardware-rooted robot identity (PAD-103)

The robotics layer binds the hardware-rooted robot identity to the Root of Trust for
Machine Identity, so a verifier pinning one root confirms in a single offline check both
that a robot comes from a recognized manufacturer and that its identity key is
hardware-rooted:

- **`build_robot_identity`**: a manufacturer recognized by the pinned root to issue robot
  identities issues an authority identity whose subject references the robot's
  hardware-rooted key.
- **`verify_robot_identity_chain`**: anchors the manufacturer's recognition to the pinned
  root, verifies the robot's hardware attestation, and confirms the key the manufacturer
  vouched for is the exact key the hardware attested, with the same anchor-once model and
  reason-code style as the recognized-issuer authority layer.

Implemented in Python (`vouch.robotics.root_identity`), TypeScript, Go, and the Rust
core, with the root-anchored robot identity added to the Root of Trust interop vector
(`test-vectors/root-of-trust/vector.json`).

#### Halos safety-evidence recorder (NVIDIA Halos integration, PAD-105)

An evidence layer for a robot running an NVIDIA Halos-certified stack. Halos certifies
that the stack is safe and secure by design; this records what a specific robot actually
did and binds it to the robot's identity:

- **`SafetyEventRecorder`**: captures the Halos safety-event stream (the Outside-In
  Safety Blueprint components SIPP, SAIM, SEI, SDM, plus emergency stops and operator
  actions) into the tamper-evident, encrypted black-box.
- **`build_safety_evidence` / `verify_safety_evidence`**: the robot signs a
  `HalosSafetyEvidenceCredential` that seals the black-box head and entry count and binds
  them to its identity and to the Halos stack elements it ran on (IGX system-on-module,
  Halos Core, Blueprint applications). A verifier confirms, without the black-box key,
  that the record is unaltered, untruncated, attributable to that robot, and tied to the
  certified configuration, while the payloads stay confidential.

Implemented in the Python reference (`vouch.robotics.halos`) and the Rust core, exposed
through the curated robotics C ABI.

#### State Verifiability runtime (Specification §11, §15)

First-class implementation of the State Verifiability layer the spec
previously described as informative. Six new Python modules animate the
SessionVoucher VC format with a concrete renewal protocol:

- **`vouch.trust_entropy`** — verifier-side decay computation per §11.5.
 `compute_trust_at`, `evaluate_trust`, `check_trust_threshold`,
 `half_life_seconds`, `time_until_threshold`. Closes the previous gap
 where `decay_lambda` was round-tripped through credentials but never
 consumed by any verifier.
- **`vouch.behavioral_attestation`** — per-interval signal collector
 producing the §11.3 `behavioralDigest` (api calls, tokens consumed,
 resources accessed, intent drift). Thread-safe `BehavioralCollector`
 with three reference drift scorers (mean, max, EWMA).
- **`vouch.canary`** — commit/reveal chain per §11.3 / §11.7 giving the
 Heartbeat Protocol a dead-man's-switch property. `CanaryChain` on the
 agent side, `CanaryVerifier` on the validator side, both stateful and
 thread-safe.
- **`vouch.merkle`** — binary Merkle tree primitives with RFC 6962 domain
 separation. `MerkleTree`, `InclusionProof` (O(log n) selective
 disclosure), `compute_action_merkle_root` for the §11.3
 `actionMerkleRoot` field. Used by Heartbeat and adjacent to PAD-017
 Reasoning Trees and PAD-042 transparency-log anchoring.
- **`vouch.heartbeat`** — orchestration per §11.3. `HeartbeatRequest`
 wire format, `HeartbeatSession` (composes canary chain + behavioral
 collector + action tracker), `HeartbeatScheduler` (asyncio periodic
 firing with caller-supplied submit callback), `HeartbeatValidator`
 (single-validator implementation that issues SessionVouchers and walks
 per-session canary state and interval-index monotonicity).
- **`vouch.quorum`** — M-of-N federation per §11.6. `QuorumValidator`
 wraps a HeartbeatValidator with a role tag and optional weight;
 `HeartbeatQuorum` coordinates N validators and aggregates trust
 parameters across approvers (default: min `initial_trust`, max
 `decay_lambda`, min validity window, intersection of scopes).

#### BitstringStatusList

Reference implementation of VC-BITSTRING-STATUS-LIST for
credential-level revocation and suspension status (Specification §11.2)
across Python, TypeScript, and Go SDKs:
 - `StatusList` class (in-memory bitstring with gzip + base64url multibase encoding per W3C §4.2, 131,072-bit minimum, deterministic gzip headers across languages).
 - `build_status_list_credential` / `buildStatusListCredential` / `BuildStatusListCredential` issuers for `BitstringStatusListCredential` VCs.
 - `build_status_list_entry` / `buildStatusListEntry` / `BuildStatusListEntry` builders for the `credentialStatus` reference attached to a Vouch Credential.
 - `verify_status` / `verifyStatus` / `VerifyStatus` for verifier-side bit lookup with structural validation.
 - `build_vouch_credential` (and TS / Go equivalents) accept an optional `credential_status` / `credentialStatus` / `CredentialStatus` parameter to attach a status entry at issuance.
 - `StatusList.to_state_dict` / `from_state_dict` (and TS / Go equivalents) for persistence between issuer restarts, including the allocation cursor that is not recoverable from the encoded bitstring alone.
 - `FilesystemStatusListStore` (Python) reference filesystem-backed store with atomic writes.
- **HTTP fetcher for verifier-side status list retrieval** (`vouch.status_list_fetcher.StatusListFetcher`): in-memory TTL cache, conditional GETs via `ETag` / `If-Modified-Since`, configurable response-size limit, `force_refresh` for verification-failure handling. Uses the existing `httpx` dependency.
- **Cross-language test vector** at `test-vectors/bitstring-status-list/vector.json` with a deterministic generator (`generate.py`). Python and TypeScript implementations produce byte-identical encoded output for the same revoked indices; Go's `compress/flate` produces a valid DEFLATE stream that decodes equivalently (-required equivalence).

### Tests
- 48 Python tests, 32 TypeScript tests, and 39 Go tests covering construction validation, bit operations, encoding round-trip, structural validation, end-to-end revocation flow, state dict persistence, filesystem store atomicity, HTTP fetcher caching and conditional GETs, package exports, and cross-language interop.

## [1.6.0] - 2026-04-29

### Added

standards-aligned alignment with backward-compatible coexistence of the legacy v0.x JWS path.

- **Verifiable Credentials issuance** (`Signer.sign`): produces a VC Data Model 2.0 credential carrying the agent's intent (`action`, `target`, required `resource`), reputation, and optional delegation chain.
- **Data Integrity proofs** with the `eddsa-jcs-2022` cryptosuite (`Verifier.verify`): proof attaches as a sibling object on the credential, no Base64-wrapping of the payload.
- **JCS canonicalization** (`vouch.jcs`): RFC 8785 implementation. Cross-implementation interop verified against shared test vectors at `test-vectors/jcs/vectors.json`.
- **Multikey verification methods** (`vouch.multikey`): multibase + multicodec encoding for Ed25519 (`0xed01`) and ML-DSA-44 (`0x1207`). Algorithm-agnostic key resolution via `DIDDocument.get_ed25519_public_key()` (auto-falls-back to legacy JWK).
- **Hybrid post-quantum profile** (`Signer.sign_hybrid`): optional `hybrid-eddsa-mldsa44-jcs-2026` cryptosuite. Both Ed25519 and ML-DSA-44 sign the same JCS canonical bytes for graceful verifier downgrade. Aligns with NIST CNSA 2.0 / NSM-10 migration timelines. Requires `pip install vouch-protocol[pq]` for the optional `pqcrypto` dependency.
- **VC envelope helpers** (`vouch.vc`): `build_vouch_credential`, `build_session_voucher`.
- **Async verifier credential path** (`AsyncVerifier.verify`, `AsyncVerifier.check_vouch_credential`): mirrors the sync path with async DID resolution.
- **Three-language interop** with TypeScript (`typescript/`) and Go (`go-sidecar/`) producing byte-identical canonical form.
- **Three new defensive disclosures** (PAD-039, PAD-040, PAD-041) plus 16 amendments to existing PADs documenting Data Integrity embodiments and JCS-determinism properties.

### Changed
- `Signer` constructor now derives raw Ed25519 bytes from the JWK seed for the modern Data Integrity path. Existing callers using `Signer.sign()` are unaffected.
- `did_web.DIDDocument` adds `get_public_key_multibase()` and `get_ed25519_public_key()` helpers.

### Deprecated
- Legacy v0.x JWS paths (`Signer.sign`, `Verifier.verify`, `Verifier.check_vouch`) remain operational during the deprecation window. New code should prefer the credential methods.

## [1.5.0] - 2026-03-03

### Added
- C2PA Certificate Authority infrastructure
- Multi-layer sonic watermark embedding with Hamming(7,4) error correction
- Psychoacoustic masking for frequency-adaptive watermark amplitude
- Audio bridge routes for real-time watermarking service
- Prior art disclosures PAD-028 (cross-modal identity provenance) and PAD-029 (Eldear scam protection)

### Changed
- Bridge server now includes audio watermarking endpoints
- WASM core upgraded from single-layer to multi-layer spread-spectrum embedding
- Setuptools config excludes `vouch.pro` from published packages

### Fixed

- The TypeScript SDK's `Verifier.checkVouchCredential` now resolves a `did:key`
  issuer offline, as the Python reference and this SDK's own `verify()` already
  did. It previously accepted only issuers pinned as trusted roots, so a
  self-certifying `did:key` credential was rejected as an unknown issuer.
- Legacy single-layer fallback preserved for backwards compatibility in watermark detection

## [1.4.0] - 2026-01-05

### Added
- **Vouch Git Workflow** - One-command SSH signing for git commits
 - `vouch git init` - Configure SSH signing, install commit hooks, inject badge
 - `vouch git status` - Show current Vouch git configuration
- Commit trailer hook with Vouch-DID for supply chain security
- CI workflow for verifying Vouch signatures on PRs
- README badge injection ("Protected by Vouch")
- Chain of Custody (delegation chains) for multi-agent systems

### Changed
- Updated README with hero image and viral Quick Start
- Formatted entire codebase with ruff

### Fixed
- Resolved jwcrypto deprecation warnings
- Python 3.9 compatibility for type hints

## [1.3.1] - 2025-12-31

### Added
- `reputation_score` parameter to `Signer.sign()` 
- Reputation field in `Passport` dataclass
- Prior art disclosure system (PAD-001, PAD-002, PAD-003)

### Changed
- Updated documentation with visual diagrams

## [1.3.0] - 2025-12-28

### Added
- Apache 2.0 as default license
- Comprehensive README with use cases

### Changed
- Major README overhaul

## [1.2.0] - 2025-12-15

### Added
- Key revocation registry
- Reputation engine with event tracking
- Cloud KMS providers (AWS, GCP, Azure)
- TypeScript SDK (separate package)
- Redis-backed stores for all components
- Kafka integration for reputation events

### Changed
- License structure redesign

## [1.1.3] - 2025-12-10

### Added
- Comprehensive test suite (76 tests)
- AsyncVerifier for concurrent verification
- Caching layer (Memory, Redis, Tiered)
- Rate limiting with Redis support
- Nonce tracking for replay protection

## [1.1.0] - 2025-12-01

### Added
- Audio signing for real-time voice
- Key rotation with RotatingKeyProvider
- Agent registry for key discovery
- Metrics collection with Prometheus format

### Changed
- Improved verifier performance

## [1.0.0] - 2025-11-15

### Added
- Initial release
- Signer with Ed25519 keys
- Verifier with DID resolution
- JWS token format
- Basic documentation

[Unreleased]: https://github.com/vouch-protocol/vouch/compare/v1.5.0...HEAD
[1.5.0]: https://github.com/vouch-protocol/vouch/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/vouch-protocol/vouch/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/vouch-protocol/vouch/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/vouch-protocol/vouch/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/vouch-protocol/vouch/compare/v1.1.3...v1.2.0
[1.1.3]: https://github.com/vouch-protocol/vouch/compare/v1.1.0...v1.1.3
[1.1.0]: https://github.com/vouch-protocol/vouch/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/vouch-protocol/vouch/releases/tag/v1.0.0
