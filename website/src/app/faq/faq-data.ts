/**
 * Vouch Protocol FAQ content
 *
 * Single-page FAQ organized by audience. Each section has audience tag,
 * title, and an array of Q&A entries. Answers may include inline links
 * [text](url) which the renderer parses.
 *
 * Goal: document what is *actually shipped* in the repo so the editor
 * (or any reader) can use this to recollect / onboard after time away.
 *
 * Every claim here is cross-checked against:
 *  vouch-protocol/CHANGELOG.md (current: v4.0.0)
 *  vouch-protocol/vouch/ (Python SDK)
 *  vouch-protocol/packages/sdk-ts/ (TypeScript SDK)
 *  vouch-protocol/go-sidecar/ (Go sidecar)
 *  vouch-protocol/docs/specs/ (local-only spec drafts)
 */

export interface FAQItem {
  q: string;
  a: string;
  /** Optional cross-link to a Help/Guides anchor for deeper reading. */
  helpLinks?: { label: string; href: string }[];
  /** Optional metadata footnote: spec section, PAD reference, shipped-in version. */
  meta?: string;
}

export interface FAQSection {
  /** Section slug (URL anchor) */
  id: string;
  /** Mono uppercase audience tag, e.g., "For Developers" */
  audience: string;
  /** Serif section title, e.g., "Getting Vouch into your codebase" */
  title: string;
  /** Top-level agent domain for the page toggle. Defaults to 'agents' (software agents). */
  domain?: 'agents' | 'robotics';
  items: FAQItem[];
}

export const FAQ_SECTIONS: FAQSection[] = [
  // =====================================================================
  // ABOUT VOUCH
  // =====================================================================
  {
    id: 'about',
    audience: 'About Vouch',
    title: 'What the protocol is and why it exists',
    items: [
      {
        q: 'What is Vouch Protocol?',
        a: `Vouch is a digital signature layer for AI agents. When your agent does something on your behalf (sends an email, transfers money, files a claim, queries a database), Vouch lets it cryptographically sign that action so anyone, anywhere, can later prove who did what and with whose permission.

Think of it as a tamper-proof receipt for every move an autonomous AI makes. The receipt is human-readable, cryptographically signed, and works across whatever framework you use to build agents (LangChain, CrewAI, MCP, anything).`,
        helpLinks: [{ label: 'See it: an agent that must state why', href: '/demos/#reasoned-action' }],
      },
      {
        q: 'What problem does it solve?',
        a: `AI agents are doing real work now: they submit insurance claims, place trades, file regulatory reports, access patient records. When something goes wrong (and eventually something will), you need to know exactly which agent took which action, who authorized it, and whether the agent had permission.

The tools we built for humans (API keys, login sessions, OAuth tokens) were not designed for this. They prove someone has access. They don't prove what the agent intended to do, who delegated the action down to it, or whether the agent is still behaving correctly.

Vouch fixes this by turning every agent action into a signed receipt. Identity, intent, target, and the chain of permissions are all cryptographically bound together. If your CFO asks "did our agent really wire that money?", you can prove it in seconds, with math, not log files.`,
        helpLinks: [{ label: 'See it: veto an irreversible action before it runs', href: '/demos/#deliberation' }],
      },
      {
        q: 'How is this different from OAuth, API keys, or JWTs?',
        a: `Three big differences:

**1. The agent owns its identity.** With API keys, someone hands the agent a string. With Vouch, the agent generates its own cryptographic identity. Nobody, including the issuer, can impersonate it or take it away from afar.

**2. Every action carries its intent.** An API key just says "I'm allowed in." A Vouch credential says "I am Agent A, I want to submit *this specific claim* to *this specific URL*, at *this specific time*, and here is the chain of humans who approved it." Replaying the credential against any other resource literally cannot work.

**3. Trust expires fast and renews continuously.** A bearer token is good until someone remembers to revoke it. Vouch flips this: agents are untrusted by default and must renew their credentials on a heartbeat. If an agent goes silent (crashed, compromised, network split), its permissions expire on their own. No manual cleanup.`,
      },
      {
        q: 'Can I use Vouch in production today?',
        a: `**Yes, for what most teams need.** Signing your agent's actions, verifying them anywhere, building permission chains between multiple agents, revoking compromised credentials, and being post-quantum ready: all shipped, all tested across Python, TypeScript, and Go, all have published test vectors. Build on it today.

**The "continuous trust scoring" layer now ships in the Python SDK.** That's the part where the credential's trust value decays over time, multiple validators can agree on whether your agent is behaving correctly while it's running, and a heartbeat sequence that breaks is detectable. The pieces (trust decay, behavioral attestation digest, canary commit/reveal chain, Merkle trees, heartbeat orchestration, validator quorum) animate the SessionVoucher format end-to-end. TypeScript and Go ports of these runtime pieces are not yet shipped; the data formats are already cross-language.

**The guard**, which checks every tool call against your permission rules before the tool runs, is also production-ready, in Python and in TypeScript.`,
      },
      {
        q: 'Who is behind Vouch?',
        a: `Vouch is a personal open-source project from [Ramprasad Gaddam](https://github.com/vouch-protocol), an AI engineering director with 20+ years in regulated industries (healthcare and manufacturing), 20 patents in cryptography and AI, and active membership in The Linux Foundation, C2PA, the Content Authenticity Initiative, DIF, and IEEE.

It is not affiliated with or endorsed by any employer.`,
      },
      {
        q: 'Where does the name come from?',
        a: `To vouch for someone is to publicly stand behind them and take responsibility if they let you down. A Vouch credential does the same thing in code: an agent stands behind its own action, and the chain of people who delegated to it stands behind the agent.`,
      },
      {
        q: 'Is Vouch free? What is the license?',
        a: `Yes, fully free and open-source. **Apache 2.0** for all code and the specification. **CC0** (public domain) for the more than 130 design disclosures we've published. Use it in commercial products, fork it, sell things built on top of it. We just ask that you don't try to patent the ideas back at us.`,
      },
      {
        q: 'Where can I read the formal specification?',
        a: `Most people never need to. The FAQ and [Guides](/help/) cover everything you'll use day to day. But if you want the formal version, an executive summary is available [here](https://github.com/vouch-protocol/vouch/blob/main/docs/specs/cg-report-executive-summary.md).`,
      },
    ],
  },

  // =====================================================================
  // CORE CONCEPTS
  // =====================================================================
  {
    id: 'concepts',
    audience: 'How It Works',
    title: 'The pieces, explained simply',
    items: [
      {
        q: 'What is a DID, in plain English?',
        a: `A DID (Decentralized Identifier) is a username your agent gives itself, backed by a cryptographic key only your agent holds. No registrar, no central authority can take it away.

Think of it like a passport you issue to yourself, where the passport's authenticity is proven by math, not by a government stamp. Vouch Protocol works with three kinds:

- **did:web** looks like \`did:web:agent.example.com\` and points to a small JSON file on your domain. Use this when you own a domain.
- **did:key** looks like \`did:key:z6Mk...\` and the public key is baked into the identifier itself. Use this for quick experiments or self-contained agents that don't need a website.
- **did:webvh** looks like \`did:webvh:Qm...:agent.example.com\` and points to a signed history of the identity's keys on your domain. Use this when you own a domain and want every key change to be provable. \`vouch init --webvh agent.example.com\` makes one.`,
      },
      {
        q: 'What is did:webvh and when should I use it?',
        a: `did:webvh is did:web with a verifiable history of key changes. It looks like \`did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com\`. The long middle part is a fingerprint of the identity's very first entry, so the name itself commits to where its history starts.

With did:web, your domain serves one JSON file, and whatever that file says today is the truth. If someone changes it, a verifier has no way to tell. With did:webvh, your domain serves a log: one signed entry per change, each one chained to the one before by a hash. A verifier reads the whole log, checks every signature and every hash, and uses the latest entry as the DID document. Swap a key without the previous key's say-so and the log stops verifying.

You host nothing beyond that one file, \`did.jsonl\`, at \`https://example.com/.well-known/did.jsonl\` (or under a path for a path-based DID). No ledger, no registry.

How to pick:

- **did:key** for quick experiments and short-lived agents. The key is the identity, so a new key means a new identity.
- **did:web** when you own a domain and want the simplest setup. You can change keys by editing the file, and your verifiers trust the domain.
- **did:webvh** when you own a domain and want key changes to be provable: long-lived agents, issuers whose credentials people check months later, or anywhere a verifier should be able to see the history behind today's key.

Vouch Protocol checks every entry of the log, uses the key the latest state lists for assertions, and requires the post-quantum proof when that state lists an ML-DSA-44 key. It also remembers the newest version it has seen of each DID, so a log that is later served shorter, with an old key back in it, is refused. That includes a log that ended in a deactivation: the copy from before the deactivation is refused afterwards. A trusted root for a did:webvh issuer is the exact DID, never just the domain: \`vouch trust example.com\` means did:web:example.com.

To get one, run \`vouch init --webvh your.domain\`, then \`vouch did-log --out did.jsonl\` and upload that file to the address it prints. From then on \`vouch sign\` signs as that DID. The log lists one Ed25519 key, \`#key-1\`. A post-quantum key is added later, with a new log entry from another did:webvh tool.

To check a credential before the log is hosted, run \`vouch verify cred.json --did-log did.jsonl\`. In Python, pass \`did_log_fetcher=\` to \`vouch.verify\`. The log is fetched over HTTPS only, and \`localhost\` is not a did:webvh location, so a local web server cannot stand in for the real address. On the machine that made the identity, plain \`vouch verify cred.json\` uses the hosted log when it can fetch one, and the saved log when nothing is hosted yet. A credential can be checked once, so sign a fresh one for each test check.`,
        helpLinks: [
          { label: 'Issue as a did:webvh DID', href: '/help/#issue-did-webvh' },
          { label: 'Verify a did:webvh issuer', href: '/help/#verify-did-webvh' },
        ],
      },
      {
        q: 'Which kind of identity does vouch init make, and do I need to host anything?',
        a: `\`vouch init\` on its own makes a **did:key**. The DID carries its own public key, so there is nothing to host: anyone who receives a credential from it can check the signature straight away, offline. \`vouch whoami\` prints the DID when you need to hand it to someone, for example the company that will delegate to your agent.

\`vouch init --domain agent.example.com\` makes **did:web:agent.example.com** instead. A verifier reads that identity's key from its DID Document at \`https://agent.example.com/.well-known/did.json\`, so it works once you host that file. \`vouch did-document --out did.json\` writes it for you.

Pick did:key to get going, or for an agent with no website. Pick did:web when you want the identity tied to a domain people already know.`,
        helpLinks: [{ label: 'CLI reference', href: '/help/#cli-reference' }],
      },
      {
        q: 'What is a Verifiable Credential?',
        a: `A Verifiable Credential is a small piece of signed JSON that says "the holder of this DID claims X." For Vouch, X is something like "I, Agent A, am about to submit claim HC-001 to the insurance system at this URL."

The credential is signed by whoever issues it (the agent itself, a human delegator, or a validator). Anyone with the issuer's public key can verify the signature later. Tamper with even one character and the signature breaks.

A Vouch credential is just a Verifiable Credential with an \`intent\` field that pins down what the agent is doing and to what.`,
      },
      {
        q: 'What is a Data Integrity proof?',
        a: `It is the cryptographic signature glued to the side of a Verifiable Credential. Vouch uses the Data Integrity mechanism, which keeps the credential as plain readable JSON and attaches the proof as a separate object next to it. You can open a Vouch credential in any text editor and read it.

By default Vouch Protocol uses Ed25519 (fast, well-known elliptic-curve signatures). If you need post-quantum protection, turn on the post-quantum profile: the credential then carries a proof set, an \`eddsa-jcs-2022\` proof and an \`mldsa44-jcs-2024\` proof (ML-DSA-44 is a NIST-approved post-quantum algorithm), and both cover the same document.`,
      },
      {
        q: 'Why do you talk about "JCS canonicalization"?',
        a: `It is a fancy name for "write this JSON the exact same way every time." JCS (RFC 8785) gives every implementation the same recipe: sort keys alphabetically, format numbers the same way, no random whitespace. Same JSON in, same bytes out.

This matters because signatures are over bytes, not over abstract JSON. If your Python signs the credential but the bytes look different when TypeScript serializes the same data, the signature breaks. JCS makes that impossible. It is the reason a Vouch credential signed in Python can be verified in TypeScript or Go without any conversion.`,
      },
      {
        q: 'What is the Identity Sidecar pattern, and why should I care?',
        a: `It is a deployment trick that keeps your agent's private signing key away from the language model.

Here is the problem: your LLM-driven agent has tools, and a prompt-injection attack could trick it into leaking anything in its context window. If the private key is in that context, the attacker now controls your agent's identity.

The fix: run a small separate process (the "sidecar") that owns the key. When the agent wants to sign something, it asks the sidecar over a local connection. The sidecar signs, returns the credential, and never exposes the key to the LLM. Vouch ships one sidecar, a small Go binary, and every language talks to it the same way.`,
      },
      {
        q: 'What is the Heartbeat Protocol?',
        a: `It is a renewal loop for long-running agents. Every interval (you pick it) the agent sends a signed heartbeat to a validator, and the validator answers with a short-lived SessionVoucher. If the agent crashes, gets disconnected or stops sending, the voucher expires at its end time and no new one is issued.

A heartbeat is the agent's own report. It shows the agent is running, in sequence, and holding its canary chain (each heartbeat reveals the secret the last one committed to). It proves liveness and sequence. The actions and behavior in it are what the agent chose to report.

The runtime ships in the Python SDK. The validator checks the agent's signature, the request time, the action Merkle root, the canary chain and the interval order before it renews the voucher. A session that misses more than the configured number of intervals lapses, and a broken canary chain latches its session. Either stays refused until an operator resets it (\`POST /reset\` on \`vouch validator\`, or \`reset_session\`), however long the agent keeps resending. The one exception is an agent the operator has not listed: its latch is let go a day later, or sooner when such latches fill their quarter of the validator's room. A lapse is caught only while the validator keeps the session. A session that stays quiet past the idle time (10 minutes with the defaults) ends instead, and the agent's next heartbeat starts a new session. Each heartbeat repeats the reveals of the two before it, so a validator that missed one still checks the chain and counts the skipped interval as missed. A heartbeat the validator refuses gets a 4xx answer with the reasons, and the agent resends the same heartbeat with \`session.retry_request()\` so one lost send does not break the chain. Each resend is answered once. The heartbeat scheduler names the validator in its heartbeats once the validator has answered with a voucher that names the agent and verifies under the validator's key, so a copy cannot buy a voucher from another validator.`,
      },
      {
        q: 'How do I run a heartbeat validator?',
        a: `Run \`vouch validator\` (it needs \`pip install "vouch-protocol[validator]"\`). The agent does the calling: at every interval it sends a signed heartbeat (\`POST /heartbeat\`), and the validator answers with a short-lived SessionVoucher signed by the validator's own key. Validators do not poll agents.

\`\`\`bash
vouch validator --create-identity --policy vouch-policy.json
\`\`\`

The validator reads its settings from the \`heartbeat.validator\` section of the policy file (\`--policy\`, else \`VOUCH_POLICY\`, else \`./vouch-policy.json\`):

\`\`\`json
{
  "version": 1,
  "heartbeat": {
    "validator": {
      "agents": ["did:web:agent.example.com"],
      "interval": "60s",
      "maxMissed": 2,
      "voucherValidity": "2m",
      "requireAudience": true
    }
  }
}
\`\`\`

\`agents\` names the agents it accepts, as \`did:key\` or \`did:web\` DIDs. Write a \`did:web\` host that is not plain ASCII in its punycode form (\`xn--...\`). With none, it accepts \`did:key\` agents only, and on an address other machines can reach it refuses to start unless you set \`acceptAnyDidKey\`. A \`did:web\` agent's key is fetched from its DID document over HTTPS only when that agent is listed. \`interval\` (default 60s), \`maxMissed\` (2) and \`voucherValidity\` (2m, at least the interval) tune the renewal loop. \`requireAudience\` is on by default: a heartbeat must name this validator, and the heartbeat scheduler names a did:key validator after its first answer (any other validator only when the scheduler is given \`voucher_key_resolver\`). \`network.allowedHosts\` names the Host the validator serves behind a TLS proxy (it speaks plain HTTP).

\`--did\` picks the validator's own identity from the keystore (\`--key <file>\` uses a key file instead), and a locked identity opens only with \`VOUCH_KEY_PASSPHRASE\`, because the validator never prompts. \`--create-identity\` makes a did:key identity only when the keystore holds no identity file at all. \`--dev --did <DID>\` uses a throwaway key. \`--host\` (default 127.0.0.1) and \`--port\` (8088) set the address, also readable from \`VOUCH_VALIDATOR_HOST\` and \`VOUCH_VALIDATOR_PORT\`. \`POST /revoke\` works only when \`VOUCH_VALIDATOR_REVOKE_TOKEN\` is set, and \`POST /reset\` (same token) clears a lapsed or broken session. \`--data-dir\` is where revocations, session lineage and authority records are saved. Each validator needs a data directory of its own: one another running validator holds, one other users can change, or one it cannot write to is refused at start. Keep it on a local disk, since the folder lock does not hold on a network share. The owner and permission checks run on POSIX systems only.

On an open validator (\`acceptAnyDidKey\`) each unlisted did:key may hold 10 sessions, and listed agents are never locked out. Lapsed sessions of unlisted agents take at most a quarter of the room, the oldest going first, so letting sessions lapse cannot fill it. Anyone with enough did:keys can still crowd out other unlisted agents by keeping their sessions busy, for as long as they keep at it, so name your agents under \`agents\` wherever you can.

To run several validators under different operators, list every member of the quorum, this one included, in \`quorumMembers\` and give them the same interval, missed-interval and voucher settings. They then issue the same voucher for a heartbeat, and a verifier counts the signed copies as one quorum. A member that missed a heartbeat takes the next one. The heartbeat scheduler starts a new session at every member when one of them lapses it. A broken canary chain is reported instead, because it means a second copy of the agent's key is sending heartbeats. The member shows the heartbeats that broke it, and the scheduler raises \`HeartbeatChainBroken\` when one of them is signed with the agent's key but was never signed by the agent, or a plain \`HeartbeatError\` naming the member when it cannot check the claim.

\`--trusted-authority DID=KEY\` names the authorities whose signed AuthorityState the validator takes: the heartbeat signs the state's digest, and the voucher records the epoch, status and issuer only from a state the validator verified, never from the agent's own claim. \`--session-lineage\` (\`report\` by default, or \`enforce\`, or \`off\`) makes each new session name the one it follows, so one agent DID holds one live session, and two sessions opened after the same one prove a copied key and freeze it. Agents keep their chain on disk with \`AgentLineageStore\` (keep its folder with the key). An agent that loses that file is not frozen for it: its next session follows the chain head the validator answers with. Each running copy of an agent gets a DID of its own.

A restart forgets sessions, so the next heartbeat from each agent starts a fresh session and canary chain. Revocations are saved in the data directory and enforced again after a restart. Replicas do not share sessions or revocations, so send a revocation to every replica.

It also ships as a container image, \`ghcr.io/vouch-protocol/heartbeat:4.0.0\`, which keeps its key in \`/data\` and runs as a non-root user. The \`vouch-heartbeat.yaml\` from \`vouch onboard\` is a Kubernetes Service and StatefulSet with one validator per pod, each with its own key and address. For the Regulated tier it runs three, and each returns its own voucher. A verifier can require current vouchers from at least 2 of the 3, checking each with \`vouch.heartbeat.voucher.verify_session_voucher\` and that validator's key (its DID is on \`GET /healthz\`, and for a did:key validator the DID is the key). One voucher that several validators co-signed is checked with \`verify_session_voucher_quorum\`. A guard does the same from its policy: \`heartbeat.trustedValidators\` lists the validators and \`heartbeat.quorum\` says how many must agree.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'How do I try a heartbeat validator on my own machine?',
        a: `Give the validator and the agent separate home folders, so they do not share one keystore, and use a did:key agent, which needs no DID document. Save a small policy that lets any did:key agent in, as \`trial-policy.json\`:

\`\`\`json
{ "version": 1, "heartbeat": { "validator": { "acceptAnyDidKey": true } } }
\`\`\`

\`\`\`bash
pip install "vouch-protocol[validator]"
HOME=~/trial/validator vouch validator --create-identity --policy trial-policy.json
\`\`\`

Run the agent from the Heartbeat quickstart in a second terminal with \`HOME=~/trial/agent\`. A \`did:web:localhost\` agent never resolves on one machine, so a trial agent uses did:key. To accept one agent only, list its did:key under \`heartbeat.validator.agents\` instead. \`--dev\` runs with a throwaway validator key and needs a DID, as in \`vouch validator --dev --did did:web:localhost\`.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'A voucher can still be time-valid the second an agent loses its mandate. What catches that?',
        a: `Authority freshness. A verifier used to decide freshness from elapsed time alone: a SessionVoucher carries a starting trust and a decay rate, and the verifier checks the decayed value against a threshold for the action. That holds up until an authority changes its mind quickly. A treasury or trading agent can be holding a voucher whose time-decay trust is still high one second after its mandate is suspended for fraud, and a verifier refreshes its cached revocation view on an interval.

Vouch Protocol now makes freshness a function of three things: elapsed time, the authority's state, and the consequence of the action. The authority publishes a signed \`AuthorityState\` credential carrying a counter (\`authorityEpoch\`) that only ever goes up, plus a status (\`active\`, \`suspended\`, \`incident\`, \`exposure_breached\`, or \`revoked\`). Any authority-relevant transition bumps the counter. The agent carries its signed state in its heartbeats, and a voucher records the counter only from a state the validator verified itself, never from the agent's own claim. The guard is handed the authority's signed state (\`AuthorityFacts\` carries the counter the verifier has seen, the status and the state itself) and verifies it under the key of the DID it names as its issuer. When that counter is higher than the one in the voucher, the same time-valid voucher is refused, and the verifier returns a stable reason code such as \`authority_epoch_stale:seen=7,voucher=5\`. The acceptable window collapses to now instead of in five minutes.

Consequence reuses the tiers Vouch Protocol already uses elsewhere, set in the \`freshness\` section of the policy file. \`routine\` is time-decay only, so nothing changes. \`sensitive\` applies the counter rule, and it is enforced locally: the verifier compares two integers it already holds, with no network call at action time. \`critical\` applies the counter rule and also requires a live M-of-N co-sign read at the moment of the action, because when the acceptable window is near zero a cached counter is not good enough on its own. \`routine\` is the default, so existing callers see no change until they opt a higher tier in.

The credential is signed with \`eddsa-jcs-2022\` like every other Vouch Protocol credential, and the counter rule and tier evaluation ship in the Rust core and in the Python, TypeScript, and Go bindings, pinned by one shared cross-language interop vector so a reason code in an audit log reads the same whichever SDK produced it.`,
        helpLinks: [
          { label: 'See it: authority freshness', href: '/demos/#authority-freshness' },
          { label: 'Authority freshness guide', href: '/help/#authority-freshness' },
        ],
        meta: 'Shipped - vouch.status.authority, checked by the guard (vouch.guard)',
      },
      {
        q: 'What is a delegation chain?',
        a: `A chain of permission slips that tracks "who let whom do what." Imagine you tell your assistant "please book my flight." Your assistant tells an AI travel agent "please find flights." The travel agent tells a payment agent "please charge this card." Three steps, three permission grants.

A Vouch delegation chain captures all three steps cryptographically. Each step narrows the permission (the travel agent can find flights but not, say, sell your house). At the end, anyone looking at the action can walk the chain backward to the human who started it. "The AI did it" becomes "Person X delegated to assistant Y who delegated to agent Z, and here is each signed step." Real accountability.

Each link carries the signed grant it came from. When a grant is passed on, the new grant names its parent by a digest, and the agent receiving it is handed the grant chain: a list of grants, root first. So the chain grows by one grant per step. When you verify the final credential, every grant is checked: its place under the grant above it, its signature, that it names the next delegate, that it is still current, and that no step is broader than the one before it on action, target, resource, time, rate, or policy. Numeric limits narrow by name: a \`max*\` limit can only be lowered and a \`min*\` limit can only be raised.

Beyond narrowing static fields, a link can carry executable caveats: live conditions ("only for shipped orders", "under the customer's lifetime spend", "business hours only") that accumulate down the chain and that no downstream holder can drop. Try it in the interactive demo, where a rule the CEO sets still blocks an agent two hops away.`,
        helpLinks: [{ label: 'See it: the delegation-envelope demo', href: '/demos/#caveats' }],
      },
      {
        q: 'Can Vouch prove an agent has a track record it cannot fake?',
        a: `Yes, this ships as outcome evidence (the \`vouch.accountability\` module). It separates two questions that often get blurred: "is this really agent X?" and "does X have a record of being right?" Identity answers the first. Outcome evidence answers the second.

It works in two steps. First the agent commits a verdict, prediction, or recommendation and signs it before the result is known. The commitment can carry only a salted fingerprint of the call, so the content stays private until later while still being locked in. Then, once the outcome is observable, a settlement record (which can be signed by a neutral third party) reveals the original call and binds the real result to it. Anyone can recompute the fingerprint and check it matches, and a settlement dated before its commitment is rejected. So the call cannot change after it is committed. With a timestamp anchor the verifier has checked, the commitment is also shown to precede the outcome, and a record is complete when its ledger publishes every commitment, losses as well as wins.

This is the evidence layer underneath reputation. Vouch reputation is itself evidence-backed: a score recomputed from signed receipts, not a number a server keeps.`,
        helpLinks: [{ label: 'Outcome evidence how-to', href: '/help/#outcome-evidence' }],
        meta: 'Shipped on main - vouch.accountability, PAD-071',
      },
      {
        q: 'How does Vouch reputation avoid being gamed?',
        a: `Reputation is computed from signed receipts, each tied to a real interaction, by a public function anyone can rerun. The relying party the agent acted on signs the result of an action, a settled prediction signs whether it came true, and an authority signs a penalty. The score is the weighted, time-decayed aggregate of those across dimensions like reliability, performance, and compliance.

A consumer does not trust a server's number: it fetches the receipts and recomputes the score itself. Anonymous star ratings carry almost no weight, and a human review only counts when it is bound to proof the rater actually used the agent. An agent can prove it clears a bar, say a composite of at least 75, without revealing its score, and a receipt issued in error can be disputed and dropped by an arbiter.`,
        helpLinks: [{ label: 'Evidence-backed reputation', href: '/help/#reputation-evidence' }],
        meta: 'Shipped on main - vouch.profiles.reputation.receipts, vouch.profiles.reputation.aggregate, vouch.profiles.reputation.ledger',
      },
    ],
  },

  // =====================================================================
  // ACCOUNTABLE AUTONOMY
  // =====================================================================
  {
    id: 'accountable-autonomy',
    audience: 'Accountable autonomy',
    title: 'Bounding and recording what an authorized agent does',
    items: [
      {
        q: 'Identity proves who acted. What stops an authorized agent from doing something harmful?',
        a: `A misaligned agent can take an action that is inside its authority and still catastrophic. Vouch does not read the agent's mind. It does what institutions have always done with authorized actors: five Python SDK modules make each action state its reason (\`vouch.profiles.reasoning\`), slow down the irreversible ones behind a veto (\`vouch.profiles.reasoning.deliberation\`), stay inside an authority that cannot be broadened (\`vouch.profiles.reasoning.caveats\`), come from a decision that is reproducible (\`vouch.profiles.media.provenance\`), and land in a public append-only log (\`vouch.accountability.transparency\`). Together they make harm hard to hide even for a misaligned agent.`,
        helpLinks: [{ label: 'See all four in the browser', href: '/demos/' }],
        meta: 'Shipped - vouch.profiles.reasoning, deliberation, caveats, provenance, transparency',
      },
      {
        q: 'How does an agent prove why it acted, without being able to fake the reason?',
        a: `\`vouch.profiles.reasoning\` (Reasoned Action Proofs) has the agent state its justification before acting, tie each reason to a real artifact by that artifact's hash, and escrow the justification before execution. An auditor can then prove the reasoning was not fabricated (each anchor must resolve and hash-match a real message or delegation), not rewritten after the fact (it must recompute to the committed digest), and committed before the action. It does not make deception impossible; it puts the agent on the record, so a false justification is provable.`,
        helpLinks: [{ label: 'See it: reasoned action', href: '/demos/#reasoned-action' }],
      },
      {
        q: 'Can I make an agent wait, or let a human veto, before it does something irreversible?',
        a: `Yes, with \`vouch.profiles.reasoning.deliberation\`. A reversible action runs instantly. An irreversible one (wiring funds, deleting without backup, publishing) must commit and broadcast a signed intent with a challenge window and a set of authorized objectors, wait out the window, and survive any veto before a verifier accepts it. The agent cannot shorten the window (the verifier checks the elapse) and cannot clear its own veto (the veto authority is a separate DID). This gives regulatory human-oversight requirements a machine-checkable hook.`,
        helpLinks: [{ label: 'See it: the deliberation window', href: '/demos/#deliberation' }],
      },
      {
        q: 'Can a permission carry a live condition that a sub-agent two hops down cannot drop?',
        a: `Yes, with executable caveats (\`vouch.profiles.reasoning.caveats\`). Beyond narrowing static fields, a delegation link can carry conditions ("only for shipped orders", "under the customer's lifetime spend", "business hours only"). Caveats accumulate down the chain, so a rule the grantor sets binds every descendant, and no holder in between can drop it because the verifier requires the presented chain to root at the grantor. Every verifier must evaluate every accumulated caveat, offline, with no policy server.`,
        helpLinks: [{ label: 'See it: the delegation envelope', href: '/demos/#caveats' }],
      },
      {
        q: 'Can I prove an agent output came from a specific model and context, not a hallucination?',
        a: `\`vouch.profiles.media.provenance\` binds an output to a fingerprint of the model weights and a Merkle root over the context it was grounded in, plus the sampler settings. An auditor can re-fetch the sources to reproduce the context root (catching a fabricated or substituted context) and re-run the model on the same seed to byte-compare the output. It does not read the model's mind; it makes the provenance of a decision reproducible and its inputs non-repudiable, and it is the anchor point for zero-knowledge proofs of inference later.`,
        helpLinks: [{ label: 'See it: the provenance', href: '/demos/#provenance' }],
      },
      {
        q: 'How do I make agent actions publicly auditable so none can be hidden or rewritten?',
        a: `\`vouch.accountability.transparency\` submits consequential actions to an append-only RFC 6962 Merkle log that signs its size and root as a Signed Tree Head. A verifier can demand an inclusion proof that a specific action is in the log, and a monitor can demand a consistency proof that an older tree head is a strict prefix of a newer one. So the log cannot silently omit an action or rewrite history, and comparing tree heads across observers catches a split view. It is the same discipline Certificate Transparency brought to misissuance.`,
        helpLinks: [{ label: 'See it: the transparency log', href: '/demos/#transparency' }],
      },
      {
        q: 'A heartbeat says the agent is still running. What stops it acting in the gap between two heartbeats?',
        a: `A heartbeat proves an agent is still alive. It does not prove the agent still means to do what it is about to do. Because a session renews on a fixed interval, there is a window between two heartbeats where nothing is re-checked, and someone who knows the interval could line up a sensitive action to land in that gap, riding on an intent that was locked in earlier. Event-triggered intent recheck (the secondary seal) closes this: when a sensitive action is about to run, the agent locks its current intent again at that moment and signs it, rather than leaning on the last heartbeat's assurance. A verifier checks that the seal was made after the most recent heartbeat and recently enough for how sensitive the action is (consequence tiers 0 to 4 map to a freshness requirement, and the high and critical tiers demand a fresh seal). At those tiers the seal must be witnessed by an escrow receipt the verifier checks with the escrow's key, and the action's time must be the verifier's own current time, give or take the skew. A seal made too early is rejected with a stable reason like \`intent_seal_stale\`, and a missing receipt with \`intent_seal_missing\`. Routine, low-consequence actions are unaffected. It adds no new cryptography, reusing the \`eddsa-jcs-2022\` signing already there, and composes with Reasoned Action Proofs and the Heartbeat Protocol. It ships in the Python SDK, the Go sidecar, and the core (Rust and WASM).`,
        meta: 'Shipped - vouch.profiles.reasoning / vouch.heartbeat.intent (Python, Rust core, WASM)',
      },
      {
        q: 'What is the Pacing Profile?',
        a: `A set of Python verification primitives (\`vouch.profiles.pacing\`) for proving that a party held to an agreed pace of autonomous system development, to a party that cannot see inside. Each module answers one question: did anyone exceed a compute ceiling (\`census\`, \`restraint\`), how far is an artifact from a human decision (\`recursion\`), what was a step meant to do (\`prereg\`), do the operator's and provider's compute books agree (\`custody\`), how a body slows grants without revoking them (\`pace\`), how long the world gets to look at a capability step (\`fuse\`), were safety thresholds fixed before the results (\`redline\`), did oversight scale with capability (\`oversight\`), may these exact weights still run (\`load_auth\`), can a concern be registered sealed and dated (\`dissent\`), and how rivals compare measurements with nobody going first (\`disclosure\`). Every record is a Vouch Protocol credential with an \`eddsa-jcs-2022\` proof, so it verifies like any other. Checks that depend on which record came first take a log the verifier trusts, named by its public key and its log identifier, or an explicit opt-in that marks the ordering as asserted. A record's place in that log comes from its signed form, so an unsigned draft logged early never moves a record earlier, and the verifier reads every log entry in full: an entry it holds only by its digest makes a check that needs it refuse. The verifier also states its own terms: for a restraint check, a one-time random sample seed it commits in its log before the period and reveals through a reveal entry in the same log once the period is complete (records logged after the reveal do not count), the smallest share of workloads a sample must open (every workload by default), the largest ceiling and quota, and the proof backends it accepts.`,
        meta: 'Python - vouch.profiles.pacing',
      },
      {
        q: 'Where can I read more about the Pacing Profile?',
        a: `The design document is [docs/pacing-profile.md on GitHub](https://github.com/vouch-protocol/vouch/blob/main/docs/pacing-profile.md), and the defensive disclosures are PAD-125 to PAD-135 in \`docs/disclosures/\`. The Help guides have a short walkthrough with a runnable example.`,
        helpLinks: [{ label: 'Read the Help guide', href: '/help/#pacing-profile-overview' }],
      },
    ],
  },

  // =====================================================================
  // CONFORMANCE
  // =====================================================================
  {
    id: 'conformance',
    audience: 'Conformance',
    title: 'Proving an implementation is conformant',
    items: [
      {
        q: 'What does Vouch conformance mean?',
        a: `Conformance proves that an implementation, an SDK, a fork, or a port, produces byte-correct protocol output and supports the required feature sets. It is graded in three cumulative levels. L1 Credential: canonicalization, eddsa-jcs-2022 sign and verify, the validity window, and replay resistance. L2 Structural-Security: everything in L1 plus BitstringStatusList revocation, delegation narrowing on every dimension, the Identity Sidecar allow and deny behaviour, and a hash-linked audit trail. L3 State Verifiable plus Post-Quantum: everything in L2 plus the post-quantum proof set, the Heartbeat renewal chain, and an M-of-N validator quorum. This is separate from robotics regulatory conformance, which grades a robot against a regulation.`,
        meta: 'Spec section 17',
      },
      {
        q: 'How do I test my implementation?',
        a: `Run the reference runner. It checks your implementation against the levels and reports the highest it fully satisfies: \`pip install vouch-protocol\`, then \`python -m vouch.tools.conformance\`. It ships in the package, so it runs outside the repository too. It runs the checks in-process against the SDK and prints a per-check pass or fail with the highest passing level.`,
      },
      {
        q: 'Is there a verified badge?',
        a: `The self-test proves conformance to yourself. A hosted verifier is coming that turns it into a Vouch-verified, re-checkable result: it issues fresh random challenges, re-checks every response server-side with the canonical core, and mints a signed credential unique to your implementation. Because it recomputes every expected answer, a pass cannot be faked by replaying the public test vectors. Until it is live, the conformance page carries a self-declaration and shows what a verified pass will earn.`,
      },
    ],
  },

  // =====================================================================
  // ROOT OF TRUST FOR MACHINE IDENTITY
  // =====================================================================
  {
    id: 'root-of-trust',
    audience: 'Root of trust',
    title: 'Anchoring agent identity to an authority you pin',
    items: [
      {
        q: 'What is the Root of Trust for Machine Identity?',
        a: `It is an optional authority layer. A verifier pins one Vouch Protocol root, the root recognizes issuers, and a recognized issuer vouches for an agent's identity. A verifier then confirms any agent by walking a short chain back to the single root it already trusts.

Your agent's own \`vouch init\` identity is unchanged. This layer is additive: reach for it when a verifier wants identities backed by a named authority rather than self-asserted alone.`,
        meta: 'Spec section 18',
      },
      {
        q: 'Why would I need it if my agent already has a DID?',
        a: `A self-issued credential anchors to whatever the agent claims about itself: a domain with \`did:web\`, or a public key with \`did:key\`. That proves the same key signed the credential, but it does not say who stands behind the agent, what model it runs, or who owns it.

The Root of Trust layer closes that gap. A recognized issuer binds the agent's DID to real attributes (owner, model, capability class), and the recognition traces back to a root the verifier pinned in advance. There is no external certificate authority and no central per-agent lookup.`,
      },
      {
        q: 'What are the three credential types?',
        a: `1. **Root of Trust credential** (\`VouchRootOfTrust\`), self-issued by the root so it describes itself.
2. **Recognized-issuer credential** (\`RecognizedIssuerCredential\`), issued by the root, naming an issuer, its \`recognizedActions\` (like \`issueAgentIdentity\` or \`issueRobotIdentity\`), and a \`recognizedIn\` pointer back to the root.
3. **Agent identity credential** (\`AgentIdentityCredential\`), issued by a recognized issuer (issuer differs from subject), binding an agent DID to attributes.

All three are ordinary Verifiable Credentials with the same \`eddsa-jcs-2022\` proof used everywhere else in Vouch Protocol.`,
      },
      {
        q: 'How does verification work, and can it run offline?',
        a: `\`verify_identity_chain\` walks the chain: the recognized-issuer credential must be signed by the pinned root and grant the required action, the identity credential must be signed by that recognized issuer, and an optional action credential must be signed by the agent the identity describes. Everything anchors at the one root DID the verifier trusts up front.

When the root, issuer, and agent all use \`did:key\`, the whole chain verifies with no network, since each \`did:key\` carries its public key in the identifier. For \`did:web\` issuers you can resolve keys over the network or pin them ahead of time.`,
      },
      {
        q: 'How do I revoke a recognition or an identity?',
        a: `Both the recognized-issuer credential and the agent identity credential carry an optional \`credentialStatus\` (BitstringStatusList). Revoke a recognized issuer to withdraw its authority to vouch for new agents; revoke a single identity to retire one agent without touching the issuer. The verifier checks the status during the walk and rejects a revoked link.`,
      },
      {
        q: 'Who runs the root? Is there a central one?',
        a: `There is no privileged central root. Anyone can run \`vouch root init\` to stand up their own root, recognize their own issuers, and publish the root DID for verifiers to pin. An enterprise runs one for its fleet, a marketplace for the agents it lists, a robotics vendor for the machines it ships. Verifiers choose which roots to trust.

The four CLI commands are \`vouch root init\`, \`vouch root recognize\`, \`vouch root issue-identity\`, and \`vouch root verify-chain\`. The layer ships in Python, TypeScript, Rust, and Go with a byte-identical wire format, so a chain can span languages and still verify.`,
      },
      {
        q: 'What is the enroll then verify flow?',
        a: `It makes the everyday path enroll once, then verify against a root, so verifying an action also verifies the agent identity behind it.

\`vouch agent enroll\` is the local self-host path: a recognized issuer you specify attests an agent DID and writes a portable identity bundle to a file. A bundle staples together the pieces a verifier needs, the agent identity credential, the recognized-issuer credential that proves the issuer is recognized by a root, and optionally an action credential, so an operator can hand off a single file.

\`vouch agent verify --bundle FILE --root DID\` checks the whole bundle anchored to one pinned root. The root DID can also come from \`trust.roots\` in a policy file (\`--policy FILE\`), or from a root you saved with \`vouch trust <DID>\`. Under the hood \`build_identity_bundle\` packages the pieces and \`verify_bundle\` verifies them, so one check confirms the agent identity against the pinned root as well as any bundled action.`,
      },
    ],
  },

  // =====================================================================
  // EMBODIED AGENTS (ROBOTICS)
  // =====================================================================
  {
    id: 'robotics',
    audience: 'Embodied agents (robotics)',
    title: 'Identity and accountability for robots',
    domain: 'robotics',
    items: [
      {
        q: 'Does Vouch work for robots and embodied agents?',
        a: `Yes, and it ships today. A robot is an agent with a body, so identity, accountability, and continuous trust matter even more once an agent can cause physical harm. Everything Vouch does for software agents applies, and the \`vouch.profiles.robotics\` module adds six capabilities for the parts that only exist when an agent is embodied. They are open formats plus reference implementations, built on the same \`eddsa-jcs-2022\` Verifiable Credentials as the rest of Vouch, so a robotics credential signed in one language verifies in every other.`,
        helpLinks: [{ label: 'Robotics quickstart', href: '/help/#robotics' }, { label: 'Robotics overview', href: '/robotics/' }],
        meta: 'Shipped - vouch.profiles.robotics (Python, TypeScript, Go, Rust core), PAD-064/067/069/070',
      },
      {
        q: 'What exactly can Vouch do for a robot?',
        a: `Six capabilities, each a signed credential anyone can verify: hardware-rooted identity, model and config provenance, physical capability scope, a robot-to-robot handshake, a black box with a kill switch, and a scannable passport. Each capability has its own questions in the sections below, and its own guide under Help.`,
        helpLinks: [{ label: 'Robotics capabilities', href: '/help/#robotics-capabilities' }],
        meta: 'Shipped - vouch.profiles.robotics, PAD-064/067/069/070',
      },
      {
        q: 'Which languages can I use the robotics capabilities from?',
        a: `All of them. The six capabilities are implemented once in the Rust core and exposed through the same UniFFI and WebAssembly wrappers as the rest of Vouch, plus byte-identical reference implementations in Python, TypeScript, and Go. So you can build and verify them from Python, TypeScript, Go, Swift, Kotlin/JVM, .NET, C/C++, or the browser, and a credential signed in one verifies in all the others.`,
        helpLinks: [{ label: 'Robotics quickstarts', href: '/help/#robotics' }],
        meta: 'Shipped - vouch.profiles.robotics across every SDK',
      },
      {
        q: 'How is a robot’s identity different from a software agent’s?',
        a: `It adds a hardware root. A software agent has a DID and a signing key; a robot has those plus a binding signed by a TPM or secure element, so its identity is tied to one physical device. Everything else (delegation chains, revocation, the continuous-trust heartbeat) applies to the robot unchanged.`,
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: HARDWARE-ROOTED IDENTITY
  // =====================================================================
  {
    id: 'robotics-identity',
    audience: 'Robotics: hardware identity',
    title: 'Hardware-rooted identity',
    domain: 'robotics',
    items: [
      {
        q: 'How does hardware-rooted identity stop a robot from being cloned?',
        a: `A robot self-issues a \`RobotIdentityCredential\` with its own key, and its hardware root (a TPM or secure element) signs a binding over the robot's DID and key, embedded as \`hardwareRoot.attestation\`. Copy the software identity to a different machine and the hardware attestation no longer matches the binding, so verification fails. The identity is tied to one piece of silicon.`,
        helpLinks: [{ label: 'Hardware-rooted identity guide', href: '/help/#robotics-identity' }],
        meta: 'Shipped - vouch.profiles.robotics.identity, PAD-064',
      },
      {
        q: 'What does verifying a robot identity actually check?',
        a: `Two independent signatures. First the credential proof, that the robot's own key signed the document. Second the hardware attestation, that the hardware root signed the canonical binding of the robot DID and key. Verification fails closed on a wrong type, an invalid proof, a missing or non-Ed25519 hardware key, or an attestation that does not match the binding.`,
        helpLinks: [{ label: 'Hardware-rooted identity guide', href: '/help/#robotics-identity' }],
        meta: 'Shipped - vouch.profiles.robotics.identity, PAD-064',
      },
      {
        q: 'Do I need a real TPM to develop with robot identity?',
        a: `No. The reference SDKs include a \`SoftwareRootOfTrust\` that stands in for the TPM during development and tests, and a \`HardwareRootOfTrust\` interface a real TPM or secure-element backend implements for production. The credential format is identical either way; only where the attestation is signed changes.`,
        helpLinks: [{ label: 'Robotics quickstart', href: '/help/#robotics-quickstart-python' }],
        meta: 'Shipped - vouch.profiles.robotics.identity',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: MODEL AND CONFIG PROVENANCE
  // =====================================================================
  {
    id: 'robotics-provenance',
    audience: 'Robotics: provenance',
    title: 'Model and config provenance',
    domain: 'robotics',
    items: [
      {
        q: 'Can I prove what model and safety policy a robot ran, even after an OTA update?',
        a: `Yes, via a \`ModelProvenanceAttestation\` recording the model name, weights hash, safety policy, and config hash. On an over-the-air update the robot re-signs a new attestation with a \`supersedes\` link to the previous one, forming a tamper-evident chain you can walk to answer "what was running at any past time."`,
        helpLinks: [{ label: 'Provenance guide', href: '/help/#robotics-provenance' }, { label: 'See it: reproduce and replay a decision', href: '/demos/#provenance' }],
        meta: 'Shipped - vouch.profiles.robotics.provenance, PAD-065',
      },
      {
        q: 'What is the config hash, and why can any verifier reproduce it?',
        a: `The config hash is the multibase SHA-256 of the JCS-canonical config object. Because JCS canonicalization is byte-identical across languages, any verifier holding the expected config recomputes the same hash. Supply the config to the verifier and it checks the recorded hash reproduces, so a robot running a different config than the one attested is detectable.`,
        helpLinks: [{ label: 'Provenance guide', href: '/help/#robotics-provenance' }],
        meta: 'Shipped - vouch.profiles.robotics.provenance, PAD-065',
      },
      {
        q: 'How does the supersedes chain answer "what was running at time T"?',
        a: `Each attestation carries the id of the one it replaces. Following the \`supersedes\` links backward gives an ordered, signed history of every model and config the robot ran, each with its own validity window. To answer a question about a past moment, you find the attestation whose window covers it.`,
        meta: 'Shipped - vouch.profiles.robotics.provenance, PAD-065',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: PHYSICAL CAPABILITY SCOPE
  // =====================================================================
  {
    id: 'robotics-capability',
    audience: 'Robotics: physical scope',
    title: 'Physical capability scope',
    domain: 'robotics',
    items: [
      {
        q: 'How are a robot’s physical limits enforced?',
        a: `A \`PhysicalCapabilityScope\` credential carries the limits, max force, max speed, a tighter cap near humans, allowed zones, and shift windows. A controller calls \`check_physical_action\` with a proposed action before the actuator moves, and gets back whether it is allowed plus a reason for each violated dimension.`,
        helpLinks: [{ label: 'Capability scope guide', href: '/help/#robotics-capability' }],
        meta: 'Shipped - vouch.profiles.robotics.capability, PAD-066',
      },
      {
        q: 'What happens if an action exceeds the scope, or if a dimension is not set?',
        a: `An action that exceeds any granted dimension is rejected, with a reason naming the dimension (for example "near_humans speed_exceeded"). A dimension that is not present in the scope is unconstrained by design: if a scope sets no \`maxForceN\`, force is not bounded by that credential.`,
        helpLinks: [{ label: 'Capability scope guide', href: '/help/#robotics-capability' }],
        meta: 'Shipped - vouch.profiles.robotics.capability, PAD-066',
      },
      {
        q: 'Can a sub-task escalate the physical limits it was delegated?',
        a: `No. Delegation is narrow-only, enforced by \`attenuates(parent, child)\`. A child scope may shrink numeric caps, subset the allowed zones, and fit each window inside a parent window, but a child that raises a cap, drops a cap the parent set, adds a zone outside the parent set, or widens a window is rejected. This is the privilege-escalation guard.`,
        helpLinks: [{ label: 'Capability scope guide', href: '/help/#robotics-capability' }],
        meta: 'Shipped - vouch.profiles.robotics.capability, PAD-066',
      },
      {
        q: 'How does the slower speed near people work?',
        a: `The scope can carry both a general \`maxSpeedMps\` and a tighter \`maxSpeedNearHumansMps\`. When an action is flagged as near humans, the near-humans cap applies instead of the general one, so the same robot is allowed to move faster in a clear aisle than next to a person.`,
        meta: 'Shipped - vouch.profiles.robotics.capability, PAD-066',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: ROBOT-TO-ROBOT HANDSHAKE
  // =====================================================================
  {
    id: 'robotics-handshake',
    audience: 'Robotics: handshake',
    title: 'Robot-to-robot handshake',
    domain: 'robotics',
    items: [
      {
        q: 'How do two robots from different fleets cooperate safely?',
        a: `Through a three-message handshake (HELLO, ACCEPT, CONFIRM). The initiator proposes a scope and a fresh nonce; the responder verifies the HELLO signature, checks the initiator's \`did:web\` domain against its \`TrustPolicy\`, and replies with a session scope. No central broker is needed.`,
        helpLinks: [{ label: 'Handshake guide', href: '/help/#robotics-handshake' }],
        meta: 'Shipped - vouch.profiles.robotics.handshake, PAD-067',
      },
      {
        q: 'Why is the session scope the intersection and not the union of what each robot offers?',
        a: `Because cooperation should never grant more than both sides already allow. The bounded session scope is the intersection of the initiator's proposed scope and the responder's offered scope, so neither robot can widen the other's authority by asking. A robot that proposes more than its peer offers simply gets the overlap.`,
        helpLinks: [{ label: 'Handshake guide', href: '/help/#robotics-handshake' }],
        meta: 'Shipped - vouch.profiles.robotics.handshake, PAD-067',
      },
      {
        q: 'What stops a replayed or tampered handshake message?',
        a: `Each message is an \`eddsa-jcs-2022\` signed object, so altering any field breaks its signature. The initiator's nonce is echoed in the ACCEPT and checked, binding the acceptance to that specific HELLO, and the CONFIRM is checked against the agreed session id and nonce. A replayed or edited message fails verification.`,
        meta: 'Shipped - vouch.profiles.robotics.handshake, PAD-067',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: BLACK BOX AND KILL SWITCH
  // =====================================================================
  {
    id: 'robotics-blackbox',
    audience: 'Robotics: black box and kill switch',
    title: 'Black box and kill switch',
    domain: 'robotics',
    items: [
      {
        q: 'Can a robot’s black box be audited for tampering without reading the logs?',
        a: `Yes, that separation is the whole point. The black box is an append-only, AES-256-GCM-encrypted, hash-linked chain. Anyone can verify the chain is intact (no entry was altered, nothing was reordered) without holding the key, while only the key holder can decrypt the payloads. Tamper-evidence and confidentiality are independent.`,
        helpLinks: [{ label: 'Black box and kill switch guide', href: '/help/#robotics-blackbox' }],
        meta: 'Shipped - vouch.profiles.robotics.blackbox, PAD-069',
      },
      {
        q: 'What is in a black-box entry, and how is it linked?',
        a: `Each entry carries a sequence number, a timestamp, the event name, the encrypted payload (the blob is nonce, then ciphertext, then authentication tag), a \`prevHash\` linking it to the previous entry, and an \`entryHash\` over its own canonical body. Altering any recorded field breaks \`entryHash\`; reordering breaks \`prevHash\`.`,
        helpLinks: [{ label: 'Black box and kill switch guide', href: '/help/#robotics-blackbox' }],
        meta: 'Shipped - vouch.profiles.robotics.blackbox, PAD-069',
      },
      {
        q: 'Can I stop a robot remotely and prove who issued the stop?',
        a: `Yes. The kill switch is a signed \`KillSwitchCredential\` that names the target robot, the reason, and the issuer. The credential is a permanent, verifiable record of who triggered the stop and over what scope.`,
        helpLinks: [{ label: 'Black box and kill switch guide', href: '/help/#robotics-blackbox' }],
        meta: 'Shipped - vouch.profiles.robotics.blackbox, PAD-068',
      },
      {
        q: 'Can I stop a rogue actor from forging an emergency stop?',
        a: `Yes. Verification of a kill switch can require the issuer DID to be on an attested-authority allowlist. A credential signed by anyone not on the list is rejected, so only an attested authority can trigger a stop that controllers will honor.`,
        meta: 'Shipped - vouch.profiles.robotics.blackbox, PAD-068',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: SCANNABLE PASSPORT
  // =====================================================================
  {
    id: 'robotics-passport',
    audience: 'Robotics: passport',
    title: 'Scannable passport',
    domain: 'robotics',
    items: [
      {
        q: 'Can someone scan a robot to check it is legitimate, offline?',
        a: `Yes. The passport is a signed \`RobotPassport\` encoded into a \`vouch-passport:\` URI for a QR code or NFC tag, so a scanner verifies the signature locally with no network call. It surfaces the robot's owner, authorized actions, certification, and current standing.`,
        helpLinks: [{ label: 'Passport guide', href: '/help/#robotics-passport' }],
        meta: 'Shipped - vouch.profiles.robotics.passport, PAD-070',
      },
      {
        q: 'What happens if a passport is expired, suspended, or decommissioned?',
        a: `An expired passport fails verification outright. A suspended or decommissioned passport still verifies cryptographically, but its status is surfaced in the result, so the scanner can refuse cooperation rather than treating a withdrawn robot as silently inactive.`,
        helpLinks: [{ label: 'Passport guide', href: '/help/#robotics-passport' }],
        meta: 'Shipped - vouch.profiles.robotics.passport, PAD-070',
      },
      {
        q: 'What is inside the vouch-passport URI?',
        a: `The multibase bytes of the JCS-canonical passport credential, behind the \`vouch-passport:\` scheme. The encoding is deterministic, so a passport encoded in one language decodes and verifies in another, and a reader needs only the issuer's public key to check it, no network and no lookup.`,
        meta: 'Shipped - vouch.profiles.robotics.passport, PAD-070',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: LIVING TRUST HEARTBEAT
  // =====================================================================
  {
    id: 'robotics-liveness',
    audience: 'Robotics: living trust',
    title: 'Living trust heartbeat',
    domain: 'robotics',
    items: [
      {
        q: 'How does a robot keep its trust alive over time?',
        a: `It periodically self-signs a \`RobotHeartbeatCredential\` carrying a motion digest of what it physically did over the interval, plus whether it stayed inside its \`PhysicalCapabilityScope\`. \`is_live\` treats the robot as trusted only while a fresh and in-envelope heartbeat exists, so a robot that goes dark or steps outside its limits loses trust automatically. This inverts "trusted until revoked" to "untrusted until renewed" for a physical machine.`,
        helpLinks: [{ label: 'Living trust guide', href: '/help/#robotics-liveness' }],
        meta: 'Shipped - vouch.profiles.robotics.liveness',
      },
      {
        q: 'What is in the motion digest?',
        a: `Plain aggregates over the interval: the sample count, peak force in newtons, peak speed in m/s, peak speed while a human was near, a count of zone breaches, the total breach count, and a \`withinEnvelope\` flag. A \`MotionCollector\` records each commanded motion and checks it against the signed scope to count breaches.`,
        helpLinks: [{ label: 'Living trust guide', href: '/help/#robotics-liveness' }],
        meta: 'Shipped - vouch.profiles.robotics.liveness',
      },
      {
        q: 'Why is a breach treated as loss of trust even when the heartbeat is fresh?',
        a: `\`is_live\` requires both freshness and conformance. A recent heartbeat whose digest reports a breach returns not-live, so a robot that exceeded its force, speed, near-human, or zone limits is untrusted until it is brought back inside its envelope, regardless of how recently it checked in.`,
        meta: 'Shipped - vouch.profiles.robotics.liveness',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: CREDENTIAL REVOCATION
  // =====================================================================
  {
    id: 'robotics-revocation',
    audience: 'Robotics: revocation',
    title: 'Credential revocation',
    domain: 'robotics',
    items: [
      {
        q: 'How do I revoke one robot credential without killing the whole robot?',
        a: `Attach a BitstringStatusList \`credentialStatus\` entry with \`attach_credential_status\`, publish the status list, and flip the bit to revoke. \`check_credential_status\` then reports whether that specific capability, provenance, or identity credential is revoked, leaving the robot's other credentials valid.`,
        helpLinks: [{ label: 'Revocation guide', href: '/help/#robotics-revocation' }],
        meta: 'Shipped - vouch.profiles.robotics.revocation',
      },
      {
        q: 'How do I kill a compromised or captured robot entirely?',
        a: `A robot DID is an ordinary DID, so the existing \`RevocationRegistry\` revokes it at the DID level and the \`.well-known\` distribution path carries the kill to verifiers. Vouch re-exports the registry from \`vouch.profiles.robotics\` so the robot and agent revocation paths are the same.`,
        helpLinks: [{ label: 'Revocation guide', href: '/help/#robotics-revocation' }],
        meta: 'Shipped - vouch.profiles.robotics.revocation',
      },
      {
        q: 'How is revocation different from the kill switch?',
        a: `The kill switch is an immediate emergency stop for a running robot. Revocation invalidates credentials so future verification fails. They are complementary: stop the robot now with the kill switch, and revoke its credentials so it cannot be trusted again later.`,
        meta: 'Shipped - vouch.profiles.robotics.revocation',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: ACCOUNTABLE SAFETY RECORD
  // =====================================================================
  {
    id: 'robotics-safety-record',
    audience: 'Robotics: safety record',
    title: 'Accountable safety record',
    domain: 'robotics',
    items: [
      {
        q: 'How does a robot carry a trustworthy safety history?',
        a: `Every safety-relevant event (incident, near-miss, manual override, kill-switch trigger, envelope breach) is appended to a hash-linked \`SafetyEventLog\` with a severity band. The chain is tamper-evident, so no event can be altered or removed without detection, and \`verify_safety_log\` confirms the chain is intact.`,
        helpLinks: [{ label: 'Safety record guide', href: '/help/#robotics-safety-record' }],
        meta: 'Shipped - vouch.profiles.robotics.safety_record',
      },
      {
        q: 'What is the portable safety record?',
        a: `A signed \`RobotSafetyRecordCredential\` that summarizes a stretch of the ledger into counts by event type and by severity, the period covered, and the ledger head hash that anchors the summary. It travels with the robot across owners, insurers, and regulators as one verifiable artifact.`,
        helpLinks: [{ label: 'Safety record guide', href: '/help/#robotics-safety-record' }],
        meta: 'Shipped - vouch.profiles.robotics.safety_record',
      },
      {
        q: 'Can a robot hide an incident from its safety record?',
        a: `Not without detection. The summary is anchored to the ledger head hash, and the ledger is an append-only hash chain, so altering or dropping an event breaks the chain and changes the head, which no longer matches the signed summary.`,
        meta: 'Shipped - vouch.profiles.robotics.safety_record',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: PERCEPTION PROVENANCE
  // =====================================================================
  {
    id: 'robotics-perception',
    audience: 'Robotics: perception',
    title: 'Perception provenance',
    domain: 'robotics',
    items: [
      {
        q: 'Can a robot prove what its cameras and lidar actually saw?',
        a: `Yes. At capture, the robot signs a \`PerceptionProvenanceCredential\` binding the frame's hash, the sensor id, the modality, and the capture time to its DID. A verifier that holds the frame recomputes its hash and checks it matches, so a substituted or edited frame is detectable.`,
        helpLinks: [{ label: 'Perception provenance guide', href: '/help/#robotics-perception' }],
        meta: 'Shipped - vouch.profiles.robotics.perception',
      },
      {
        q: 'How is the sequence of frames kept tamper-evident?',
        a: `Each frame's provenance record is hash-linked to the previous one in a \`PerceptionLog\`, the same append-only chain the black box uses. Altering or dropping a frame breaks the chain, and \`verify_perception_log\` detects it. An attestation can carry the chain head to anchor a whole segment of frames.`,
        helpLinks: [{ label: 'Perception provenance guide', href: '/help/#robotics-perception' }],
        meta: 'Shipped - vouch.profiles.robotics.perception',
      },
      {
        q: 'Are the raw frames stored in the credential?',
        a: `No. Only the frame hash and the metadata are carried, so the log stays small and the raw sensor data lives wherever the deployment keeps it. The hash is enough to prove, later, that a given frame is the one the robot attested.`,
        meta: 'Shipped - vouch.profiles.robotics.perception',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: OFFLINE DELEGATION LEASE
  // =====================================================================
  {
    id: 'robotics-lease',
    audience: 'Robotics: offline lease',
    title: 'Offline delegation lease',
    domain: 'robotics',
    items: [
      {
        q: 'How does a robot act safely where there is no connectivity?',
        a: `An authority issues a \`DelegationLeaseCredential\` that bounds what the robot may physically do, a force, speed, near-humans, and zone scope, for a fixed short window. The robot verifies the signature, that the window is current, and that a proposed action fits the scope, all offline with no network call.`,
        helpLinks: [{ label: 'Offline lease guide', href: '/help/#robotics-lease' }],
        meta: 'Shipped - vouch.profiles.robotics.lease',
      },
      {
        q: 'How does this work across vendors?',
        a: `Leases nest, and each sub-grant can only narrow the one above it. A vendor leases to an integrator, the integrator to an operator, the operator to the robot, and every link is verifiable and bounded. \`verify_delegation_lease\` checks that a child lease attenuates its parent, so no link can widen authority.`,
        helpLinks: [{ label: 'Offline lease guide', href: '/help/#robotics-lease' }],
        meta: 'Shipped - vouch.profiles.robotics.lease',
      },
      {
        q: 'What stops an expired lease from being used?',
        a: `Verification checks the window: a lease that has expired or is not yet valid fails. Because leases are short-lived by design, the exposure from a compromised or stale lease is bounded to its window.`,
        meta: 'Shipped - vouch.profiles.robotics.lease',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: DISCONNECTED EDGE (SPACE & TACTICAL)
  // =====================================================================
  {
    id: 'robotics-disconnected',
    audience: 'Robotics: disconnected edge',
    title: 'Trust at the disconnected edge, including space',
    domain: 'robotics',
    items: [
      {
        q: 'Can two spacecraft (or any disconnected robots) establish trust with no connection to Earth?',
        a: `Yes. A Vouch credential is self-contained: verifying it needs the issuer's public key, not a live registry, so two nodes that hold each other's trust anchors can authenticate and exchange authority entirely offline. The three-message robot-to-robot handshake, the delegation lease, the scannable passport, and signed perception provenance all run with no network call. Space (a satellite, a lunar rover, a probe) is the most demanding case; the same mechanism serves a robot in a mine, a tunnel, or under water.`,
        helpLinks: [{ label: 'Disconnected-edge guide', href: '/help/#robotics-disconnected' }, { label: 'Offline lease guide', href: '/help/#robotics-lease' }],
        meta: 'Shipped - vouch.profiles.robotics (handshake, lease, passport, perception)',
      },
      {
        q: 'Isn’t the point that nodes discover each other with no prior configuration?',
        a: `Not quite, and it is important to be honest about this. Offline trust is *enabled* by distributing trust anchors during a contact window, not by removing that step. There is no trust with no prior root, so "spontaneous discovery with zero configuration" is a myth: the trust anchors are the configuration, and they must be synced at some point. What Vouch removes is the *live* round trip at decision time, not the one-time provisioning.`,
        meta: 'Design note',
      },
      {
        q: 'How does a disconnected node handle revocation if it cannot fetch a live status list?',
        a: `It weighs the age of its last-synced revocation snapshot against the consequence of the action, using \`vouch.status.list.evaluate_freshness\`, and fails closed when the view is too old. A telemetry beacon tolerates a 30-day-old snapshot; a physical maneuver does not (a 1-hour default budget). An unknown tier, an expired or malformed snapshot, or no snapshot at all all fail closed for anything above routine, and a *known* revocation always denies. A complementary presenter-side proof of freshness (a relay-issued token bound to a monotonic network epoch) is specified too.`,
        helpLinks: [{ label: 'Disconnected-edge guide', href: '/help/#robotics-disconnected' }, { label: 'Revocation guide', href: '/help/#robotics-revocation' }],
        meta: 'Shipped - vouch.status.list.evaluate_freshness; spec docs/dtn-bounded-staleness-revocation.md',
      },
      {
        q: 'Is this a space-only feature?',
        a: `No. Space is simply the extreme instance of a general disconnected-robotics capability. The same offline primitives and bounded-staleness revocation help a warehouse robot that lost Wi-Fi, an autonomous ocean glider, or mining equipment deep underground. There is a runnable example (\`examples/disconnected_exchange_demo.py\`) that completes the whole offline exchange over a simulated high-latency link with the socket layer disabled, so offline-ness is proven, not asserted.`,
        meta: 'Shipped - examples/disconnected_exchange_demo.py',
      },
      {
        q: 'Which disconnected-edge primitives ship today?',
        a: `The full set (disclosed as PAD-106 to PAD-124) ships as open-layer modules: presenter freshness tokens and graded trust decay (\`vouch.profiles.robotics.freshness\`), channel-geometry proof of presence (\`presence\`), ephemeris-scoped authority (\`geoscope\`), swarm-consensus quarantine, quorum-of-orbits trust anchoring and offline threshold key continuity (\`quorum_trust\`), conditional dead-man revocation and a carried validity witness (\`dtn_revocation\`), triangulated proof-of-location, kinematic-plausibility filtering and narrow-beam presence (\`localization\`), attested time-quality, a connectivity-scaled autonomy envelope and integrity-risk narrowing (\`edge_trust\`), Byzantine sensor agreement and a mutual-attestation mesh (\`perception_consensus\`), and DTN Bundle Protocol custody binding (\`bundle\`). Each is an eddsa-jcs-2022 credential or a deterministic verifier predicate; the hardware acquisition (ranging, TPM, orbital propagators) is left to the platform through a hardware seam (\`vouch.profiles.robotics.hardware\`) of typed sensor interfaces, simulated reference implementations, and capture adapters. Two predicates ship production algorithms: kinematic plausibility does real two-body orbital propagation, and the carried non-revocation witness uses a dynamic sparse-Merkle accumulator.`,
        helpLinks: [{ label: 'Disconnected-edge guide', href: '/help/#robotics-disconnected' }],
        meta: 'Shipped - vouch.profiles.robotics (freshness, presence, geoscope, quorum_trust, dtn_revocation, localization, edge_trust, perception_consensus, bundle, hardware)',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: PHYSICAL QUORUM
  // =====================================================================
  {
    id: 'robotics-quorum',
    audience: 'Robotics: physical quorum',
    title: 'Physical quorum',
    domain: 'robotics',
    items: [
      {
        q: 'Can I require more than one approval before a robot does something dangerous?',
        a: `Yes. A physical quorum is a cryptographic two-person rule: a high-consequence action is authorized only when at least M of an attested set of N approvers have each signed an approval over the same action. \`verify_action_authorization\` counts the distinct valid approvers and authorizes only when the threshold is met.`,
        helpLinks: [{ label: 'Physical quorum guide', href: '/help/#robotics-quorum' }],
        meta: 'Shipped - vouch.profiles.robotics.physical_quorum',
      },
      {
        q: 'Can one approver just sign twice to reach the threshold?',
        a: `No. The verifier counts DISTINCT approvers, so a single approver counts once no matter how many approvals it submits. Approvals from outside the attested approver set, for a different action, or carrying a reject decision are all ignored.`,
        helpLinks: [{ label: 'Physical quorum guide', href: '/help/#robotics-quorum' }],
        meta: 'Shipped - vouch.profiles.robotics.physical_quorum',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: LIFECYCLE AND DECOMMISSIONING
  // =====================================================================
  {
    id: 'robotics-lifecycle',
    audience: 'Robotics: lifecycle',
    title: 'Lifecycle and decommissioning',
    domain: 'robotics',
    items: [
      {
        q: 'How do I prove a robot changed hands legitimately when it is resold?',
        a: `The current owner signs a \`RobotOwnershipTransferCredential\` handing the robot to the new owner. Linking each transfer to the previous one forms a chain of custody, and \`verify_custody_chain\` checks that every link's new owner matches the next link's seller and that only the current owner could sign each transfer.`,
        helpLinks: [{ label: 'Lifecycle guide', href: '/help/#robotics-lifecycle' }],
        meta: 'Shipped - vouch.profiles.robotics.lifecycle',
      },
      {
        q: 'How does a robot rotate its key without losing its history?',
        a: `The robot's current key signs a \`RobotKeyRotationCredential\` that authorizes the new key. Because the old key vouches for the new one, anyone who trusted the old key can follow \`verify_key_history\` to the current key, for a routine rotation or after a compromise.`,
        helpLinks: [{ label: 'Lifecycle guide', href: '/help/#robotics-lifecycle' }],
        meta: 'Shipped - vouch.profiles.robotics.lifecycle',
      },
      {
        q: 'What happens when a robot is retired?',
        a: `An owner or authority signs a \`RobotDecommissionCredential\` recording the reason and final disposition. After that, a verifier should refuse to trust the robot. With a trusted-authority set, only an attested authority can retire it.`,
        meta: 'Shipped - vouch.profiles.robotics.lifecycle',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: REGULATORY CONFORMANCE
  // =====================================================================
  {
    id: 'robotics-conformance',
    audience: 'Robotics: conformance',
    title: 'Regulatory conformance',
    domain: 'robotics',
    items: [
      {
        q: 'Can I check a robot against a safety regulation automatically?',
        a: `Yes. A conformance profile maps the robot's credentials to the clauses of a regulation, and \`check_conformance(credentials, profile_id)\` returns a report saying which clauses the presented credentials satisfy, each one cited. Built-in reference profiles cover ISO 10218-1/-2, ISO/TS 15066, the EU Machinery Regulation 2023/1230, the EU AI Act high-risk requirements, and UL 3300.`,
        helpLinks: [{ label: 'Conformance guide', href: '/help/#robotics-conformance' }],
        meta: 'Shipped - vouch.profiles.robotics.conformance',
      },
      {
        q: 'How does an auditor consume the result?',
        a: `The robot, its owner, or an assessing authority signs a \`RobotConformanceAttestation\` with \`build_conformance_attestation\`. It embeds the report and binds it by digest, so an auditor verifies the signature and the digest with \`verify_conformance_attestation\` and knows the report was not altered.`,
        meta: 'Shipped - vouch.profiles.robotics.conformance',
      },
      {
        q: 'Are the built-in profiles legal advice?',
        a: `No. The profiles are a reference crosswalk to make conformance verifiable in the open. A deployment confirms each mapping against the current text of the regulation for its market before relying on it.`,
        meta: 'Shipped - vouch.profiles.robotics.conformance',
      },
      {
        q: 'How do I know the clause numbers in a profile are right?',
        a: `The report tells you. Every requirement declares the provenance of its clause reference, and the report totals them under \`citations\`: \`verified-primary\` means the clause text was read from the official published source, \`unverified-secondary\` means the clause number comes from secondary sources rather than the standard or Official Journal itself, and \`descriptive\` means the entry names a topic an assessor cannot look up. No built-in requirement is verified-primary today, because the ISO standards and UL 3300 are paywalled and the EU texts were read from a third-party reproduction; the four UL 3300 entries are descriptive. The summary travels inside the signed attestation, so a CONFORMS result never implies more authority over the regulation than its sources give it.`,
        meta: 'Shipped - vouch.profiles.robotics.conformance',
      },
      {
        q: 'Does CONFORMS mean my robot is compliant?',
        a: `No. CONFORMS means the evidence covers the clauses this profile maps, which is a weaker claim than compliance with the regulation. It is not a certification and does not authorise CE marking; it produces evidence a conformity-assessment process can consume. A notified body's reading of the regulation governs.`,
        meta: 'Shipped - vouch.profiles.robotics.conformance',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: POST-QUANTUM
  // =====================================================================
  {
    id: 'robotics-pq',
    audience: 'Robotics: post-quantum',
    title: 'Post-quantum signing',
    domain: 'robotics',
    items: [
      {
        q: 'Why do robot credentials need post-quantum signatures?',
        a: `A robot fielded today runs for ten to twenty years, longer than classical Ed25519 is expected to stay safe. A robot identity signed now could be forged once a quantum computer arrives. Signing robot credentials under the post-quantum profile, where the credential carries an \`eddsa-jcs-2022\` proof and an \`mldsa44-jcs-2024\` proof over the same document, keeps them unforgeable across the robot's whole service life. Use \`sign_pq\` to sign.`,
        helpLinks: [{ label: 'Post-quantum guide', href: '/help/#robotics-pq' }],
        meta: 'Shipped - vouch.profiles.robotics.pq',
      },
      {
        q: 'Do I have to migrate every robot at once?',
        a: `No. \`verify_robot_credential\` accepts a classical proof or a post-quantum proof set and detects which from the credential, so a fleet moves to post-quantum gradually while the classical credentials already in the field keep verifying. \`migrate_to_pq\` re-signs a fielded robot's classical credential under a post-quantum key when you are ready.`,
        meta: 'Shipped - vouch.profiles.robotics.pq',
      },
      {
        q: 'Does a verifier need the post-quantum key?',
        a: `To verify a post-quantum credential, yes: pass the ML-DSA-44 public key (raw bytes or a multikey) to \`verify_pq\` or \`verify_robot_credential\`. Both the classical proof and the post-quantum proof must validate for the credential to pass.`,
        meta: 'Shipped - vouch.profiles.robotics.pq',
      },
      {
        q: 'Can I verify a robot credential from .NET, Java, Swift, or C++?',
        a: `Yes. The reference SDKs (Python, TypeScript, Go, Rust) carry the full robotics surface, and the C, C++, .NET, JVM, and Swift wrappers expose a curated consumer surface over the same core: verify a robot credential (classical or post-quantum, auto-detected), mint and verify identity, conformance, passport, action check, and post-quantum sign. In .NET, JVM, and Swift these are a \`VouchRobotics\` class; in C++ a \`vouch::robotics\` namespace. Output is byte-identical across languages.`,
        meta: 'Shipped - C, C++, .NET, JVM, Swift',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: CROSS-EMBODIMENT CONTINUITY
  // =====================================================================
  {
    id: 'robotics-embodiment',
    audience: 'Robotics: embodiment',
    title: 'Cross-embodiment continuity',
    domain: 'robotics',
    items: [
      {
        q: 'Can one AI agent move between robot bodies and stay accountable?',
        a: `Yes. An embodiment credential binds the agent (a mind with its own identity) to a specific body and that body's hardware root for a period, signed by the agent's own key. Linking each embodiment to the previous one forms a continuity chain that \`verify_continuity_chain\` walks to confirm the same accountable agent persisted across bodies, re-binding to each body's hardware root. It is the inverse of the ownership custody chain: there one body passes between owners, here one mind passes between bodies.`,
        helpLinks: [{ label: 'Cross-embodiment guide', href: '/help/#robotics-embodiment' }],
        meta: 'Shipped - vouch.profiles.robotics.embodiment',
      },
      {
        q: 'How do you stop the same agent running on two bodies at once?',
        a: `\`check_no_fork\` confirms no two embodiments place the agent in different bodies with overlapping active time windows. A clean handover sets one body's window to end where the next begins, so there is no overlap; two bodies active at the same time is reported as a fork.`,
        meta: 'Shipped - vouch.profiles.robotics.embodiment',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: PHYSICAL CUSTODY HANDOFF
  // =====================================================================
  {
    id: 'robotics-custody',
    audience: 'Robotics: custody',
    title: 'Physical custody handoff',
    domain: 'robotics',
    items: [
      {
        q: 'Can I trace who held a physical item across humans and robots?',
        a: `Yes. Each handoff is a \`CustodyHandoffCredential\` signed by the receiver accepting custody of a task or object from a releasing actor, who may be a person or a robot. Linking each handoff (each receiver becomes the next releaser) forms a chain \`verify_handoff_chain\` walks, and \`holder_at\` returns who held the task at a given time, so a physical-world incident traces to the exact hop and actor.`,
        helpLinks: [{ label: 'Custody handoff guide', href: '/help/#robotics-custody' }],
        meta: 'Shipped - vouch.profiles.robotics.custody',
      },
      {
        q: 'If an item is damaged in transit, can I tell which hop it happened in?',
        a: `Yes. Each handoff can attest the condition of the item as received. \`locate_condition_change\` finds the first hop where the condition differs from the previous one and names the holder who was responsible while it changed, so damage or loss localizes to a specific actor rather than the whole route.`,
        meta: 'Shipped - vouch.profiles.robotics.custody',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: INFRASTRUCTURE ACCESS
  // =====================================================================
  {
    id: 'robotics-access',
    audience: 'Robotics: access',
    title: 'Infrastructure access',
    domain: 'robotics',
    items: [
      {
        q: 'How does a robot open a door or use an elevator without a shared secret?',
        a: `The infrastructure operator issues an \`InfrastructureAccessGrant\` with \`build_access_grant\`, naming the resource (a door, elevator, charger, or machine), the permitted operations, an optional zone, and a time window, signed by the operator. The robot presents an \`InfrastructureAccessRequest\` for one operation, signed by its own key. The resource runs \`authorize_access\` offline: it allows the operation only when the grant verifies under the operator key and is in window, the request verifies under the robot key, the grant and request name the same robot and resource, and the operation is one the grant permits. No shared secret and no live call to a server.`,
        helpLinks: [{ label: 'Infrastructure access guide', href: '/help/#robotics-access' }],
        meta: 'Shipped - vouch.profiles.robotics.access',
      },
      {
        q: 'Can I hand a robot a narrower slice of access than I hold?',
        a: `Yes. \`attenuates_grant\` confirms a sub-grant only narrows what it inherits: the same resource, a subset of the operations, and the same zone. A grant can be passed down the chain and checked at each step so no one widens it, and because the grant and the matching request are both signed, the pair is a tamper-evident, attributable record of exactly what access was used and when.`,
        meta: 'Shipped - vouch.profiles.robotics.access',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: FUSED-SENSOR PROVENANCE
  // =====================================================================
  {
    id: 'robotics-fusion',
    audience: 'Robotics: fusion',
    title: 'Fused-sensor provenance',
    domain: 'robotics',
    items: [
      {
        q: 'A robot acts on fused sensor data, not one frame. Can I prove where a fused result came from?',
        a: `Yes. \`build_fused_attestation\` signs a \`FusedPerceptionAttestation\` that binds the hash of the fused output (a world model, an occupancy grid, or a pose) to the ordered list of input frame hashes and the fusion method that produced it. \`verify_fused_attestation\` checks the robot's proof and reproduces a digest over the listed inputs, so the attestation commits to exactly those inputs and that output, and a manipulated fusion result no longer matches.`,
        helpLinks: [{ label: 'Fused-sensor provenance guide', href: '/help/#robotics-fusion' }],
        meta: 'Shipped - vouch.profiles.robotics.fusion',
      },
      {
        q: 'Can I tell if a fused result quietly dropped or swapped one of its input frames?',
        a: `Yes. \`verify_fusion_inputs\` checks every input frame the attestation names against the robot's signed perception log and returns any that were never recorded, so a dropped or substituted fused input is named rather than hidden. Because the input digest is signed, adding, removing, or reordering an input also changes the digest and breaks verification.`,
        meta: 'Shipped - vouch.profiles.robotics.fusion',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: WEAR AND DEGRADATION
  // =====================================================================
  {
    id: 'robotics-wear',
    audience: 'Robotics: wear',
    title: 'Wear and degradation',
    domain: 'robotics',
    items: [
      {
        q: 'A robot wears out over its life. Can it prove its own degradation?',
        a: `Yes. \`build_wear_attestation\` signs a \`RobotWearAttestation\` carrying a normalized wear level (0 for as-new, 1 for fully worn) and optional detailed metrics like actuator wear, calibration drift, and cycle count, bound to the robot's identity. Linking each attestation to the previous one by its proof forms a hash-linked history \`verify_wear_chain\` walks, so the way a robot degraded over its life is tamper-evident.`,
        helpLinks: [{ label: 'Wear and degradation guide', href: '/help/#robotics-wear' }],
        meta: 'Shipped - vouch.profiles.robotics.wear',
      },
      {
        q: 'Can a worn robot automatically operate inside tighter limits?',
        a: `Yes. \`attenuate_for_wear\` derives a physical capability scope whose force and speed caps are scaled down by the wear level, and the result is a valid attenuation of the original scope, so the same attenuation check the rest of Vouch uses accepts it. A robot at 25 percent wear runs on a scope with three-quarters of its original caps, verifiably narrower than the limit it shipped with.`,
        meta: 'Shipped - vouch.profiles.robotics.wear',
      },
    ],
  },

  // =====================================================================
  // ROBOTICS: BYSTANDER CONSENT
  // =====================================================================
  {
    id: 'robotics-consent',
    audience: 'Robotics: consent',
    title: 'Bystander consent',
    domain: 'robotics',
    items: [
      {
        q: 'A robot with cameras records people in public. Can it prove it had a basis to?',
        a: `Yes. \`build_consent_evidence\` signs a \`BystanderConsentEvidence\` credential that binds a capture, named only by its hash, to a consent basis: an explicit token, posted notice, a legitimate interest, or a redaction the robot applied. It stores only hashes and the basis, never an image or anyone's identifying data, so the record is verifiable without retaining biometrics. \`verify_consent_evidence\` checks the robot's proof, that the basis is one an interoperable verifier accepts, and, when given the raw capture, that its hash matches.`,
        helpLinks: [{ label: 'Bystander consent guide', href: '/help/#robotics-consent' }],
        meta: 'Shipped - vouch.profiles.robotics.consent',
      },
      {
        q: 'If a person consents to being recorded, can that consent be reused for other footage?',
        a: `No, and that is the point. \`build_consent_token\` has the bystander sign over the hash of the one capture and the robot's DID, so \`verify_consent_token\` accepts it only for that capture and that robot. A token given for one recording cannot be replayed against another. The evidence commits to its tokens by their proof value, so an explicit-consent record names exactly which consents cover the capture without embedding anyone's identity.`,
        meta: 'Shipped - vouch.profiles.robotics.consent',
      },
    ],
  },
  {
    id: 'robotics-halos',
    audience: 'Robotics: Halos evidence',
    title: 'Safety-evidence for a certified stack',
    domain: 'robotics',
    items: [
      {
        q: 'A robot runs a certified safety stack like NVIDIA Halos. Can it prove what it actually did?',
        a: `Yes. A safety certification shows a robot's stack is safe by design, it does not record what a specific robot did. \`SafetyEventRecorder\` captures the safety-event stream, the safety monitor, event integrator, decision maker, and sensor pipeline, plus emergency stops and operator actions, into the tamper-evident encrypted black-box. \`build_safety_evidence\` has the robot sign a \`HalosSafetyEvidenceCredential\` that seals the black-box head and entry count and binds them to the robot's identity and the certified stack elements it ran on.`,
        helpLinks: [{ label: 'Halos safety-evidence guide', href: '/help/#robotics-halos' }],
        meta: 'Shipped - vouch.profiles.robotics.halos',
      },
      {
        q: 'Can someone check that record without being able to read what the robot captured?',
        a: `Yes. \`verify_safety_evidence\` confirms the record is unaltered, has not been truncated or extended since it was sealed, is attributable to that robot, and is tied to the named certified configuration, all from the encrypted entries and without the black-box key. Only a holder of the key can open the payloads, so a certifier or an insurer verifies the record while its contents stay confidential.`,
        meta: 'Shipped - vouch.profiles.robotics.halos',
      },
    ],
  },
  {
    id: 'robotics-evidence-pack',
    audience: 'Robotics: evidence pack',
    title: 'Regulatory evidence pack',
    domain: 'robotics',
    items: [
      {
        q: 'A regulator asks how our robot meets the EU AI Act. Can Vouch turn its credentials into evidence?',
        a: `Yes. A robot assembles the credentials it already holds, hardware-rooted identity, model provenance, physical capability scope, a safety record over its tamper-evident ledger, a heartbeat carrying a motion digest, and perception provenance, and \`check_conformance\` maps that set onto all five built-in profiles: the EU AI Act high-risk requirements, ISO 10218, ISO/TS 15066, the EU Machinery Regulation 2023/1230, and UL 3300. The report cites each clause and says CONFORMS or names the exact gap, for example a missing motion digest fails ISO/TS 15066 continuous monitoring. An assessor then signs one point-in-time conformance attestation per profile with \`build_conformance_attestation\`, and an auditor or notified body verifies it offline with \`verify_conformance_attestation\`.`,
        helpLinks: [{ label: 'Regulatory evidence pack guide', href: '/help/#robotics-evidence-pack' }],
        meta: 'Shipped - examples/robotics_ai_act_evidence_pack.py',
      },
      {
        q: 'Which languages can produce and verify the evidence pack?',
        a: `The full producer-and-verify flow ships in Python (\`examples/robotics_ai_act_evidence_pack.py\`), TypeScript, Go, and the Rust core, and all four reproduce the same report digests byte for byte. The Swift, JVM, .NET, and C++ wrappers cover the verify side through their curated surface: \`check_conformance\`, \`build_conformance_attestation\`, and \`verify_conformance_attestation\`, driven in each wrapper's verify-side example against the shared interop vector.`,
        meta: 'Shipped - examples/robotics_ai_act_evidence_pack.py',
      },
    ],
  },
  {
    id: 'robotics-vla-loop',
    audience: 'Robotics: VLA loop',
    title: 'VLA accountability loop',
    domain: 'robotics',
    items: [
      {
        q: 'We are putting a VLA model like Gemini Robotics ER 2 in control of a robot. How do we keep it accountable?',
        a: `Compose three primitives into one control loop. Provenance on load: before autonomy is enabled, the robot verifies the signed \`ModelProvenanceAttestation\` for the exact weights, safety policy, and config it is about to run, no verified provenance, no autonomy. Pre-actuation scope gate: every action the planner proposes is checked with \`check_physical_action\` against the robot's signed \`PhysicalCapabilityScope\`, so an over-speed motion near a human or a move outside an allowed zone is denied before it is attempted, with the reason recorded. Tamper-evident black box: every decision, allowed or denied, is appended to the encrypted, hash-linked \`BlackBoxLog\`, and \`verify_blackbox_chain\` proves after the fact that no decision was altered or removed.`,
        helpLinks: [{ label: 'VLA accountability loop guide', href: '/help/#robotics-vla-loop' }],
        meta: 'Shipped - examples/robotics_vla_accountability_loop.py',
      },
      {
        q: 'Does the planner or the model have to cooperate for the gate to work?',
        a: `No. The gate sits between the planner and the actuators and evaluates the proposed action against the signed scope, so it needs nothing from the model: a denied action simply never actuates. That is the point of putting the bound in a credential rather than a prompt, the limit is cryptographically attributable to whoever signed the scope, the check is deterministic, and the black-box record of each denial is evidence the gate ran. The same loop runs in Python, TypeScript, Go, and Rust (\`examples/robotics_vla_accountability_loop.py\` and its ports), with the scope-gate verify side exposed as \`check_action\` in the Swift, JVM, .NET, and C++ wrappers.`,
        meta: 'Shipped - examples/robotics_vla_accountability_loop.py',
      },
    ],
  },

  // =====================================================================
  // FOR DEVELOPERS
  // =====================================================================
  {
    id: 'developers',
    audience: 'Building with Vouch',
    title: 'Adding Vouch to your code',
    items: [
      {
        q: 'What is the fastest way to add Vouch to my agent?',
        a: `One line. Run \`vouch init --yes\` once to provision an identity, then wrap your tools:

\`\`\`python
from vouch import sign_tools

agent.tools = sign_tools([charge_invoice, send_email])
\`\`\`

Every tool call is now signed in Python before it runs. With no identity saved, the call runs unsigned with a warning, so a missing identity never stops the agent. There is no prompt to write and nothing for the model to remember, and identity is resolved automatically from the keystore \`vouch init\` wrote (or from \`VOUCH_KEY\`), so agent code needs no key plumbing. \`sign_tools\` works for plain functions and for CrewAI, LangChain, LangGraph, AutoGen, AutoGPT, Vertex AI, Google, OpenAI and ADK tools, and it signs sync and async tools alike, with each call's arguments bound by name. Pass \`on_signed=\` to receive each credential as it is signed. For decorator frameworks you can also call \`<framework>.autosign()\` to sign every tool framework-wide. Verify on the receiving side with \`vouch.verify(credential)\`, or put a guard in front of the receiving side: \`RouteGuard\` for a FastAPI endpoint, or \`guard.check(credential, Call(...))\` anywhere else.`,
        helpLinks: [{ label: 'Integrations', href: '/help/#integrations' }],
        meta: 'Shipped v1.6.x',
      },
      {
        q: 'What is the fastest way to start using Vouch?',
        a: `On Linux or macOS, one line installs the \`vouch\` command (on Windows, use \`pip install vouch-protocol\`):

\`\`\`bash
curl -fsSL https://vouch-protocol.org/install.sh | sh
\`\`\`

Then run \`vouch\` with no arguments and pick from a short menu: sign your git commits (a verified badge on GitHub), or give an agent its own identity. For a full agent setup with recommended defaults and no questions, run \`vouch onboard --quick\`, which writes a working identity, a policy file (\`vouch-policy.json\`), a verifier, and a heartbeat config in one command.`,
        helpLinks: [{ label: 'Getting started', href: '/help/#quickstart-python' }],
      },
      {
        q: 'Which languages have Vouch SDKs?',
        a: `One canonical Rust core does the cryptography once, and every language is a thin wrapper over it, so a credential signed on any platform verifies on every other, byte for byte (JCS canonicalization):

- **Python**: \`pip install vouch-protocol\` (the most complete: signer, verifier with async support, guards, policy file, KMS, reputation, revocation, cache, rate-limit, metrics, CLI)
- **TypeScript and Go**: the reference SDKs for Node and for the Identity Sidecar
- **Browser and Node.js (WebAssembly)**: \`npm install @vouch-protocol-official/core-wasm\`
- **.NET**: \`dotnet add package VouchProtocol.Core\`
- **Swift (iOS and macOS)**, **JVM (Java and Kotlin)**, and **C/C++**: native wrappers over the same core
- **HTTP API clients** for the media server (\`vouch media serve\`): \`npm install @vouch-protocol-official/api-client\` or \`pip install vouch-api-client\`

Every implementation passes the same cross-language test vectors at [test-vectors/](https://github.com/vouch-protocol/vouch/tree/main/test-vectors).`,
        helpLinks: [
          { label: 'Python quickstart', href: '/help/#quickstart-python' },
          { label: 'TypeScript quickstart', href: '/help/#quickstart-typescript' },
          { label: 'Go sidecar quickstart', href: '/help/#quickstart-go' },
        ],
        meta: 'Shipped v1.6.0',
      },
      {
        q: 'How do I sign a credential in Python?',
        a: `Build a signer from your identity, then pass the intent directly to \`sign\`:

\`\`\`python
from vouch import Signer, generate_identity

keys = generate_identity("agent.example.com")
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

signed = signer.sign(intent={
  "action": "submit_claim",
  "target": "claim:HC-001",
  "resource": "https://insurance.example.com/claims/HC-001",
}, valid_seconds=300)
\`\`\`

The \`signed\` dict has a \`proof\` object with a \`proofValue\` (z-base58 encoded Ed25519 signature) and verification metadata. To make an agent sign every tool call automatically, use \`sign_tools([...])\` instead (see the question above).`,
        helpLinks: [{ label: 'Full Python quickstart', href: '/help/#quickstart-python' }],
      },
      {
        q: 'How do I sign with the post-quantum profile?',
        a: `Use \`sign_hybrid()\` instead of \`sign()\`. The required \`pqcrypto\` library is bundled with \`vouch-protocol\` by default (since v1.6.0), so nothing else to install:

\`\`\`bash
pip install vouch-protocol
\`\`\`

Then:

\`\`\`python
from vouch import Signer, generate_identity

keys = generate_identity("agent.example.com")
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

signed = signer.sign_hybrid(
  action="submit_claim",
  target="claim:HC-001",
  resource="https://insurance.example.com/claims/HC-001",
)
\`\`\`

To check it, the verifier needs the ML-DSA-44 key as well as the Ed25519 key. A did:web DID lists it in its DID Document. For a local check, pass it: \`vouch.verify(signed, public_key=keys.public_key_jwk, mldsa44_public_key=signer.public_key_mldsa44())\`.

The resulting credential's \`proof\` field is an **array** of two Data Integrity proofs: one with \`cryptosuite: "eddsa-jcs-2022"\` (the classical Ed25519 proof, proofValue in base58btc) and one with \`cryptosuite: "mldsa44-jcs-2024"\` (the post-quantum ML-DSA-44 proof, proofValue in base64url-nopad multibase). Each proof is computed over the same document with only its own proof configuration, so each one verifies on its own, and both must verify for the credential to be accepted.

Credentials issued before this alignment keep verifying: the earlier \`mldsa44-jcs-2026\` identifier and the earlier composite \`hybrid-eddsa-mldsa44-jcs-2026\` proof are both accepted on verification.`,
        helpLinks: [{ label: 'Post-quantum implementation guide', href: '/help/#hybrid-pq' }],
        meta: 'Shipped v1.6.0 - Specification §13.2',
      },
      {
        q: 'How do I verify a credential signed in a different language?',
        a: `You don't need to do anything special. JCS canonicalization guarantees byte-identical signed payloads across languages, so a credential signed in Python verifies correctly in TypeScript or Go (and vice versa).

\`\`\`python
from vouch import Verifier
ok, passport = Verifier.verify(signed) # accepts credentials from any SDK
# in async code: outcome = await Verifier.averify(signed)
\`\`\`

The published test vectors at [test-vectors/hybrid-eddsa-mldsa44/](https://github.com/vouch-protocol/vouch/tree/main/test-vectors/hybrid-eddsa-mldsa44) include a Python-generated signature that is exercised by both the TypeScript and Go test suites.`,
        meta: 'PAD-039 JCS Deterministic Multi-Party Trust State',
      },
      {
        q: 'Do I need to run the Go sidecar?',
        a: `Only if you want the Identity Sidecar pattern, which is the recommended deployment for LLM-driven agents because it keeps the private key out of the LLM context window. If your code never exposes the key to the model (for example, a Python service signing on behalf of an agent), you can sign directly from the Python or TypeScript SDK.

The Go sidecar is also useful for polyglot stacks: it exposes \`POST /sign\` over HTTP, so any language can ask it to sign without having a Vouch SDK installed.

There is one sidecar, the Go \`vouch-sidecar\` binary (\`go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest\`, or the container image \`ghcr.io/vouch-protocol/sidecar\`). \`vouch sidecar\` on the Python command line finds that binary and starts it, with the same flags. It reads a policy file (\`vouch-policy.json\`) whose rules say what it may sign.`,
        helpLinks: [{ label: 'Sidecar deployment guide', href: '/help/#sidecar-deployment' }],
        meta: 'Specification §10 - PAD-003',
      },
      {
        q: 'Who decides how long a signed credential stays valid?',
        a: `The caller does. A request to the sidecar can carry \`validSeconds\` (a whole number above zero), and the credential lasts exactly that long.

Whoever runs the sidecar sets two limits around that choice in the policy file. \`signing.defaultValidity\` (5 minutes unless you change it) is what a caller gets when it does not ask for a duration. \`signing.maxValidity\` (1 hour unless you change it) is the longest a caller may ask for, so a single request cannot mint a credential that outlives its purpose. Change either by editing the policy and restarting the sidecar.

From the command line, \`vouch sign "approve order 42" --valid-for 2h\` sets the validity of a single credential. A verifier applies its own cap too: \`credential.maxLifetime\` in its policy (1 hour by default, never more than 12 hours).`,
        helpLinks: [{ label: 'Sidecar deployment guide', href: '/help/#sidecar-deployment' }],
      },
      {
        q: 'Can my agent read its own signing key from disk?',
        a: `Not if you start it with \`vouch run\`. On Linux, \`vouch run -- python agent.py\` starts the agent inside a fence that the kernel enforces. The agent can reach its workspace, the system folders a program needs to start, and the paths you add. The kernel refuses every other file access, for the agent and for every process it starts.

The Vouch Protocol key store is always outside the fence. So the sidecar keeps the key out of the model's context, and the fence keeps it out of the agent's reach on disk. \`vouch run --plan -- python agent.py\` shows the fence without running anything.

It needs Linux 5.13 or newer and no administrator rights. PAD-136 describes how the kernel can go further and enforce what the agent's signed credential allows.`,
        helpLinks: [{ label: 'Fencing an agent with vouch run', href: '/help/#fenced-run' }],
        meta: 'PAD-003 - PAD-136',
      },
      {
        q: 'How do I verify a delegation chain?',
        a: `Issue the grant with the delegate's DID, then verify the final credential. Each link carries the signed grant it came from, so one call checks the whole chain:

\`\`\`python
import vouch

grant = vouch.delegate(action="submit_claim", target="claim:HC-001", resource="orders",
                       to=agent_did, signer=principal_signer)
# ... the agent signs its action under the grant, then:
ok, passport = vouch.verify(action_credential, trusted_roots=[principal_did])
\`\`\`

\`trusted_roots\` names where a chain may start. With did:key identities it needs nothing hosted, so the whole chain can be issued and checked offline. Name the starting point by its DID, or by a bare domain for a did:web identity (a did:webvh root is always the exact DID). You can also save it once with \`vouch trust <principal DID>\`, which the command-line tools read, or list it under \`trust.roots\` in a service's policy file. A chained credential with no trusted roots is refused, and the message names the chain's root and the \`vouch trust\` command that fixes it.

The verifier walks every link and checks each grant's signature, that it sits under the grant before it, that it names the next delegate, that it is current, that the chain starts at a trusted root, and that no step is broader than the one before it. If any link fails, the whole chain fails with a structured reason such as \`scope_exceeds_parent:resource\`. Grant issuers' keys come from did:key, did:web DID documents, a \`trusted_roots\` map or \`key_resolver=\`. \`vouch.verifier.verify_delegation_chain\` runs the same check on its own. For a did:web chain checked with nothing hosted, pass the keys yourself, for example \`key_resolver={principal_did: principal_key, agent_did: agent_key}.get\`.`,
        helpLinks: [{ label: 'Try a chain with did:key, step by step', href: '/help/#delegation-chains' }],
        meta: 'Specification §9 Delegation Chains',
      },
      {
        q: 'Why does a delegated grant name its parent by a digest?',
        a: `So every grant is tied to its exact parent. The digest is a short fingerprint of the exact grant above it, signature included. A verifier compares the fingerprint with the grant it finds above, and a chain whose grants do not match is refused with \`delegation_parent_mismatch\`.

It also keeps chains small. A grant no longer carries a copy of everything above it. It carries one fingerprint, and the agent that receives it is handed the grant chain, a list of grants with the root first. Each step adds one grant, not a copy of the whole chain. Older chains that embed their parent still verify.`,
        meta: 'Specification §9.2.1 Flat Form',
      },
      {
        q: 'How do I use one identity across my devices without copying my private key?',
        a: `Each device makes its own key and keeps it local. Your root identity signs a scoped grant for each device, and the device signs its actions with its own key, chained under that grant. A verifier ties any action back to the trusted root. The private key never travels between devices.

\`\`\`python
from vouch import Agent
from vouch.identity.fleet import enroll_device, verify_delegated_chain

root = Agent("alice.example")
phone = Agent()  # a did:key minted on the phone
grant = enroll_device(root, device_did=phone.did, action="charge",
                      target="api.bank", resource="https://api.bank/invoices")
action = phone.sign(action="charge", target="api.bank",
                    resource="https://api.bank/invoices/42", parent_credential=grant)
result = verify_delegated_chain([grant, action],
                                trusted_roots={root.did: root.public_key_jwk})
\`\`\`

Lose a device and you revoke it with a \`DeviceRegistry\`; lose the root and you rebuild it from a threshold of Shamir shares with \`split_identity\` and \`recover_identity\`. The shares carry the whole identity: the DID, the Ed25519 key and any further keys such as the post-quantum key, plus a check value. Shares from before this format do not hold the DID, so pass the DID to recover them. Too few shares, a damaged share, or shares from two different backups give a clear error instead of a wrong key. In Go the whole-identity pair is \`signer.SplitBackup\` and \`signer.RecoverBackup\`; the older \`SplitIdentity\` and \`RecoverIdentity\` make seed-only shares. Every SDK (Python, TypeScript, Go, JVM, .NET, C, Swift) exposes the same helpers.`,
        meta: 'Cross-device identity',
        helpLinks: [
          { label: 'See it: enroll and revoke a device', href: '/demos/identity/#enrollment' },
          { label: 'See it: recover a root from Shamir shares', href: '/demos/identity/#recovery' },
        ],
      },
      {
        q: 'Can several people jointly sign one action without any of them holding the full key?',
        a: `Yes, with FROST(Ed25519) threshold signing. A key is split among several custodians so that any threshold of them can sign together, and the full private key never exists whole at any point, not even during signing. The result is a standard Ed25519 signature, so it verifies exactly like any other credential.

\`\`\`python
from vouch import Signer
from vouch.identity import threshold
from vouch.identity.threshold import ThresholdSigner

generated = threshold.generate_key(min_signers=2, max_signers=3)
threshold_signer = ThresholdSigner(generated.shares[:2], generated.group_public_key)

signer = Signer.from_backend(
    did="did:web:agent.example",
    public_key=generated.group_public_key.public_key_jwk,
    sign=threshold_signer.sign,
)
credential = signer.sign(action="read", target="t", resource="https://x/y")
\`\`\`

This is distinct from the recovery shares above: recovery reconstructs a key once, for a deliberate restore; threshold signing never reconstructs it at all, and is meant for live, repeated signing. Every SDK (Python, TypeScript, Go, JVM, .NET, C, Swift) binds the same audited \`frost-ed25519\` core (the Zcash Foundation's RFC 9591 implementation), so every language produces byte-identical results.`,
        meta: 'FROST threshold signing',
        helpLinks: [{ label: 'See it: any threshold of custodians signs', href: '/demos/identity/#threshold-signing' }],
      },
      {
        q: 'How do I make a credential revocable later?',
        a: `Attach a status entry when you issue it. That way, if you ever need to revoke it, you just flip a bit on a published list. Allocate an index from your status list, then pass the entry as \`credential_status\` to \`sign\` so the proof covers it:

\`\`\`python
from vouch import Signer, StatusList, generate_identity
from vouch.status.list import build_status_list_entry

# Issuer maintains a single StatusList per status purpose (revocation or suspension).
status_list = StatusList(status_list_id="https://issuer.example/status/1")
index = status_list.allocate_index()

status_entry = build_status_list_entry(
  status_list_credential="https://issuer.example/status/1",
  status_list_index=index,
)

keys = generate_identity("issuer.example")
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

signed = signer.sign(
  intent={"action": "submit_claim", "target": "claim:HC-001",
      "resource": "https://insurance.example/claims/HC-001"},
  credential_status=status_entry,
)
\`\`\`

The TypeScript and Go SDKs expose the same API (\`buildStatusListEntry\` / \`BuildStatusListEntry\`) and accept \`credentialStatus\` / \`CredentialStatus\` on their credential builders.`,
        helpLinks: [{ label: 'BitstringStatusList how-to', href: '/help/#credential-status' }],
        meta: 'Shipped on main, in next release - Specification §11.2',
      },
      {
        q: 'How do I revoke a credential I previously issued?',
        a: `Flip the bit at that credential's index in your status list, re-sign the BitstringStatusListCredential, and republish it:

\`\`\`python
status_list.revoke(index) # set the bit

status_credential = build_status_list_credential(
  issuer_did="did:web:issuer.example",
  status_list=status_list,
)
signed_status_credential = signer.sign(status_credential)

# Publish signed_status_credential at the URL referenced by issued credentials.
\`\`\`

Verifiers fetch the updated status credential, decode the bitstring, and observe that the bit is now set. The credential itself doesn't change; only the status list does.`,
        helpLinks: [{ label: 'BitstringStatusList how-to', href: '/help/#credential-status' }],
        meta: 'Shipped on main, in next release',
      },
      {
        q: 'How does a verifier check credential status?',
        a: `It does it for you. The Python and TypeScript verifiers check \`credentialStatus\` by default:

\`\`\`python
import vouch

ok, passport = vouch.verify(signed)   # refused with "revoked" once the bit is set
\`\`\`

For each status entry, the verifier fetches the status list (https only, no redirects, a size cap and a deadline), checks the list's proof with an \`assertionMethod\` key of the credential's issuer, checks that the list's issuer is the credential's issuer and that the list is current, applies the strict BitstringStatusList profile, and reads the bit. Anything it cannot fetch or check refuses the credential with \`status_unavailable\`. \`check_status=False\` (TypeScript: \`checkStatus: false\`) turns the check off, so a revoked credential would still verify.

The fetcher caches each list for 5 minutes, and never past the list's own \`validUntil\`. Call \`fetcher.get(url, force_refresh=True)\` for a fresh copy. The Rust core (\`check_credential_status\`) and Go (\`signer.CheckCredentialStatus\`, or \`WithStatusFetcher\` on \`VerifyWith\`) expose the same strict check; a verifier built on them must call it.`,
        helpLinks: [{ label: 'BitstringStatusList how-to', href: '/help/#credential-status' }],
        meta: 'Shipped on main, in next release',
      },
      {
        q: 'Is there a live place where I can try revocation?',
        a: `Yes. Vouch Protocol runs a test revocation registry at [revocation.vouch-protocol.com](https://revocation.vouch-protocol.com). It is a test registry: its lists cover only the test identities on that host and never any real credential.

It has two ready-made credentials, one good and one revoked, so you can watch a verifier tell them apart:

\`\`\`bash
curl -sO https://revocation.vouch-protocol.com/samples/credential-revoked.json
vouch verify credential-revoked.json   # INVALID, reason: revoked
\`\`\`

You can also mint a 72-hour credential of your own with \`POST /api/credentials\`, revoke it with the token that comes back, and see the verifier refuse it a moment later. Three test agents show DID-level revocation: one is on the list, one is scheduled for 2030, and one is clear.

Since anyone can mint a credential its issuer signs, never trust that host, or any DID on it, by domain. No org or domain trust rule should cover vouch-protocol.com subdomains.

The hands-on walk-through is \`examples/04_enterprise/04_revocation_registry.py\`. It runs against the live host, or with \`--offline\` against a stand-in on your own machine.`,
        helpLinks: [{ label: 'Try revocation for real', href: '/help/#try-revocation' }],
        meta: 'Unreleased - revocation-registry-worker/',
      },
      {
        q: 'How do I avoid re-using a credential index after a restart?',
        a: `Use the persistence API. \`to_state_dict()\` returns a JSON-serializable dict containing the encoded bitstring **and** the allocation cursor (\`next_index\`), which is NOT recoverable from the encoded list alone:

\`\`\`python
from vouch.status.list import FilesystemStatusListStore

store = FilesystemStatusListStore("status-1.json")  # any folder your service can write to

# After every allocate / revoke, persist.
store.save(status_list)

# On startup:
status_list = store.load()
\`\`\`

\`FilesystemStatusListStore\` is a reference implementation with atomic temp-file + rename writes. Production deployments substitute Redis, Postgres, or S3 using the same state-dict API. Without persistence of \`next_index\`, an issuer restart would re-allocate already-used indices, silently overwriting prior revocations.`,
        helpLinks: [{ label: 'BitstringStatusList how-to', href: '/help/#credential-status' }],
        meta: 'Shipped on main, in next release',
      },
      {
        q: 'What framework integrations exist?',
        a: `Python integrations live under \`vouch/integrations/\`, and each has an install extra of the same name (\`pip install "vouch-protocol[langchain]"\`):

- **LangChain** - tool wrapper that signs tool inputs before execution
- **LangGraph** - signs tool calls and graph nodes across a LangGraph graph
- **CrewAI** - tool wrapper for crew-style multi-agent flows, with supervisor-to-worker delegation that can only narrow authority
- **AutoGPT** - command integration
- **AutoGen** - tool wrapper
- **OpenAI** - signs the tool calls an OpenAI agent makes
- **A2A** - binds an A2A (Agent2Agent) Agent Card to a Vouch identity
- **Streamlit** - media-sealing UI helper
- **Vertex AI** - Google Vertex AI tool
- **Google ADK** - Agent Development Kit integration
- **Google APIs** - generic Sheets/Docs/Drive integration
- **n8n** - workflow automation node
- **Goose** - registers the Vouch Protocol MCP signer as an extension for Block's Goose agent
- **MLflow** - signs a model artifact at registration time, bound to a digest of the whole file tree
- **safetensors** - embeds a credential in the model header, bound to the whole file, complementary to OpenSSF Model Signing

Each issues a verifiable credential per tool call, with optional delegation back to a human principal. The receiving side has matching guard adapters under \`vouch.guard\`: \`vouch.guard.mcp\` (MCP servers), \`vouch.guard.fastapi\` (\`RouteGuard\`), \`vouch.guard.hasura\` (a Hasura auth webhook), \`vouch.guard.openai\` and \`vouch.guard.a2a\`. They all run the same guard engine, so they apply the same policy file. The MCP signer server (\`vouch-mcp-signer\`) is separate: it issues credentials.

Examples for each are in [examples/05_integrations/](https://github.com/vouch-protocol/vouch/tree/main/examples/05_integrations).

TypeScript currently has the Amnesia bridge in \`packages/sdk-ts/src/integrations/\`.`,
        helpLinks: [{ label: 'Framework integration guides', href: '/help/#integrations' }],
      },
      {
        q: 'How do I sign the tool calls an OpenAI agent makes?',
        a: `Install the OpenAI extra (\`pip install "vouch-protocol[openai]"\`). It signs the tool (function) calls an OpenAI agent makes, so every action carries a verifiable identity. It works with the OpenAI Python SDK function calling (Chat Completions and the Responses API) and with the OpenAI Agents SDK, since all of them dispatch to Python tool callables and expose a tool call as a name plus JSON arguments.

Two entry points. \`sign_tool_call(call)\` signs the model's requested function call (its name and JSON arguments) before you dispatch it, giving you a credential to attach to the result or log. \`signed_tool\` and \`sign_tools\` wrap the Python tool callables you dispatch to, so each execution issues its own Vouch Protocol credential:

\`\`\`python
from vouch.integrations.openai import signed_tool, sign_tools, sign_tool_call

@signed_tool
def get_weather(city: str) -> str: ...

tools = sign_tools([get_weather, send_email])   # every invocation is signed

# Or sign the model's requested call before dispatching it.
for call in response.choices[0].message.tool_calls:
    credential = sign_tool_call(call)
\`\`\`

Check it on the receiving side with \`vouch.guard.openai.check_tool_call(guard, tool_call, credential)\`, where the guard is built from your policy file (\`Guard(load_policy())\`) and says whose credentials you accept. Identity is resolved automatically from the keystore \`vouch init\` wrote (or from \`VOUCH_KEY\` and \`VOUCH_DID\`), so agent code needs no key plumbing. With no identity, a call runs unsigned with a warning.`,
        helpLinks: [{ label: 'Framework integration guides', href: '/help/#integrations' }],
      },
      {
        q: 'Is there a CLI?',
        a: `Yes. Installing \`vouch-protocol\` (\`pip install vouch-protocol\`) puts a \`vouch\` command on your PATH. It covers agent identity, message signing, signed git commits, media signing, a leaked-key scanner, and human/AI code attribution.

**Identity and tokens**

- \`vouch init\` generate an agent identity (a DID, an Ed25519 key, and an ML-DSA-44 key for post-quantum signing). It is a did:key, which needs nothing hosted; \`--domain\` makes a did:web instead
- \`vouch whoami\` print your saved identity's DID on one line
- \`vouch did-document\` print the DID Document a did:web identity hosts at \`/.well-known/did.json\`
- \`vouch sign "<message>"\` sign a message or JSON payload, prints the credential. \`--valid-for 10m\` sets how long it stays valid
- \`vouch verify <credential>\` verify a credential (a file or JSON). The signature is always checked, against your keystore or the key published at the issuer's DID. \`--policy FILE\` and \`--trust ROOT\` say which delegation roots to accept
- \`vouch sidecar\` start the signing sidecar (the Go \`vouch-sidecar\` binary), which holds the key and signs for your agent
- \`vouch policy init\` / \`vouch policy check\` write a starter \`vouch-policy.json\`, or validate one and print the policy that will apply
- \`vouch keys convert\` turn an older key into the one key file format
- \`vouch mcp-signer\` run the MCP signer server
- \`vouch validator\` run a heartbeat validator
- \`vouch trust <DID or domain>\` / \`vouch untrust\` save or remove a delegation root for the command-line tools
- \`vouch run -- <command>\` start an agent inside a kernel-enforced fence that keeps it away from your keys (Linux)

**Git**

- \`vouch git init\` set up SSH commit signing and Vouch trailers
- \`vouch git status\` show your current git signing config
- \`vouch git verify\` verify commit signatures against their Vouch-DID trailers

**Media**

- \`vouch media sign <image>\` sign an image (native Vouch by default, or \`--c2pa\`)
- \`vouch media verify <image>\` verify an image's signature (\`--min-version 3.2\` accepts only records that cover the whole file)
- \`vouch media serve\` run the media server (C2PA image and audio signing over HTTP, port 21001)

**Other**

- \`vouch scan [path]\` scan for leaked Vouch private keys (PAD-058)
- \`vouch attribute ...\` per-region human/AI code authorship attribution

\`\`\`bash
vouch init
vouch sign "hello"
vouch scan .
vouch git init
vouch media sign photo.jpg
\`\`\`

The Go \`vouch-sidecar\` is the one signing service for every stack, and the browser extension talks to it too (port 8877). The MCP signer is also installed as \`vouch-mcp-signer\`.`,
        helpLinks: [{ label: 'CLI reference', href: '/help/#cli-reference' }],
      },
      {
        q: 'Where is the browser extension?',
        a: `Source at [browser-extension/](https://github.com/vouch-protocol/vouch/tree/main/browser-extension). Manifest v3, Chrome / Edge / Brave compatible. Adds a "Sign with Vouch" context menu on selected text, a popup for identity selection and verification, and shortlink resolution via vch.sh.

A signer you have not trusted shows as "Not verified". Trusting a key takes an explicit click, and a later block signed by a different key for the same email shows "Identity Changed!". The extension signs through the sidecar (\`POST /sign/content\`), which asks for your consent before it signs, according to \`signing.consent\` in the sidecar's policy.

Build artifacts (.crx, .zip) are produced by the GitHub Actions workflow at [.github/workflows/build-extensions.yml](https://github.com/vouch-protocol/vouch/blob/main/.github/workflows/build-extensions.yml).`,
      },
      {
        q: 'Is there a mobile SDK?',
        a: `Yes. [mobile/expo-app/](https://github.com/vouch-protocol/vouch/tree/main/mobile/expo-app) is a React Native + Expo app supporting iOS and Android. It uses device-level Secure Enclave (iOS) and Android Keystore. Capture-time photo signing with EXIF preservation and a chain of trust linking to organizational credentials.`,
      },
    ],
  },

  // =====================================================================
  // FOR OPERATORS
  // =====================================================================
  {
    id: 'operators',
    audience: 'Running in Production',
    title: 'Deployment, keys, storage, observability',
    items: [
      {
        q: 'Which KMS backends are supported?',
        a: `Ed25519 keys in **AWS KMS** and **Google Cloud KMS** can sign Vouch Protocol credentials. The private key never leaves the service, and every signature the service returns is checked against the key's public half before it is used.

- **AWS KMS** - create the key with key spec \`ECC_NIST_EDWARDS25519\` and key usage \`SIGN_VERIFY\`. The caller needs \`kms:Sign\` and \`kms:GetPublicKey\`. Install with \`pip install "vouch-protocol[aws]"\`.
- **Google Cloud KMS** - create the key with purpose \`ASYMMETRIC_SIGN\` and algorithm \`EC_SIGN_ED25519\`, and name a key version. The caller needs \`roles/cloudkms.signerVerifier\`. Install with \`pip install "vouch-protocol[gcp]"\`.
- **Local file** - an identity file made by \`vouch init\` (passphrase-locked) or a private JWK file.

Azure Key Vault and Azure Managed HSM do not offer Ed25519 keys, so they cannot sign these credentials. On Azure, use a passphrase-locked identity file, or a key in AWS KMS or Google Cloud KMS.

\`\`\`python
from vouch.keys.kms import AWSKMSProvider

signer = AWSKMSProvider(
    key_id="alias/vouch-agent", region="us-east-1", did="did:web:agent.example.com"
).signer()
\`\`\`

Without \`did\`, a cloud key signs as a \`did:key\` of its public key. The \`RotatingKeyProvider\` class picks a backend by name (\`aws-kms\`, \`gcp-kms\` or \`local-file\`) and hands you a signer with \`get_signer()\`. Any service that reads \`VOUCH_KEY\` takes a cloud key as \`kms:aws:<key>\` or \`kms:gcp:<key version>\`, and the sidecar also takes it with \`--kms\`, for example \`vouch-sidecar --kms aws:alias/vouch-agent\`. AWS takes its region from a key ARN, from \`AWS_REGION\` or from the AWS config file, and a \`did\` that is the did:key of a different key is refused.`,
        helpLinks: [{ label: 'KMS integration guide', href: '/help/#kms-integration' }],
        meta: 'Shipped - vouch.keys.kms',
      },
      {
        q: 'What storage backends does the revocation registry support?',
        a: `\`vouch.status.registry\` supports Memory and Redis backends out of the box, with an abstract \`RevocationStoreInterface\` for custom backends (HTTP remote registries, distributed key-value stores, etc.).

This is **DID-level revocation** (revoke a DID, all credentials under it become invalid). For **credential-level revocation** (revoke a single credential by index in a status bitstring), Vouch ships a BitstringStatusList implementation across all three SDKs (\`vouch.status.list\` in Python, \`packages/sdk-ts/src/status-list.ts\` in TypeScript, \`go-sidecar/signer/status_list.go\` in Go). The two mechanisms compose: BitstringStatusList for granular per-credential status, DID-level registry for "revoke everything from this compromised identity" scenarios.`,
        helpLinks: [
          { label: 'Revocation deployment', href: '/help/#revocation' },
          { label: 'Credential status (BitstringStatusList)', href: '/help/#credential-status' },
        ],
        meta: 'Shipped v1.2.0 (registry) + Unreleased (BitstringStatusList) - Specification §11.2',
      },
      {
        q: 'What storage backends does the reputation engine support?',
        a: `\`vouch.profiles.reputation.engine\` supports four backends:

- **MemoryReputationStore** - in-process dict
- **RedisReputationStore** - via redis-py
- **KafkaReputationStore** - event-sourced via Kafka topics
- **HTTP** - remote reputation API

The engine implements exponential decay toward a baseline (default rate 0.1/day, kicks in after 7 days of inactivity), action deltas (success +1, failure -2, slash/boost configurable), and five-tier classification (untrusted < cautionary < neutral < trusted < exceptional).

Note: the Specification scope statement says reputation *algorithms* are not normative; the shipped engine is a reference implementation.`,
        helpLinks: [{ label: 'Reputation deployment', href: '/help/#reputation' }],
        meta: 'Shipped v1.2.0 (engine), v1.3.1 (Signer integration)',
      },
      {
        q: 'What caching is built in?',
        a: `\`vouch.tools.cache\` ships three cache backends: Memory (LRU), Redis (distributed), and Tiered (Memory + Redis fallback). The caches are used by the verifier to cache DID Document resolutions, public key lookups, and credential-status responses.`,
        meta: 'Shipped v1.1.3 - vouch.tools.cache',
      },
      {
        q: 'How does rate limiting work?',
        a: `\`vouch.tools.ratelimit\` implements token-bucket rate limiting backed by Redis (distributed) or Memory (local). Per-DID, per-IP, or per-tool buckets. Configurable burst capacity and refill rate.

For more aggressive primitives, [PAD-047](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-047-vdf-rate-limited-agent-actions.md) describes a Verifiable Delay Function (VDF) approach where minimum elapsed wall-clock time is cryptographically self-evident without trust in any clock authority.`,
        meta: 'Shipped v1.1.3 - PAD-047',
      },
      {
        q: 'How is replay attack prevention handled?',
        a: `Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store. It is on by default. After the proof and the validity window pass, the verifier checks and records the credential in one atomic step, keyed by the issuer and a SHA-256 of its proof value, until \`validUntil\` plus the clock skew, and a second presentation is refused with "this credential was already used". For several servers, pass one shared store: \`vouch.verify(credential, replay_store=RedisNonceTracker(redis.Redis.from_url("redis://cache:6379")))\` (TypeScript \`replayStore\`, Go \`WithReplayStore\`). To turn it off for one check: \`vouch.verify(credential, replay_store=False)\` (TypeScript \`replayStore: false\`, Go \`WithoutReplayStore()\`). A guard reads its shared store from \`network.replayStore\` in the policy file (or \`VOUCH_REPLAY_STORE\`). A store that cannot answer refuses the credential. Single use covers credentials valid for 12 hours or less, which is every action credential; a longer-lived one, such as a badge, is meant to be shown many times and is not remembered (\`max_replay_window=\` moves that line).`,
        meta: 'Shipped v1.1.3',
      },
      {
        q: 'What metrics does Vouch expose?',
        a: `\`vouch.tools.metrics\` emits Prometheus-compatible metrics (install the \`[metrics]\` extra):

\`\`\`
vouch_signatures_total      counter
vouch_verifications_total     counter
vouch_verification_success_rate  gauge
vouch_verification_latency_seconds histogram
vouch_cache_hits         counter
vouch_cache_misses        counter
vouch_credential_issuances    counter
vouch_reputation_lookups     counter
vouch_revocation_checks      counter
\`\`\`

OpenTelemetry exporters are optional via the \`[tracing]\` extra.`,
        meta: 'Shipped v1.1.0',
      },
      {
        q: 'What throughput can the Python SDK handle?',
        a: `The reputation engine's three-tier storage architecture is sized for 10K-50K RPS deployments per the CHANGELOG. Signing and verification throughput depends on the chosen cryptosuite (ed25519 is fast, the post-quantum profile adds ML-DSA-44's ~3ms sign cost per operation on M-series hardware). For high-throughput verifier paths, use \`await Verifier.averify(...)\`, which supports concurrent verification with caching.`,
        meta: 'Shipped v1.1.3 (async verification), v1.2.0 (reputation scale claims)',
      },
      {
        q: 'How do I deploy the Go sidecar?',
        a: `Install it, write a policy file, and run it:

\`\`\`bash
go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest
vouch policy init
vouch-sidecar --did did:web:agent.example.com --policy vouch-policy.json --port 8877 --dev
\`\`\`

From a checkout, \`cd go-sidecar && go build ./cmd/vouch-sidecar\` builds the same binary. The policy file is required (\`--policy\`, else \`VOUCH_POLICY\`, else \`./vouch-policy.json\`). Its rules must allow the sidecar's own DID the actions it signs, or you set \`signing.allowAnyAction\`. \`signing.defaultValidity\`, \`signing.maxValidity\`, \`signing.hybrid\` and \`signing.consent\` set the validity window, the post-quantum proof set and consent, and \`network.allowedOrigins\` and \`network.allowedHosts\` say which browser origins and Host names it serves. The key comes from the keystore \`vouch init\` wrote, or from \`VOUCH_KEY\` (or \`--key\`), or from \`--kms\` for a cloud key. \`--dev\` uses a random key for one run.

The \`-s\` / \`--sensitive\` flag wraps the response in a JWE so the credential is encrypted in flight. \`POST /sign\` takes an \`intent\` (and optionally \`validSeconds\`) and returns the signed credential. An unknown field in the request is answered with a 400 that names it.

For containers, pull the ready-made image with \`docker pull ghcr.io/vouch-protocol/sidecar:latest\`. It is signed, runs as a non-root user, and works on Intel and Arm machines. You can also build it yourself from the [Dockerfile](https://github.com/vouch-protocol/vouch/tree/main/go-sidecar).`,
        helpLinks: [{ label: 'Sidecar deployment guide', href: '/help/#sidecar-deployment' }],
      },
      {
        q: 'Is there a GitHub App?',
        a: `Yes. **Vouch Gatekeeper** ([github-app/](https://github.com/vouch-protocol/vouch/tree/main/github-app), FastAPI, ~1000 lines) enforces cryptographic identity and organizational policy on every PR. Listens for \`pull_request.opened\` and \`pull_request.synchronize\`. Verifies commit signatures with GitHub SSH/GPG first, falls back to the Vouch Registry. Zero-config policy is "org member with signed commit = allow." Custom policy via \`.github/vouch-policy.yml\`. Shields.io badge endpoint at \`/api/badge/{owner}/{repo}\`. Auto-opens a PR to add the protection badge on installation.`,
        helpLinks: [{ label: 'GitHub App setup guide', href: '/help/#github-app' }],
        meta: 'Shipped v1.4.0',
      },
      {
        q: 'Is there a Cloudflare Worker?',
        a: `Yes. [cloudflare-worker/](https://github.com/vouch-protocol/vouch/tree/main/cloudflare-worker) provides signature storage and shortlink redirection. Shortlinks at \`vch.sh/{id}\` redirect to \`vouch-protocol.com/v/{id}\`. Free tier (1-year expiry) and Pro tier (no expiry). Cloudflare KV bindings for storage.`,
      },
      {
        q: 'What about media provenance?',
        a: `Vouch leaves media provenance to [C2PA](https://c2pa.org) and works alongside it rather than reimplementing it. \`vouch media sign\` signs an image with native Vouch signing by default, or with C2PA Content Credentials when you pass \`--c2pa\`, and \`vouch media serve\` runs a server that exposes C2PA image and audio signing over a simple HTTP API (port 21001, signing with the key \`VOUCH_KEY\` names, protected by \`VOUCH_MEDIA_TOKEN\`). \`vouch media verify --min-version 3.2\` accepts only native records that cover the whole file. Vouch Protocol counts a C2PA manifest as valid only when its own validation state is Valid or Trusted with no failures, and it ties an identity to a manifest only through a Vouch Protocol credential, which covers the signing certificate, the title and the claim generator (identity version 2). Only manifests embedded in the file are read. A native signature is checked against the key of the DID it names. The audio path (\`vouch.profiles.media.audio\`) implements multi-layer Hamming(7,4) watermarks with psychoacoustic masking for audio signing.`,
        meta: 'Shipped v1.5.0',
      },
      {
        q: 'How should I deploy the BitstringStatusList in production?',
        a: `Three operational pieces:

1. **Issuer-side storage**: Replace \`FilesystemStatusListStore\` (development) with a shared store so multiple issuer instances can coordinate. The state-dict API is backend-agnostic; common choices are Redis (\`SET status:1 <state-json>\`), Postgres (single row with \`UPDATE\` under SELECT FOR UPDATE), or S3 (with optimistic concurrency via ETags).

2. **Status list publishing**: Sign the \`BitstringStatusListCredential\` with the same issuer that issues the credentials, for \`assertionMethod\`, and serve it at a stable HTTPS URL with no redirect. Verifiers refuse an unsigned list, one from another issuer, and a redirect. CDN-cacheable; the credential is public.

3. **Verifier-side caching**: The reference \`StatusListFetcher\` (\`vouch.net.fetch\`) uses an in-memory cache, fine for single-process verifiers. For multi-instance verifier fleets, wrap it with a shared cache (Redis) so a revocation is visible across the fleet within one TTL window. On verification failure, set \`force_refresh=True\` to bypass the cache and pick up the latest list.`,
        helpLinks: [{ label: 'BitstringStatusList how-to', href: '/help/#credential-status' }],
        meta: 'Shipped on main, in next release',
      },
      {
        q: 'How big can a BitstringStatusList grow?',
        a: `The protocol minimum is 131,072 bits (16 KiB uncompressed; ~50 bytes compressed when empty). That's enough for 131,072 credentials per status list. For larger issuers, allocate a new status list when you approach exhaustion; each credential's \`credentialStatus.statusListCredential\` URL identifies which list it belongs to.

Practical operational sizing: 131,072 credentials at a 5-minute validity (typical short-lived agent credentials) means a single list covers roughly one year at 0.4 credentials/minute, or one day at ~91/minute. Plan list rotation accordingly.`,
        meta: 'BitstringStatusList §4.2',
      },
      {
        q: 'How do I stop an agent from spending past its limits?',
        a: `Give the agent a signed budget credential, and check every payment against it with a \`BudgetVerifier\`:

\`\`\`python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.budgets import build_budget_credential, BudgetVerifier

principal = Signer.from_keypair(generate_did_key_identity())
agent = Signer.from_keypair(generate_did_key_identity())
credential = build_budget_credential(
    principal, subject_did=agent.did, currency="USD", per_transaction=50, daily=120,
)
budget = BudgetVerifier(
    credential, public_key=principal.get_public_key_multikey(), agent_did=agent.did
)
budget.check_and_record("40", currency="USD").to_dict()   # {'allowed': True, 'reasons': []}
budget.check_and_record("60", currency="USD").to_dict()   # {'allowed': False, 'reasons': ['over_per_transaction:60>50']}
\`\`\`

\`check_and_record\` checks and records under one lock, so two payments at the same moment cannot both use the same headroom. Amounts are exact decimals above zero, and every payment names its currency and, optionally, its scope (default \`payments\`, which the credential must list). The verifier needs the principal's public key and the paying agent's DID, and a payment mandate is checked against the agent you authenticated, never against the payer it names.`,
        helpLinks: [{ label: 'Spending budgets guide', href: '/help/#budgets' }],
      },
      {
        q: 'How do I rate-limit an agent or a DID?',
        a: `Use a rate limiter. \`MemoryRateLimiter\` is a sliding window for one process, and \`RedisRateLimiter\` serves many instances with one atomic script and denies when Redis cannot be reached:

\`\`\`python
import asyncio
from vouch.tools.ratelimit import MemoryRateLimiter

async def main():
    limiter = MemoryRateLimiter()
    for i in range(4):
        r = await limiter.check_limit("did:key:z6MkExample", max_requests=3, window_seconds=60)
        print(i + 1, r.allowed, r.remaining)

asyncio.run(main())   # the fourth call prints: 4 False 0
\`\`\`

When a call is denied, \`retry_after\` says how many seconds to wait.`,
        helpLinks: [{ label: 'Rate limits guide', href: '/help/#rate-limits' }],
      },
      {
        q: 'How do I keep a tamper-evident audit trail?',
        a: `Use an \`AuditTrail\`. Each entry holds the hash of the one before it, so a changed or removed entry in the middle breaks the chain. Reopening a trail file verifies it and carries on from its head. Each append checks whether the file changed since the writer's last write, reads it again when it did, and refuses if it was cut short, rewritten or forked behind the writer's back. The path must be a regular file: a symbolic link, or another file swapped in after opening, is refused, and on POSIX so is a file with a second hard link or another owner. Every line must be exactly the line the writer writes for its entry. A torn last line left by a crash is removed only when you call \`truncate_torn_tail(path)\`.

A shorter chain still verifies by itself, so keep a signed head (\`signed_head\`) somewhere the writer cannot rewrite. \`verify_against_head\` then reports \`truncated\` when entries were cut from the end:

\`\`\`python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.accountability.audit_trail import AuditTrail, signed_head, load_trail, verify_against_head

signer = Signer.from_keypair(generate_did_key_identity())
trail = AuditTrail("audit.jsonl")
trail.append("payment.approved", actor=signer.did, resource="invoice:42", decision="allow")
head = signed_head(trail, signer)    # store it elsewhere
# later:
verify_against_head(load_trail("audit.jsonl").entries, head, signer.get_public_key_multikey())
\`\`\`

\`signed_export\` binds the whole trail to one proof, and \`verify_export\` checks it.`,
        helpLinks: [{ label: 'Audit trails guide', href: '/help/#audit-trails' }],
      },
    ],
  },

  // =====================================================================
  // FOR COMPLIANCE / REGULATORY
  // =====================================================================
  {
    id: 'compliance',
    audience: 'Compliance & Regulations',
    title: 'HIPAA, SR 11-7, EU AI Act, NIST and friends',
    items: [
      {
        q: 'Does Vouch satisfy HIPAA / HITECH?',
        a: `Vouch is not a HIPAA control by itself, no specification is. But Vouch provides the cryptographic primitives that map directly onto multiple HIPAA Technical Safeguards (45 CFR 164.312):

- **Audit Controls** (§164.312(b)) - every agent action is a non-repudiable signed credential
- **Integrity** (§164.312(c)) - Data Integrity proofs detect any post-hoc modification
- **Person or Entity Authentication** (§164.312(d)) - DIDs prove agent identity cryptographically
- **Transmission Security** (§164.312(e)) - delegation chains plus optional JWE wrapping in the sidecar

For 21 CFR Part 11 (electronic records / electronic signatures), the same proofs satisfy the integrity and authenticity requirements.`,
        meta: 'Specification §1.1 - Healthcare framing',
      },
      {
        q: 'Does Vouch satisfy SR 11-7 / FFIEC AI guidance?',
        a: `SR 11-7 (Federal Reserve guidance on model risk management) and FFIEC AI guidance require a verifiable audit trail of model-driven decisions, the ability to attribute actions to specific model versions, and continuous monitoring of model behavior post-deployment.

Vouch addresses these through (a) intent-bound credentials with model-version metadata in the credential subject, (b) the Heartbeat Protocol for continuous post-deployment monitoring, and (c) reputation tracking and slashing for misbehavior detection. The [docs/THREAT_MODEL.md](https://github.com/vouch-protocol/vouch/blob/main/docs/THREAT_MODEL.md) maps Vouch primitives to SR 11-7 categories.`,
      },
      {
        q: 'Does Vouch satisfy the EU AI Act?',
        a: `The EU AI Act (applicable from 2025) imposes auditability and human-oversight obligations on high-risk AI systems. Vouch's delegation chains provide a verifiable principal-to-agent-to-sub-agent audit trail. The intent attestation in every credential satisfies the "human-interpretable record of the model's decision" requirement for high-risk systems. The Heartbeat Protocol provides the continuous monitoring required under Article 14.`,
        meta: 'Specification §1.1 EU framing',
      },
      {
        q: 'Does Vouch satisfy NIST CNSA 2.0 / NSM-10 for post-quantum migration?',
        a: `Yes, in two phases. Vouch Protocol ships an **optional** post-quantum profile: the credential carries a Data Integrity proof set, the default \`eddsa-jcs-2022\` proof plus an \`mldsa44-jcs-2024\` proof over the same document, aligning with the NIST CNSA 2.0 phase-in. As CNSA 2.0 advances and regulator guidance matures, the proof set is expected to become RECOMMENDED for regulated sectors, then REQUIRED. Implementers operating in regulated sectors can adopt it today with \`sign_hybrid()\` in the SDK, or \`signing.hybrid\` in the sidecar's policy file.`,
        helpLinks: [{ label: 'Post-quantum implementation guide', href: '/help/#hybrid-pq' }],
        meta: 'Shipped v1.6.0 - NIST FIPS 204',
      },
      {
        q: 'Where is the threat model?',
        a: `[docs/THREAT_MODEL.md](https://github.com/vouch-protocol/vouch/blob/main/docs/THREAT_MODEL.md). It covers the trust boundaries (LLM context, sidecar, validator quorum, verifier), the attacker model (network adversary, compromised agent, compromised LLM, compromised key holder), and the mitigation each Vouch primitive provides.`,
      },
      {
        q: 'How does Vouch handle non-repudiation?',
        a: `Every action is a cryptographically signed credential whose signature can be verified by any third party with access to the agent's DID Document. The credential is human-readable JSON, so an auditor can inspect it directly without specialized tooling. Delegation chains preserve the audit trail from the human principal down to the executing agent.

If a dispute arises, the credential and its proof can be presented as evidence; the signature is independently verifiable without needing the issuer to cooperate.`,
      },
      {
        q: 'Is there a defensive disclosure portfolio?',
        a: `Yes. More than 130 Prior Art Disclosures (PADs), dedicated to the public domain under CC0 1.0 Universal, at [docs/disclosures/](https://github.com/vouch-protocol/vouch/tree/main/docs/disclosures). Each PAD documents an architectural pattern, threat model, or cryptographic primitive used in or adjacent to Vouch. The portfolio exists to establish prior art and prevent broad patents on Vouch's design decisions.`,
      },
    ],
  },

  // =====================================================================
  // FOR STANDARDS REVIEWERS
  // =====================================================================
  {
    id: 'standards',
    audience: 'Technical Foundations',
    title: 'What Vouch is built on',
    items: [
      {
        q: 'What specifications does Vouch build on?',
        a: `Vouch sits on top of well-known open specifications rather than inventing new cryptography:

- **Verifiable Credentials 2.0**, the JSON shape of a Vouch credential
- **Data Integrity proofs**, how the cryptographic signature is attached
- **Decentralized Identifiers (DIDs)**, how agents identify themselves
- **Controlled Identifiers / Multikey**, how public keys are encoded
- **BitstringStatusList**, how individual credentials get revoked
- **RFC 8785 (JCS)**, the rule for serializing JSON the same way every time
- **NIST FIPS 204 (ML-DSA)**, the post-quantum signature algorithm
- **C2PA**, Vouch acts as the identity layer for media provenance

Full mapping is documented in Appendix A of the Vouch Specification.`,
      },
      {
        q: 'How does Vouch fit with Verifiable Credentials 2.0?',
        a: `A Vouch credential **is** a Verifiable Credential. It uses the standard VC 2.0 JSON shape, the standard \`@context\`, the standard \`type\`, \`issuer\`, \`credentialSubject\`, and \`proof\` fields. The only Vouch-specific addition is an \`intent\` object inside \`credentialSubject\` that pins down the agent's action, target, and resource.

Any tool that knows how to read a VC can read a Vouch credential. It just will not know what to do with the \`intent\` field unless it has been taught.`,
      },
      {
        q: 'How does Vouch use Data Integrity proofs?',
        a: `Data Integrity is a way to attach a cryptographic signature to JSON in a readable form (instead of wrapping the whole credential in an opaque JWS blob).

Vouch uses two Data Integrity cryptosuites:

- \`eddsa-jcs-2022\`, the default classical Ed25519 cryptosuite, with proofValue in base58btc
- \`mldsa44-jcs-2024\`, the ML-DSA-44 cryptosuite from the W3C Quantum-Resistant Cryptosuites work, with proofValue in base64url-nopad multibase

A credential can carry **one** proof (classical only) or a **proof set** of two proofs, one of each cryptosuite, each computed over the same document with only its own proof configuration. That proof set is the post-quantum profile. Each proof verifies on its own, and both must verify for the credential to be accepted. The Data Integrity \`proof\` field is already specified as an array, so the proof set uses existing standard primitives.`,
      },
      {
        q: 'How does Vouch use DIDs?',
        a: `Every agent and every signer in Vouch has a Decentralized Identifier. Two DID methods are supported:

- **did:web**, resolves over HTTPS to a DID Document at your domain. Good for organizations that own a domain.
- **did:key**, the public key is part of the identifier itself, no infrastructure needed. Good for ephemeral or fully decentralized agents.

Adding more DID methods (\`did:peer\`, \`did:dht\`, etc.) is straightforward when there is demand. Vouch is not opinionated about which method you use; it is opinionated that you use one.`,
      },
      {
        q: 'What is Multikey, and why does Vouch use it?',
        a: `Multikey is a format for encoding a public key with a small tag indicating which algorithm it belongs to. Vouch uses it because a single DID Document can then publish multiple keys side-by-side, one Ed25519 and one ML-DSA-44, for example, and verifiers pick whichever they support.

That is the trick behind the post-quantum profile: you can advertise both a classical key and a post-quantum key, sign the credential with both, and a verifier that only knows Ed25519 still checks the \`eddsa-jcs-2022\` proof on its own. No flag day, no breakage.`,
      },
      {
        q: 'How does Vouch use BitstringStatusList for revocation?',
        a: `BitstringStatusList is a mechanism for revoking individual credentials without invalidating everything an issuer ever signed. The idea: publish a compressed bitstring at a stable URL where each bit corresponds to one credential. To revoke a credential, flip its bit and republish. To check status, verifiers fetch the list and look at the right bit.

Vouch ships a reference implementation across Python, TypeScript, and Go, with a published cross-language test vector. Most issuers will pair this with the older "revoke an entire DID" model. BitstringStatusList is for granular per-credential status; the DID-level registry is for "this key was compromised, kill everything from this identity."`,
      },
      {
        q: 'How does Vouch relate to ZCAP-LD?',
        a: `ZCAP-LD is another approach that tackles a similar problem: tracking who delegated which capability to whom. Vouch delegation chains share the same intent, but with different choices:

- Vouch uses **JCS** canonicalization (a deterministic byte-level recipe for serializing JSON); ZCAP-LD uses **JSON-LD** canonicalization.
- Vouch **requires** every link in a chain to name a specific resource; ZCAP-LD is more open-ended about scope.

The two can interoperate; a future revision of the Vouch Specification may spell out the mapping in more detail.`,
      },
      {
        q: 'Why not use IETF JWS / JOSE like JWTs do?',
        a: `JWS Compact Serialization wraps the entire credential in an opaque base64 blob. You cannot read it without decoding it first. Data Integrity keeps the credential as readable JSON and attaches the signature as a sibling object you can look at directly.

For agent actions where humans (auditors, regulators, your CFO) will read the credentials, readability matters. Earlier Vouch drafts experimented with JWS and moved away from it deliberately. JWS is still a valid signature envelope for VCs; Vouch just chose differently.`,
      },
      {
        q: 'How does Vouch fit with C2PA?',
        a: `C2PA is the right approach for "where did this photo, video, or audio come from?", provenance for media. Vouch is the right layer for "which AI agent signed this, and with whose permission?", identity for the signer.

The two complement each other. The Vouch repo ships a small Certificate Authority that issues Vouch-rooted C2PA certificates, so a C2PA manifest can be signed by a Vouch-identified agent and the whole chain checks out. The editor sits on C2PA technical committees and the Content Authenticity Initiative; this composition is intentional.`,
      },
      {
        q: 'How does Vouch fit with the Model Context Protocol (MCP)?',
        a: `Vouch is framework-agnostic, so it works with MCP servers and clients without anything special. An MCP tool-call envelope can carry a Vouch credential alongside the tool arguments, and the server verifies that credential before letting the tool run.

You get that by changing one import, in either language. Every tool registered on the resulting server is protected by default:

\`\`\`python
from vouch.guard.mcp import FastMCP          # replaces: from mcp.server.fastmcp import FastMCP
\`\`\`

\`\`\`ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
// replaces: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
\`\`\`

In Python this needs \`pip install "vouch-protocol[mcp]"\`. For a server built another way, \`vouch.guard.mcp.guard_server(server, guard=Guard(policy))\` (and \`guardServer\` in TypeScript) guards the tools it already has.

A call then has to arrive with a credential that verifies, comes from an issuer you trust, authorises that exact call, and passes your rules, before the tool body runs. The client sends the credential in the request's \`_meta\`, so the model never sees it. A tool can opt out explicitly (\`@mcp.tool(unprotected=True)\`), and a server started without a policy file refuses to start rather than running unprotected. Tools are guarded however they are registered, and a server with an unguarded tool refuses to run. Resources and prompts are served as the SDK serves them, so keep anything that acts in a tool.

There is also the MCP signer (\`vouch-mcp-signer\`, or \`vouch mcp-signer\`; install it with \`pip install vouch-mcp-signer\`), a server that issues credentials. Every tool of it that signs checks your rules first, so an action they forbid never becomes a credential. The two are complementary: one hands out authority, the other demands it at the door.`,
      },
      {
        q: 'How does an MCP client send its credential?',
        a: `In the MCP request's \`_meta\`, under \`com.vouch-protocol/credential\`. That keeps it out of the model's sight on every transport.

\`\`\`python
from vouch import sign_intent
from vouch.guard.mcp import CREDENTIAL_META_KEY

credential = sign_intent("read_file", target="files", resource="reports/q3.txt", valid_seconds=60)
result = await session.call_tool(
    "read_file", {"path": "reports/q3.txt"}, meta={CREDENTIAL_META_KEY: credential}
)
\`\`\`

Sign a new credential for every call, because each one works once. In LangChain and LangGraph, \`SignEachCall(session, target=...)\` does this for every tool call (or \`SignEachCall(connections=...)\` with \`MultiServerMCPClient\`). Its \`target=\` is the server's \`target\` from its policy file, and its \`resource=\` has to match what the server's own \`resource=\` function returns, because that function is not published. It needs \`langchain-mcp-adapters>=0.3,<0.4\`. A client that cannot set \`_meta\` can pass the optional \`credential\` argument instead. The MCP signer's \`sign\` tool also returns a credential, for the actions its own rules allow.`,
        helpLinks: [{ label: 'A Vouch-protected MCP server', href: '/help/#protected-mcp-server' }],
      },
      {
        q: 'Which settings does a protected MCP server read?',
        a: `One file: the policy file (\`vouch-policy.json\`). The server looks for it by path argument (\`policy=\`), then \`VOUCH_POLICY\`, then \`./vouch-policy.json\`, and refuses to start without one.

\`target\` is the target a credential must carry (the server's name by default). \`trust.issuers\` and \`trust.keys\` say whose credentials are accepted, and \`trust.roots\` names the DIDs or domains a delegation chain must start at (with \`trust.acceptDelegates\` an unlisted issuer holding a chain from a root is accepted within its grant, and a credential with no chain is accepted only from a root itself). \`checks.chain\` is \`auto\` or \`required\`, and \`checks.revocation\` turns status-list lookups on or off. \`credential.maxLifetime\` caps a credential's validity (1 hour by default, never more than 12 hours). \`rules\` say which DID may call which action on which resource. \`network.replayStore\` (or \`VOUCH_REPLAY_STORE=redis://...\`) shares the memory of used credentials between replicas. Run \`vouch policy check\` to see the policy a server will apply.`,
        helpLinks: [{ label: 'A Vouch-protected MCP server', href: '/help/#protected-mcp-server' }],
      },
      {
        q: 'Why does my credential say "already used"?',
        a: `Each credential works once. A verifier remembers every credential it accepts until it expires, so the same credential cannot be replayed. Sign a new credential for every call or request. That memory belongs to one process, so with several workers or servers, give them one shared store (for example \`replay_store=RedisNonceTracker(...)\` on a \`Guard\`, or \`network.replayStore\` or \`VOUCH_REPLAY_STORE=redis://...\` for a guard built from a policy file). To check the same credential twice in a demo, pass \`replay_store=False\`.`,
        helpLinks: [{ label: 'Protecting a web endpoint', href: '/help/#protect-an-endpoint' }],
      },
      {
        q: 'How do I say who may call my FastAPI endpoint?',
        a: `Put the answer in the policy file, then build a \`RouteGuard\` from it:

\`\`\`python
from fastapi import Depends, FastAPI
from vouch import Guard, load_policy
from vouch.guard.fastapi import RouteGuard

route_guard = RouteGuard(Guard(load_policy()))
app = FastAPI()

@app.post("/charge")
async def charge(passport=Depends(route_guard(action="charge"))):
    ...
\`\`\`

\`trust.issuers\` and \`trust.keys\` ({did: Multikey}) say who may sign, \`trust.roots\` names where a delegation chain may start, and \`trust.allowAnyIssuer\` is the explicit choice for an open endpoint. With none of these the guard refuses to be built, and the error says what to set. \`checks.requireResource\` binds a credential to one resource, but it says which resource a credential is for, not who may sign it, so pair it with one of the settings above. The resource is the upper-case method and the URL (\`GET <url>\`), and a POST, PUT or PATCH (or a DELETE with a body) also binds the request body by default. A refusal is answered with HTTP 401 (caller not established), 403 (not allowed), 503 (the guard could not answer) or 413 (too large). The TypeScript guard works the same way: \`new Guard(policyFromObject(...))\` with \`requireGuard\`, and \`allowAnyIssuer: true\` for an open one. Install the Python side with \`pip install "vouch-protocol[fastapi]"\`. The Hasura webhook (\`vouch.guard.hasura.HasuraWebhook\`) takes the same kind of policy, and its \`RoleMapping\` names exact DIDs, with prefix roles for a prefix.`,
        helpLinks: [{ label: 'Protecting a web endpoint', href: '/help/#protect-an-endpoint' }],
      },
      {
        q: 'What does a model signature cover?',
        a: `The whole artifact. For a .safetensors file, the credential is bound to a SHA-256 over the whole file except the credential itself: the header (tensor names, dtypes, shapes, offsets) and the weights. For MLflow, it covers the whole file tree. Changing a weight, renaming a tensor or adding a file breaks verification. Verifying needs a key to trust: \`expected_issuer=\`, \`public_key=\` or \`trusted_roots=\`.`,
        helpLinks: [{ label: 'Models, media, transports and agent cards', href: '/help/#what-each-check-covers' }],
      },
      {
        q: 'What does an envelope content digest protect?',
        a: `The envelope's \`content_digest\` is an unkeyed SHA-256 over its payload, attestations and provenance, so it detects accidental corruption. What authenticates the payload is the Data Integrity proof inside it, which the receiver verifies with \`vouch.Verifier\`.`,
        helpLinks: [{ label: 'Models, media, transports and agent cards', href: '/help/#what-each-check-covers' }],
      },
      {
        q: 'Why does the check belong in the tool server rather than the model?',
        a: `Because a model can be talked out of it. If the only thing standing between a prompt and a destructive action is the model deciding to consult a policy, then a convincing enough prompt is all an attacker needs.

Moving the check to the tool server changes the shape of the problem. The server does not care what the model was told or why it decided to call something. It asks for a credential that authorises this exact call, checks the signature itself, and applies its own rules. If any of that fails, the tool never runs.

A credential for reading one file does not authorise reading a different one, and a perfectly valid credential still gets refused if the server's rules do not cover that resource.`,
      },
      {
        q: 'What does "informative" vs "normative" mean in the Vouch spec?',
        a: `Standards-speak: **normative** means "if you say you implement this spec, you have to do X." **Informative** means "here is a useful description, but it is not part of the contract."

The Vouch credential layer (signing, verification, delegation, the post-quantum profile, revocation) is normative. If you call yourself Vouch-compatible, you must implement these the same way as everyone else, byte for byte.

The State Verifiability layer (Heartbeat Protocol, validator quorum, behavioral attestation) was originally documented as informative, "here is the idea, implementations may vary." With the runtime now shipped in the Python SDK and being ported to TypeScript and Go, parts of that layer will become normative in a future revision of the Vouch Specification.`,
      },
      {
        q: 'Are there test vectors for cross-language interop?',
        a: `Yes. [test-vectors/](https://github.com/vouch-protocol/vouch/tree/main/test-vectors) has canonical test vectors for the post-quantum profile and for BitstringStatusList. Each comes with a deterministic generator script (\`generate.py\`) so anyone can regenerate it and audit the result.

Python, TypeScript, and Go all verify the same vectors. For BitstringStatusList specifically, Python and TypeScript produce byte-identical encoded output; Go produces a slightly different DEFLATE stream that decompresses to the same bitstring (semantically equivalent, which is what the the specification actually requires).`,
      },
      {
        q: 'What is on the Vouch roadmap?',
        a: `Tracked at [ROADMAP.md](https://github.com/vouch-protocol/vouch/blob/main/ROADMAP.md). Headline items:

- Promote the State Verifiability runtime to fully normative once TypeScript and Go ports of the Python implementation land.
- Expand the post-quantum profile from the Ed25519 plus ML-DSA-44 proof set to a pure ML-DSA proof as NIST's CNSA 2.0 migration progresses and confidence in ML-DSA matures.
- Federate the credential trust state across multiple validator quorums for multi-tenant deployments.
- Propose the formal standards-track transition once we have enough implementer experience.
- Publish a systems whitepaper on [arXiv](https://arxiv.org) that synthesizes the full architecture, Vouch's cryptographic identity layer, Amnesia's deterministic policy layer, and the bridge between them, with empirical evaluation from six to twelve months of real-world usage data.`,
      },
    ],
  },

  // =====================================================================
  // POST-QUANTUM / HYBRID
  // =====================================================================
  {
    id: 'post-quantum',
    audience: 'Post-Quantum Security',
    title: 'Why the proof set, and how it works',
    items: [
      {
        q: 'Why does Vouch care about post-quantum?',
        a: `Eventually, a sufficiently powerful quantum computer will be able to break today's elliptic-curve signatures (Ed25519 included). We don't know when, but governments are already publishing migration deadlines (NIST CNSA 2.0, U.S. NSM-10). Even more importantly, an attacker can harvest signed credentials now and decrypt them later. So even before quantum computers exist, the smart move is to start signing things with both an old and a new algorithm so old signatures stay valid forever.`,
      },
      {
        q: 'How does the post-quantum proof set work?',
        a: `The credential's \`proof\` is an array carrying **two** independent Data Integrity proofs: one with the \`eddsa-jcs-2022\` cryptosuite (today's classical Ed25519 algorithm, fast) and one with the \`mldsa44-jcs-2024\` cryptosuite (the NIST-approved ML-DSA-44 post-quantum algorithm). Each proof is computed over the same document with only its own proof configuration, which is what makes each one verifiable on its own.

What that means in practice:

- A verifier that understands only \`eddsa-jcs-2022\` checks that proof and gets a valid classical signature.
- A verifier that understands only \`mldsa44-jcs-2024\` checks that proof and gets a valid post-quantum signature.
- A Vouch Protocol verifier checks both, and the credential is accepted when both verify. In Python, pass the issuer's ML-DSA-44 key to \`vouch.verify(credential, mldsa44_public_key=...)\` (or publish it in the issuer's DID document); in TypeScript, pass \`mldsa44PublicKey\` to \`Verifier.verify\`.

You can issue post-quantum credentials right now and they stay readable whether or not a given verifier has been upgraded. No flag day, no mass migration, and no Vouch-specific cryptosuite to register: the proof set uses standard W3C Data Integrity primitives.`,
      },
      {
        q: 'Is post-quantum signing slower?',
        a: `Yes, but barely. On a modern laptop, signing with Ed25519 takes about 50 microseconds; adding the ML-DSA-44 proof on top brings total signing time to around 3 milliseconds. Verification is similar. The bigger trade-off is size: a classical-only credential is ~700 bytes; a credential with the post-quantum proof set is ~3.2 KB. You will want to send credentials in HTTP bodies rather than headers.`,
      },
      {
        q: 'How do I turn on the post-quantum profile?',
        a: `Just call the post-quantum signer. The \`pqcrypto\` library is bundled with \`vouch-protocol\` by default (since v1.6.0), so a plain \`pip install vouch-protocol\` gives you everything needed:

\`\`\`python
from vouch import Signer, generate_identity

keys = generate_identity("agent.example.com")
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)
signed = signer.sign_hybrid(
  action="submit_claim", target="claim:HC-001",
  resource="https://insurance.example/claims/HC-001",
)
\`\`\`

TypeScript signs the same way with \`signer.signHybrid(...)\` (post-quantum support is included in the SDK), and the Go sidecar with \`signing.hybrid\` set in its policy file. An identity made before the post-quantum key existed gets one with \`vouch init --did <did> --add-post-quantum-key\`. In every language the verifier also needs the ML-DSA-44 key, from the issuer's DID Document or passed in (\`mldsa44_public_key=\` in Python, \`mldsa44PublicKey\` in TypeScript). There is a full how-to in the [Guides](/help/#hybrid-pq) with code in all three languages.

The credential comes back with two Data Integrity proofs in its \`proof\` array, \`eddsa-jcs-2022\` and \`mldsa44-jcs-2024\`.`,
        helpLinks: [{ label: 'Post-quantum how-to', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Which post-quantum algorithm does Vouch use?',
        a: `ML-DSA-44, the smallest parameter set of NIST FIPS 204 (the standard published in 2024). It gives roughly the same security level as Ed25519 but against quantum attacks. Larger ML-DSA parameter sets (ML-DSA-65, ML-DSA-87) aren't wired in yet but the format leaves room for them.`,
      },
    ],
  },

  // =====================================================================
  // GUARDS AND POLICY
  // =====================================================================
  {
    id: 'shield',
    audience: 'Guards and policy',
    title: 'One guard, one policy file, one key setting',
    items: [
      {
        q: 'What is a guard?',
        a: `A guard sits between a caller and the thing it wants to use. Before a tool runs, the guard checks that the caller's credential verifies, that it comes from an issuer you trust, that it covers this exact call (action, target and resource), and that your rules allow this DID to do it. If anything is off, the call is refused and the reason is logged. If everything checks out, the call runs.

There is one guard engine, \`vouch.guard.Guard\`, and every entry point runs it: the MCP server wrapper, the FastAPI \`RouteGuard\`, the Hasura webhook, the OpenAI tool-call check, the A2A agent-card check, the \`require\` decorator, the MCP signer, the validator and the sidecar. They all read the same policy file, so a rule means the same thing everywhere. TypeScript has the same engine (\`Guard\` in \`@vouch-protocol-official/sdk\`).

\`\`\`python
from vouch import Guard, Call, load_policy

guard = Guard(load_policy())        # reads vouch-policy.json
decision = guard.check(credential, Call(action="read_file", target="files", resource="reports/q3.txt"))
if not decision.allowed:
    print(decision.reason)          # a fixed string such as: credential already used
\`\`\`

A \`Decision\` carries \`.allowed\`, \`.reason\`, \`.detail\`, \`.passport\` and \`.rule_id\`. To guard a function, use the \`vouch.guard.require(guard, action=..., resource=...)\` decorator: it takes the credential in a \`credential=\` keyword, raises \`vouch.exceptions.Refused\` (which carries the \`Decision\`) when the call is not allowed, and lets the body read \`vouch.guard.current_passport()\`.`,
        helpLinks: [{ label: 'Policy rules', href: '/help/#vouch-shield' }],
      },
      {
        q: 'What do all guards check, and what happens on a refusal?',
        a: `Every guard applies the same checks, in the same order:

- The credential must not live longer than 1 hour by default (\`credential.maxLifetime\`, never more than 12 hours).
- The credential is bound to the exact call: action, target and resource are always compared exactly.
- Each accepted credential is remembered and works once. It is marked used only after every other check has passed, so a refused call does not burn the credential.
- Your rules are always applied.
- The HTTP resource is \`METHOD <url>\` with an upper-case method. A POST, PUT or PATCH (and a DELETE that has a body) binds the request body by default, so the resource carries \`#sha256:<hex>\` of the body.
- With \`trust.roots\` set, an unlisted issuer holding a delegation chain from a root is accepted within its grant (\`trust.acceptDelegates\`), and a credential with no chain is accepted only from a root itself.

A refusal always carries a short fixed reason, such as \`untrusted issuer\`, \`credential did not verify\`, \`credential revoked\`, \`credential already used\`, \`no live session\`, \`trust below threshold\` or \`authority not fresh\`. Over HTTP it maps to 401 (the caller was not established), 403 (not allowed), 503 (the guard could not answer) or 413 (too large). Credentials travel in the \`Vouch-Credential\` header (a SessionVoucher in \`Vouch-Session-Voucher\`).`,
      },
      {
        q: 'What is the policy file, and how do I check it?',
        a: `\`vouch-policy.json\` is the one file that tells every Vouch Protocol service what to allow. The guards, the MCP signer, the validator, the sidecar and the media server all read it. It is found by path argument, then \`VOUCH_POLICY\`, then \`./vouch-policy.json\` (Python and TypeScript also read \`.yaml\` and \`.yml\`, Go reads JSON only).

\`\`\`bash
vouch policy init vouch-policy.json --target files   # write a starter
vouch policy check vouch-policy.json                 # validate it, print the effective policy
\`\`\`

A small policy looks like this:

\`\`\`json
{
  "version": 1,
  "target": "files",
  "trust": { "issuers": ["did:web:agent.example.com"] },
  "credential": { "maxLifetime": "1h" },
  "rules": [
    { "did": "did:web:agent.example.com",
      "allow": [{ "id": "read-reports", "action": "read_file", "resource": "reports/**" }] }
  ]
}
\`\`\`

The sections are \`trust\` (who may sign: \`issuers\`, \`keys\`, \`roots\`, \`acceptDelegates\`, \`allowAnyIssuer\`), \`credential\` (\`maxLifetime\`, \`clockSkew\`, \`requirePostQuantum\`, \`maxBytes\`), \`checks\` (\`revocation\`, \`chain\`, \`requireResource\`), \`rules\` (which DID may do which action on which resource, where \`*\` matches any DID and in a resource \`*\` is one path segment and \`**\` is any depth), \`freshness\` (tiers for how live a caller's trust must be), \`network\`, \`heartbeat\` and \`signing\`. Unknown keys, duplicate keys and files that other users can write are refused, and \`vouch policy check\` lists every problem with its place in the file. A JSON Schema is published as \`schemas/vouch-policy-1.json\`. Blocking a DID is revocation, not a rule.

\`vouch trust <DID or domain>\` and \`vouch untrust\` save delegation roots into \`~/.vouch/policy.json\` (\`$VOUCH_DIR/policy.json\`), which only the command-line tools read. A library verifier reads only what it is given: \`vouch.verify(credential, policy=...)\` applies the \`trust\`, \`credential\`, \`checks\` and \`network\` sections of a policy.`,
      },
      {
        q: 'Which environment variable names my signing key?',
        a: `\`VOUCH_KEY\`. It is the one setting that says where a service finds its signing key, and it takes one of these forms:

- a path to a key file
- \`keyring:<did>\` for an entry in the operating system keyring
- \`kms:aws:<key>\` or \`kms:gcp:<key version>\` for a key held by AWS KMS or Google Cloud KMS
- the key itself, inline (a private Multikey, a private JWK, or the text of a key file)
- \`ephemeral\` or \`ephemeral:<domain>\` for a throwaway key (never a silent fallback)

With \`VOUCH_KEY\` unset, the keystore folder \`~/.vouch/keys\` (\`$VOUCH_DIR/keys\`) that \`vouch init\` wrote is used. \`VOUCH_DID\` names which identity to use, and \`VOUCH_KEY_PASSPHRASE\` unlocks a locked key. \`vouch init --env\` prints \`export VOUCH_DID=...\` and \`export VOUCH_KEY=...\` for your shell.

There is one key file format: JSON with an \`id\` and a \`verificationMethod\` list of W3C Multikey entries (\`secretKeyMultibase\`). To move an older key over once, run \`vouch keys convert <file>\`, or \`vouch keys convert --from-keystore <did>\` or \`--from-keyring <did>\`, with \`--out FILE\` or \`--to-keyring\`. The other settings a service reads are \`VOUCH_POLICY\`, \`VOUCH_DIR\`, \`VOUCH_REPLAY_STORE\`, \`VOUCH_SIDECAR_HOST\`, \`VOUCH_SIDECAR_PORT\`, \`VOUCH_SIDECAR_TOKEN\`, \`VOUCH_MCP_TRANSPORT\`, \`VOUCH_MCP_HOST\`, \`VOUCH_MCP_PORT\`, \`VOUCH_VALIDATOR_HOST\`, \`VOUCH_VALIDATOR_PORT\`, \`VOUCH_VALIDATOR_REVOKE_TOKEN\`, \`VOUCH_VALIDATOR_DATA_DIR\`, \`VOUCH_MEDIA_HOST\`, \`VOUCH_MEDIA_PORT\` and \`VOUCH_MEDIA_TOKEN\`.`,
      },
      {
        q: 'How do I run the media server?',
        a: `\`vouch media serve\` runs the media server: C2PA image signing, QR badge overlay and audio watermarking behind a simple HTTP API on port 21001. It signs with the key \`VOUCH_KEY\` names (\`VOUCH_DID\` picks the DID). Every request except the health checks sends \`Authorization: Bearer <token>\`: \`VOUCH_MEDIA_TOKEN\`, or the token the server keeps in \`$VOUCH_DIR/media-token\`, which also limits it to this machine. A non-loopback address needs \`VOUCH_MEDIA_TOKEN\` of at least 32 characters.

\`\`\`bash
pip install "vouch-protocol[media-server]"
vouch media serve --policy vouch-policy.json --trust-anchors c2pa-trust-list.pem
\`\`\`

The policy file's \`network.allowedOrigins\` (which also accepts \`chrome-extension://\` and \`moz-extension://\` origins) and \`network.allowedHosts\` say which web origins and Host names it serves. \`--trust-anchors\` is a PEM file of the certificate authorities trusted for C2PA verification (text around the certificates is accepted), and \`--max-body-bytes\` caps a request. From the command line, \`vouch media verify IMAGE --min-version 3.2\` accepts only native records that cover the whole file.`,
      },
      {
        q: 'What stops a copied agent key from running two sessions?',
        a: `Session lineage. Each new heartbeat session names the one it follows (\`predecessor\` is \`genesis\` for the first, or the id of the session before). The validator keeps one chain per agent DID. If the same key opens two sessions after the same one, the key has been copied: the validator freezes it, and the proof (two signed sessions that follow the same parent) can be checked by anyone with \`vouch.heartbeat.lineage.verify_equivocation_proof\`. A frozen agent stays frozen until its key is rotated (\`rotate_agent_key\`, or \`POST /reset\` with a \`new_key\`).

Run the validator with \`--session-lineage off\`, \`report\` (the default, which records and reports problems without refusing) or \`enforce\`. The agent keeps its own chain on disk with \`AgentLineageStore\`, in \`<keystore>/lineage/\`, one holder per DID. \`vouch init\` and \`vouch agent enroll\` create that file, so a new agent's first session starts at genesis. The scheduler raises \`HeartbeatSessionSuperseded\` when a newer session took over, \`HeartbeatAgentFrozen\` when the validator froze the agent, and \`HeartbeatKeyCopySuspected\` when it sees the signs of a copy.`,
      },
      {
        q: 'Which names does `import vouch` give me, and where did the others go?',
        a: `\`import vouch\` gives 42 names and nothing else is top level: \`Agent\`, \`KeyPair\`, \`generate_identity\`, \`KeyStore\`, \`open_keystore\`, \`resolve_did\`, \`Signer\`, \`sign\`, \`sign_intent\`, \`signed\`, \`sign_tools\`, \`current_credential\`, \`Verifier\`, \`verify\`, \`Passport\`, \`VerifyOutcome\`, \`VerificationError\`, \`delegate\`, \`grant_chain\`, \`grant_digest\`, \`StatusList\`, \`build_status_list_credential\`, \`verify_status\`, \`RevocationRegistry\`, \`Guard\`, \`Call\`, \`Decision\`, \`Policy\`, \`load_policy\`, \`HeartbeatSession\`, \`HeartbeatScheduler\`, \`HeartbeatValidator\`, \`verify_session_voucher\`, \`evaluate_trust\`, \`AuditTrail\`, \`commit_outcome\`, \`verify_commitment\`, \`attest_outcome\`, \`verify_attestation\`, \`VouchError\`, \`PolicyError\` and \`__version__\`. Everything else is imported from the module that owns it:

- \`vouch.crypto\` holds \`jcs\`, \`multikey\`, \`data_integrity\`, \`data_integrity_hybrid\` and \`merkle\`.
- \`vouch.did\` holds \`web\`, \`webvh\` and \`key\`. \`vouch.keys\` holds \`store\`, \`kms\`, \`keyfile\` and \`source\`.
- \`vouch.identity\` holds \`root_of_trust\`, \`recovery\`, \`fleet\` and \`threshold\`. \`vouch.delegation\` holds \`grants\`, \`attenuation\` and \`replica\`.
- \`vouch.status\` holds \`list\`, \`registry\` and \`authority\`. \`vouch.replay\` holds the replay stores.
- \`vouch.heartbeat\` holds \`session\`, \`scheduler\`, \`validator\`, \`trust\`, \`voucher\`, \`canary\`, \`quorum\`, \`lineage\` and more. \`vouch.accountability\` holds \`outcomes\`, \`audit_trail\`, \`transparency\` and \`flight_recorder\`.
- \`vouch.profiles\` holds \`robotics\`, \`pacing\`, \`budgets\`, \`reputation\`, \`media\`, \`transport\` and \`reasoning\`.
- \`vouch.tools\` holds the standalone tools (\`fence\`, \`scan\`, \`conformance\`, \`cache\`, \`ratelimit\`, \`metrics\` and others). \`vouch.net\` holds \`ssrf\` and \`fetch\`.
- \`vouch.guard\` holds the guard entry points (\`require\`, \`mcp\`, \`fastapi\`, \`hasura\`, \`openai\`, \`a2a\`). \`vouch.servers\` holds \`media\`, \`mcp_signer\`, \`validator\` and \`sidecar\` (the sidecar client).

If you used the old tool-signing name, it is now \`vouch.sign_tools([...])\` with the same arguments, and \`vouch.open_keystore\` replaces the old keystore lookup.`,
      },
      {
        q: 'Which pip extras are there?',
        a: `Every profile, server, guard adapter and framework integration has an extra of the same name, and the base \`pip install vouch-protocol\` has what signing and verifying need:

\`robotics\`, \`pacing\`, \`budgets\`, \`reasoning\`, \`reputation\`, \`media\`, \`transport\` (profiles), \`mcp\`, \`fastapi\`, \`hasura\` (guard adapters), \`mcp-signer\`, \`validator\`, \`media-server\` (servers), \`yaml\`, \`redis\`, \`metrics\`, \`aws\`, \`gcp\` (support), \`langchain\`, \`langgraph\`, \`crewai\`, \`autogen\`, \`openai\`, \`a2a\`, \`goose\`, \`mlflow\`, \`safetensors\`, \`n8n\`, \`adk\`, \`vertex\`, \`streamlit\` (frameworks), and \`all\`.

For example, \`pip install "vouch-protocol[langchain]"\` replaces the separate \`vouch-langchain\` package, and \`pip install vouch-mcp-signer\` is the same as \`pip install "vouch-protocol[mcp-signer]"\`. The matching npm package for a guarded MCP server is \`@vouch-protocol-official/mcp-guard\`.`,
      },
    ],
  },

  // =====================================================================
  // TROUBLESHOOTING
  // =====================================================================
  {
    id: 'troubleshooting',
    audience: 'Troubleshooting',
    title: 'When things go wrong',
    items: [
      {
        q: 'My verifier rejects a credential signed in a different language. What is wrong?',
        a: `Most likely cause: the JCS canonicalization is not byte-identical. Check:

1. Are both ends on the same VC \`@context\` version? Mixing VC 1.1 and VC 2.0 contexts changes the canonical bytes.
2. Are timestamps in the canonical RFC 3339 form? Some implementations append \`+00:00\` instead of \`Z\` for UTC.
3. Are numbers serialized as JCS specifies? Trailing zeros, scientific notation, or non-canonical fractions break JCS.

Run the credential through the JCS reference test vectors at [test-vectors/](https://github.com/vouch-protocol/vouch/tree/main/test-vectors) to isolate the issue.`,
      },
      {
        q: 'My post-quantum credential is rejected by a verifier that accepts ed25519. What is wrong?',
        a: `Usually the verifier is reading \`proof\` as a single object.

- **Proof set credentials:** the \`proof\` field is an array of two proofs. Make sure the verifier iterates the array, picks the proof whose \`cryptosuite\` it recognizes (\`eddsa-jcs-2022\` is the classical one), and verifies that proof on its own. Each proof in the set is computed over the same document with only its own proof configuration, so a single-cryptosuite verifier gets a clean result.
- **proofValue encoding:** the \`eddsa-jcs-2022\` proofValue is base58btc (it starts with \`z\`) and the \`mldsa44-jcs-2024\` proofValue is base64url-nopad multibase (it starts with \`u\`). A verifier that assumes base58 for every proof will fail on the ML-DSA proof, so decode by the multibase prefix.`,
        meta: 'Specification §13.2',
      },
      {
        q: 'pip install vouch-protocol fails on pqcrypto. What do I do?',
        a: `\`pqcrypto\` (bundled with \`vouch-protocol\` since v1.6.0) ships prebuilt wheels for Python 3.9-3.13 on Linux x86_64/arm64, macOS x86_64/arm64, and Windows x86_64. On any of those, no compiler is needed.

If you are on a rare platform with no wheel, pip will fall back to building from source and you need a C toolchain:

- macOS: \`xcode-select --install\`
- Ubuntu/Debian: \`apt install build-essential\`
- Windows: install the "C++ build tools" workload from Visual Studio Installer

After that, \`pip install vouch-protocol\` succeeds.

Special case: if you genuinely cannot install \`pqcrypto\` at all (e.g. an extremely locked-down build environment), open a GitHub issue. A pure-Python ML-DSA-44 verifier (without signing) is on the roadmap for read-only environments.`,
      },
      {
        q: 'The Go sidecar refuses to start. What should I check?',
        a: `1. Is port 8877 (or your configured port) free? \`netstat -an | grep 8877\`
2. Is your DID resolvable? \`curl https://agent.example.com/.well-known/did.json\` should return your DID Document.
3. Is your private key correctly placed (the keystore \`vouch init\` wrote, \`VOUCH_KEY\` or \`--key\`, or \`--kms\`)?
4. Is there a policy file (\`--policy\`, \`VOUCH_POLICY\` or \`./vouch-policy.json\`), and do its rules allow the sidecar's own DID the actions it signs? \`vouch policy check\` lists every problem with its place in the file.

Run with \`--verbose\` for detailed startup logs.`,
      },
      {
        q: 'My credential has the right signature but verification still fails. Why?',
        a: `Common causes:

1. **No key** ("no key to check the signature with") - the verifier could not find the issuer's key: a did:web DID Document did not resolve (check network, TLS and the \`.well-known/did.json\` URL), and none was passed.
2. **Key not bound to the issuer** - the proof's verificationMethod is not the issuer's, is not listed under \`assertionMethod\` in the DID Document, or the proof's purpose is not \`assertionMethod\`.
3. **Outside the validity window** - \`validUntil\` is in the past, or \`validFrom\` in the future, beyond the clock skew.
4. **Already used** ("this credential was already used") - the verifier accepted this credential before. Several servers need one shared replay store.
5. **Revoked or unavailable status** - the credential's \`credentialStatus\` bit is set (\`revoked\`, \`suspended\`), or the status list could not be fetched or checked (\`status_unavailable\`).
6. **Untrusted chain start** - the credential carries a delegation chain and no trusted roots were given, or the chain starts somewhere else.
7. **Shape** - \`vouchVersion\` is missing or unsupported, or \`intent.resource\` is not a non-empty string.

The answer carries a short fixed reason for each failure (\`.reason\` in Python, \`error\` in TypeScript); check it to see what failed.`,
      },
      {
        q: 'My verifier sees a credential as valid after I revoked it. What is going on?',
        a: `Almost always cache TTL. The \`StatusListFetcher\` caches the status list credential by URL for 5 minutes by default. A revocation made at the issuer becomes visible to verifiers only after the cache expires (or sooner if the verifier sets \`force_refresh=True\`).

Two operational adjustments:

1. **Shorten the TTL** if your latency-to-revocation requirement is tighter than 5 minutes: \`fetcher = StatusListFetcher(cache_ttl_seconds=60)\`, then \`vouch.verify(credential, status_fetch=fetcher.get)\`.
2. **Fetch a fresh copy when it matters**: \`fetcher.get(url, force_refresh=True)\` skips the cache.

Also check that status checking is on: verifiers check \`credentialStatus\` by default, and \`check_status=False\` turns that off.

For coordinated revocations across a verifier fleet, share the cache (Redis) so an invalidation in one verifier becomes visible to all of them immediately.`,
        meta: 'Specification §11.2',
      },
      {
        q: 'How do I report a security issue?',
        a: `Privately via the process documented in [SECURITY.md](https://github.com/vouch-protocol/vouch/blob/main/SECURITY.md). Do not open public GitHub issues for vulnerabilities.`,
      },
      {
        q: 'Where can I ask questions?',
        a: `Three channels:

- [GitHub issues](https://github.com/vouch-protocol/vouch/issues) for specification or implementation questions
- [Discord](https://discord.gg/mMqx5cG9Y) for community discussion and quick questions`,
      },
    ],
  },

  // =====================================================================
  // AI ASSISTANTS (Claude Skill, OpenAI GPT, Gemini Gem, Vouch Assistant)
  // =====================================================================
  {
    id: 'ai-assistants',
    audience: 'For Developers',
    title: 'AI assistants that help you adopt Vouch',
    items: [
      {
        q: 'What are the four AI assistants?',
        a: `Four surfaces, one canonical knowledge base, pick whichever fits the tool you already use:

- **Claude Skill**: a drop-in skill for Claude Code (the CLI). Reads your local repo, edits files, runs commands. Best for hands-on integration work.
- **Vouch Assistant**: the chat helper on this website and the mobile app. Streams answers in your browser. Signs real Vouch credentials live so you can see the protocol in action.
- **OpenAI Custom GPT**: a configuration you paste into ChatGPT's GPT builder. Optional Actions integration lets the GPT call the hosted assistant to sign for you.
- **Gemini Gem**: a configuration for Google Gemini. Pairs naturally with Google Workspace (Docs, Sheets, Gmail, Search).

All four route to the same documentation, so the answers are consistent. Pick the one that fits your daily tool.`,
      },
      {
        q: 'How do I install the Claude Skill?',
        a: `Two ways, both inside Claude Code (the CLI).

**Marketplace (recommended).** Add the Vouch marketplace, then install the plugin:

\`\`\`bash
/plugin marketplace add vouch-protocol/vouch
/plugin install vouch-protocol@vouch
\`\`\`

Run \`/plugin\` to confirm it is enabled. The skill loads automatically when you mention Vouch.

**Manual.** Copy just the skill folder into your skills directory and restart Claude Code:

\`\`\`bash
cp -r ~/vouch-protocol/claude-skill/skills/vouch-protocol ~/.claude/skills/vouch-protocol
\`\`\`

\`\`\`powershell
Copy-Item -Recurse "$env:USERPROFILE\\vouch-protocol\\claude-skill\\skills\\vouch-protocol" "$env:USERPROFILE\\.claude\\skills\\vouch-protocol"
\`\`\`

Run \`/skills\` to confirm \`vouch-protocol\` is listed. Read the Guides section "Installing the Vouch Claude Skill" for screen-by-screen steps and triggers.`,
        helpLinks: [{ label: 'Installing the Claude Skill', href: '/help/#claude-skill-install' }],
      },
      {
        q: 'How do I build the OpenAI Custom GPT?',
        a: `The configuration is published in the repo at \`openai-gpt/\`. Open https://chatgpt.com/gpts/editor, click Create, switch to Configure, and paste each field from the matching file (\`name.txt\`, \`description.txt\`, \`instructions.md\`, \`conversation-starters.md\`). Upload all files from \`openai-gpt/knowledge/\` to the Knowledge section. Optionally add the Actions integration using \`actions.yaml\` and \`actions-auth.md\`.

We do not host a shared GPT because Custom GPTs are tied to one OpenAI account and cannot be forked. Every team builds and owns its own version.`,
        helpLinks: [{ label: 'Building the OpenAI Custom GPT', href: '/help/#openai-gpt-build' }],
      },
      {
        q: 'How do I create the Gemini Gem?',
        a: `Open https://gemini.google.com/gems/create. Click New Gem. Paste \`name.txt\`, \`description.txt\`, and \`instructions.md\` from \`gemini-gem/\` in the repo. Upload all files from \`gemini-gem/knowledge/\`. Add the prompts in \`examples.md\` as Examples. Save.

The Gem can use Google Workspace tools (drafting Docs, summarizing Sheets, composing Gmail). It always asks for confirmation before any Workspace write.`,
        helpLinks: [{ label: 'Creating the Gemini Gem', href: '/help/#gemini-gem-create' }],
      },
      {
        q: 'What is the Vouch Assistant on this website?',
        a: `The chat helper you can open from "Ask the assistant" in the nav or the floating tab in the bottom-right. It answers questions about the protocol grounded in the canonical docs, and signs real Vouch credentials when you ask it to do something with consequences. The signed credential appears in the chat as a card with the issuer DID, intent, cryptosuite, and a Show raw JSON toggle.

The assistant is open source under \`website-agent/\` in the repo. You can self-host it; the README has the local-run steps.`,
        helpLinks: [{ label: 'Running the Vouch Assistant locally', href: '/help/#assistant-local' }],
      },
      {
        q: 'What is the Vouch Protocol Assistant\'s DID, and how do I verify what it signs?',
        a: `Its DID is \`did:web:agent.vouch-protocol.com\`. It resolves to \`https://agent.vouch-protocol.com/.well-known/did.json\`, which the assistant serves itself from the key in its signing sidecar. Pass any credential it signed to \`vouch.verify(credential)\` and the issuer key resolves from that DID.

Other agents can also ask it questions over A2A. It has a JSON-RPC 2.0 endpoint at \`POST https://agent.vouch-protocol.com/a2a\` that accepts \`message/send\` with text parts. It answers the same way the chat does, with the same 4000-character limit, and puts the reply's signed Vouch credential in the message's \`metadata.vouchCredential\`. No actions run through this endpoint.

Its signed A2A agent card is at \`https://agent.vouch-protocol.com/.well-known/agent-card.json\`. The card is signed with \`vouch.integrations.a2a.sign_agent_card\` at sidecar startup and is valid for 90 days.`,
        helpLinks: [{ label: 'Running the Vouch Assistant locally', href: '/help/#assistant-local' }],
      },
      {
        q: 'Is the Vouch Assistant vulnerable to prompt injection?',
        a: `The LLM portion is vulnerable, like any LLM. Vouch's defense is defense-in-depth: the signing key lives in a sidecar process that the LLM cannot reach. Even a fully prompt-injected LLM cannot leak a key it never had, and the sidecar refuses to sign anything its policy rules do not allow. So the assistant can be tricked into saying weird things in chat, but cannot mint arbitrary credentials.`,
      },
      {
        q: 'Does the Vouch Assistant cost anything to run?',
        a: `On this website, no. We pay the inference cost. For embedded use in your own product, you run the open-source backend yourself and supply your own LLM API key (Anthropic, OpenAI, or Google Gemini). The signing side is free; only the LLM provider charges for inference.

The Claude Skill, OpenAI GPT, and Gemini Gem are the **Bring-Your-Own-LLM** route: they run inside your existing AI subscription, so we never see your queries and you never pay us for inference.`,
      },
      {
        q: 'Which LLM providers does the Vouch Assistant support?',
        a: `Anthropic Claude, OpenAI GPT, and Google Gemini. Configure with \`VOUCH_LLM_PROVIDER=anthropic|openai|gemini\` and the matching API key. The hosted instance on this website uses Gemini today.`,
      },
      {
        q: 'How do I keep the Claude Skill, GPT, and Gem up to date?',
        a: `**Claude Skill**: if you installed from the marketplace, run \`/plugin\` and update the Vouch plugin. If you copied it manually, \`git pull\` inside your clone and re-copy the skill folder. Restart Claude Code; no further action.

**OpenAI Custom GPT**: in the GPT editor, replace the knowledge files (the builder deduplicates by filename). Bump the version note in the Instructions if you forked them.

**Gemini Gem**: same pattern, re-upload the knowledge files in the Gem editor.

All three follow the protocol's release cadence. Subscribe to releases on https://github.com/vouch-protocol/vouch.`,
      },
      {
        q: 'Is there an llms.txt for AI coding assistants?',
        a: `Yes. [vouch-protocol.org/llms.txt](https://vouch-protocol.org/llms.txt) is a plain-text map of the protocol written for AI coding assistants. Point Cursor, Claude, Copilot, or any tool that reads \`llms.txt\` at it and the assistant gets the package names, the core APIs, and the canonical conventions without crawling the whole site. The Claude Skill, OpenAI Custom GPT, and Gemini Gem are the deeper, packaged version of the same knowledge.`,
      },
      {
        q: 'What is the Agent Trust Index?',
        a: `An open benchmark that scans public AI agents and scores one question for each: can this agent prove who it is? Not whether it is good or safe, just whether it has a cryptographic identity (a \`did:web\`) that resolves to a real public key. The first sweep, drawn from the public Model Context Protocol registry on 10 June 2026, scanned 11,680 agents. Only 157, about 1.3 percent, publish a resolvable identity, and 98.7 percent cannot prove who they are at all. \`vouch grade\` and the web grader also report post-quantum, revocation, and agent-card signals, each only when the evidence checks out (a well-formed ML-DSA-44 key the DID controls, a current signed \`BitstringStatusList\`, a card whose \`vouchCredential\` verifies) and each with a reason. The score stays 60 for the DID and 40 for the key. See [the Index](/agent-trust-index/) and its [methodology](/agent-trust-index/methodology/).`,
      },
    ],
  },

  // =====================================================================
  // SIDECARS (Go production, Python+TS lightweight)
  // =====================================================================
  {
    id: 'sidecars',
    audience: 'For Operators',
    title: 'Which sidecar to run, and why',
    items: [
      {
        q: 'What is the Vouch sidecar?',
        a: `A separate process that holds the agent's signing key. The LLM-running process calls it over HTTP for signatures. Because the key lives in a different process from the LLM, prompt injection cannot exfiltrate what is not there. The sidecar is the Go binary \`vouch-sidecar\`, and it is the only one.`,
      },
      {
        q: 'Which sidecar should I run, and how do I get it?',
        a: `The Go one: there is one sidecar, a small static binary. Get it any of these ways:

\`\`\`bash
go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest
docker run ghcr.io/vouch-protocol/sidecar:latest
\`\`\`

or set \`VOUCH_SIDECAR_BIN\` to the path of a binary you already have. On the Python side, \`vouch sidecar ...\` only finds that binary and starts it with the flags you give, and on the Node side \`vouch-sidecar-ts\` does the same. Your code calls it over HTTP from any language, with \`vouch.servers.sidecar.SidecarClient\` in Python or \`SidecarClient\` in TypeScript.

The sidecar needs a policy file (\`--policy\`, \`VOUCH_POLICY\`, or \`./vouch-policy.json\`). Its rules must allow the sidecar's own DID the actions it signs, or you set \`signing.allowAnyAction\`. \`vouch onboard\` writes a \`vouch-policy.json\` and prints the command to run: \`vouch sidecar --did <did> --policy vouch-policy.json\`. The flags are \`--policy\`, \`--host\`, \`--port\`, \`--did\`, \`--key\`, \`--kms\`, \`--dev\`, \`--otel-endpoint\`, \`--verbose\` and \`-s\`.`,
        helpLinks: [{ label: 'The one sidecar', href: '/help/#sidecar-tiers' }],
      },
      {
        q: 'Why is there only one sidecar?',
        a: `The sidecar is security-critical, so a smaller code surface is safer, and one program is easier to audit than three. Every language reaches the same binary over HTTP, so a credential signed through it is the same whichever language asked. When you need the encrypted response, run it with \`--sensitive\`. HSM keys are in the Pro tier, and heartbeat session validation runs in its own service, \`vouch validator\`.

What the sidecar signs is decided by the policy file: \`rules\` say which actions its own DID may sign, \`signing.defaultValidity\` and \`signing.maxValidity\` set the validity window, \`signing.hybrid\` adds the post-quantum proof, and \`signing.consent\` (\`never\`, \`first-use\` or \`always\`) asks a person before it signs content for the browser extension through \`POST /sign/content\`. \`network.allowedOrigins\` and \`network.allowedHosts\` say which web origins and Host names it answers to.`,
      },
      {
        q: 'Can the Go sidecar open a passphrase-locked identity?',
        a: `Yes. It opens a locked identity from the keystore (\`~/.vouch/keys\`) with \`VOUCH_KEY_PASSPHRASE\`, or asks for the passphrase when you run it in a terminal. If \`VOUCH_KEY_PASSPHRASE\` is set and the identity file is not locked, it refuses to start, so a locked file swapped for an unlocked one is noticed. A locked file passed with \`--key\` is refused: keep it in the keystore.`,
      },
      {
        q: 'Can the sidecar sign with a key in AWS KMS or Google Cloud KMS?',
        a: `Yes. Give the sidecar \`--kms\` (or set \`VOUCH_KEY\` to the same key written as \`kms:aws:<key>\` or \`kms:gcp:<key version>\`):

\`\`\`bash
vouch-sidecar --kms aws:alias/vouch-agent --did did:web:agent.example.com --policy vouch-policy.json
vouch-sidecar --kms gcp:projects/p/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1 --policy vouch-policy.json
\`\`\`

It uses the usual AWS credential chain, or Google application default credentials. AWS takes its region from a key ARN, from \`AWS_REGION\` or from the AWS config file, and the sidecar signs with the key ARN the service reports, so moving an alias later cannot swap keys. A \`--did\` that is the did:key of a different key is refused, and each call to the key service is bounded at 10 seconds. \`--kms\` cannot be combined with \`--key\` or \`--dev\`, and not with \`-s/--sensitive\`. A cloud key signs Ed25519 proofs only, so a post-quantum request with a cloud key answers 409, and the post-quantum key stays with a saved identity. To add that key to an older identity, run \`vouch init --did <did> --add-post-quantum-key\`, then set \`signing.hybrid\` in the policy.`,
        helpLinks: [{ label: 'KMS integration guide', href: '/help/#kms-integration' }],
      },
      {
        q: 'Can I sign under a delegation grant through the sidecar?',
        a: `Yes. \`POST /sign\` takes an \`intent\` and these optional fields: \`validSeconds\` (a whole number above zero), \`reputationScore\`, \`credentialStatus\` and \`parentCredential\`. \`parentCredential\` is a grant, or a grant chain with the root first. The sidecar checks the grant the way the SDK does, and an intent outside the grant is a 403. Any other field is a 400 that names it (so \`delegationChain\` in a request is refused).`,
      },
      {
        q: 'Does the sidecar produce the same credentials as the SDKs?',
        a: `Yes. A credential from the sidecar has the same VC shape, the same \`eddsa-jcs-2022\` cryptosuite and the same JCS canonicalization as one signed in Python, TypeScript or any other SDK, and a cross-language contract test suite enforces this on every release. The bytes are identical when the inputs are identical.`,
      },
      {
        q: 'Can the sidecar run as a serverless function (Lambda, Cloud Run, Fly Machines)?',
        a: `Yes. The sidecar is a static binary and starts in milliseconds, so it suits a function or a small container. For typical agent workloads (one credential per minute), it is more than fast enough.`,
      },
    ],
  },

  // =====================================================================
  // COMMUNITY AND CONTRIBUTING
  // =====================================================================
  {
    id: 'community',
    audience: 'Community & Contributing',
    title: 'Contributing and the Verified Contributor badge',
    items: [
      {
        q: 'How do I become a Vouch Verified Contributor?',
        a: `Land a merged pull request on the [repository](https://github.com/vouch-protocol/vouch). When it merges, an automated workflow mints a signed Vouch Verified Contributor credential for you, publishes a certificate page at \`vouch-protocol.org/c/<your-handle>/<pr>\`, adds you to the [contributors page](https://vouch-protocol.org/contributors), and posts a comment on your pull request with the badge and the full credential.

New to the project? Start with a [good first issue](https://github.com/vouch-protocol/vouch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). The badge is offered, never required.`,
        helpLinks: [{ label: 'Become a Vouch Verified Contributor', href: '/help/#verified-contributor' }],
      },
      {
        q: 'Is the contributor badge a real credential or an image?',
        a: `It is a real Verifiable Credential, signed with the same \`eddsa-jcs-2022\` cryptosuite every Vouch SDK uses. It is issued by \`did:web:vouch-protocol.com:contributors\` and chained back to the project root identity \`did:web:vouch-protocol.com\`, so anyone can verify it with the Vouch verifier or an SDK. The subject is the author of the merged commits, so credit stays correct even when a maintainer relays a contribution for someone else.`,
      },
    ],
  },

  // =====================================================================
  // USING THIS SITE
  // =====================================================================
  {
    id: 'using-this-site',
    audience: 'About this site',
    title: 'Using this site',
    items: [
      {
        q: 'How do I switch between light and dark mode?',
        a: `Click the sun (or moon) icon in the top navigation. It flips between Light and Dark on each click. Your choice is remembered across visits and pages.

The site defaults to Light mode. If you want Dark, click the sun once.`,
      },
      {
        q: 'Where did the blog go?',
        a: `It is back. Open the **Blog** link in the top nav. The nine articles were briefly off-site after the website redesign; all are now restored with the same content and updated styling.`,
      },
      {
        q: 'How do I copy code from the snippets on this site?',
        a: `Every code block has a small burgundy clipboard icon in the top-right corner. Click it and the entire snippet is copied to your clipboard. The icon briefly turns into a green checkmark to confirm.

This works on the homepage, in every guide, in blog posts, and inside the Vouch Assistant's responses.`,
      },
      {
        q: 'How do I open the Vouch Assistant?',
        a: `Three ways:

1. Click **Ask the assistant** in the top navigation.
2. Click the small bordered tab labeled "ASK THE ASSISTANT" at the bottom-right of the page.
3. On mobile, tap "Ask the assistant" in the menu.

All three open the same slide-in panel. Inside the panel, use the diagonal-arrows icon in the panel's header to toggle between side-panel and full-screen mode.`,
      },
      {
        q: 'The assistant gave me an answer that is wrong. What do I do?',
        a: `Three things help:

1. **Verify the answer against the canonical docs**: every answer carries a disclaimer with links to the guides, FAQ, and the source on GitHub.
2. **Report the bad answer** at [https://github.com/vouch-protocol/vouch/issues](https://github.com/vouch-protocol/vouch/issues). Paste the question and the response. We update the knowledge base.
3. **For protocol questions**, the source on GitHub is the ground truth. The assistant is grounded in the docs but is still an AI and can be wrong.`,
      },
      {
        q: 'Why does the assistant ask before doing anything?',
        a: `Because real actions go through a signing gate. The assistant signs a Vouch credential for every action it takes on your behalf, and shows you the credential before performing the action. You can see exactly what is being authorized. If anything looks wrong, refuse the confirmation and the action does not happen.`,
      },
      {
        q: 'How do I jump back to the top of a long page?',
        a: `After you scroll a bit, a small upward-arrow button appears in the bottom-left corner. Click it. Smooth scroll back to the top.`,
      },
    ],
  },
];
