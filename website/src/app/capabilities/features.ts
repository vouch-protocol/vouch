export type Feature = { num: string; title: string; body: string; spec: string; href?: string };

export const FEATURES: Feature[] = [
  {
    num: 'i.',
    title: 'Cryptographic Agent Identity',
    body: 'Every agent holds a Decentralized Identifier (did:key, did:web or did:webvh) backed by an Ed25519 keypair. A did:webvh identity keeps a signed history of its key changes, and you can create one from any language. Each running copy of an agent gets an identity of its own. No API keys, no shared secrets, no bearer tokens.',
    spec: '§6 Identity Model',
  },
  {
    num: 'ii.',
    title: 'Intent-bound Credentials',
    body: 'Every action is signed as a Verifiable Credential with Data Integrity proofs. The credential binds identity, action, target, and resource so nothing replays elsewhere.',
    spec: '§5 Credential Format',
  },
  {
    num: 'iii.',
    title: 'Resource-scoped Delegation',
    body: 'Multi-agent systems gain verifiable principal-to-sub-agent chains. Each link narrows the resource scope. A running copy of an agent gets a replica grant: it may act, and it can never pass the permission on. No more "the agent did it" black boxes.',
    spec: '§9 Delegation Chains',
  },
  {
    num: 'iv.',
    title: 'Identity Sidecar Pattern',
    body: 'Private keys never enter the LLM context window. A separate Go binary (vouch-sidecar) signs on behalf of the agent over a local IPC channel.',
    spec: '§10 Identity Sidecar',
  },
  {
    num: 'v.',
    title: 'Continuous Trust via Heartbeat',
    body: 'Long-running agents renew LivePass credentials on a periodic schedule. The trust model inverts from "trusted until revoked" to "untrusted until renewed."',
    spec: '§11 Heartbeat Protocol',
  },
  {
    num: 'vi.',
    title: 'Authority Freshness',
    body: 'Freshness is elapsed time, authority state, and consequence together. An authority publishes a signed state credential carrying a counter that only goes up, and any transition bumps it. A verifier that has seen the newer counter refuses a live pass minted under the older one for a high-consequence action, even while its time-decay trust still passes. The comparison is local, so a disconnected verifier keeps working; the highest tier adds a live M-of-N co-sign read at the moment of the action, which anyone can make and check in every language. A grant can carry the counter too, so one new number ends every grant an agent holds.',
    spec: 'Authority Freshness',
  },
  {
    num: 'vii.',
    title: 'Post-Quantum Ready',
    body: 'Attach separate Data Integrity proofs to a credential, one Ed25519 and one ML-DSA-44, with an optional hash-based SLH-DSA proof, all signing the same JCS bytes. A verifier can require the proofs it wants, and no bespoke composite cryptosuite is needed.',
    spec: '§13 Crypto-Agility',
  },
  {
    num: 'viii.',
    title: 'Robots & Embodied Agents',
    body: 'A robot identity rooted in a TPM or secure element, physical limits enforced as cryptographic capability, and a kill-switch only an attested authority can trigger. One accountable identity carries across robot bodies, custody hands off cleanly between human and robot actors, and access to doors and chargers stays bounded and revocable, all in a tamper-evident record and post-quantum by default for a decade-long service life.',
    spec: 'Twenty-one robotics capabilities',
    href: '/robotics/',
  },
  {
    num: 'ix.',
    title: 'Agent Security & Accountability',
    body: 'A lethal-trifecta linter that refuses a capability set holding private data, untrusted input, and an exfiltration vector at once; signed tool descriptors with rug-pull detection; audit by default, where every guard in every SDK, the sidecar and the MCP guard records each decision in a tamper-evident trail; and a budget credential that checks a payment against an AP2 mandate or x402 challenge.',
    spec: 'Guards & Accountability',
  },
  {
    num: 'x.',
    title: 'Outcome Evidence',
    body: 'A verdict, prediction, or recommendation committed and signed before its outcome is known, then settled by a separate attestation that binds the real result back to it. A salted commitment keeps the call private until settlement, and verification rejects a backdated settlement, so an agent track record cannot be cherry-picked or rewritten after the fact.',
    spec: 'Outcome Evidence',
  },
  {
    num: 'xi.',
    title: 'Evidence-Backed Reputation',
    body: 'Reputation as a verifiable aggregate of signed receipts, the relying party attesting an action, a settled outcome, an authority recording a penalty, computed by a public deterministic function and keyed to the agent DID. A consumer recomputes the score from the receipts rather than trusting a server, with multi-dimensional scores, decay, threshold proofs that reveal nothing but the threshold, and disputes that exclude bad receipts.',
    spec: 'Reputation',
  },
  {
    num: 'xii.',
    title: 'Reach AI Agents by Identity',
    body: 'Agents move across hosts and clouds and rarely hold a stable domain or IP, but they always hold a key. Vouch reaches a peer by its identity, not its location. It prefers identity-first routing over UDNA (Universal DID-Native Addressing) and falls back to standard DNS and HTTPS when a peer is not on the overlay. The signed credential, liability attestations, and provenance cross the switch unchanged, so the trust properties hold whichever path the bytes take. Optional and aligned with the W3C UDNA Community Group.',
    spec: 'Hybrid Transport',
  },
  {
    num: 'xiii.',
    title: 'Drops Into Your Agent Framework',
    body: "One install extra per framework, so it signs each tool call in the stack you already use. pip install \"vouch-protocol[langchain]\" and [langgraph] sign tool calls and graph nodes, [crewai] adds supervisor-to-worker delegation that can only narrow authority, [a2a] binds an A2A Agent Card to a Vouch identity, and [goose] registers the Vouch MCP signer as an extension for Block's Goose agent. The receiving side runs one guard engine and one policy file, vouch-policy.json.",
    spec: 'Framework integrations',
    href: '/tools/',
  },
  {
    num: 'xiv.',
    title: 'One Guard, One Policy File',
    body: 'Every check on the receiving side runs one guard engine: MCP servers, FastAPI routes, Hasura webhooks, OpenAI tool calls and A2A agent cards all apply the same rules. One file, vouch-policy.json, says who may sign, what each caller may do, which parts stay closed, how long a grant may last and how fresh its trust must be, and it is read by the guards, the MCP signer, the vitals service, the sidecar and the media server. vouch policy check validates it before anything runs. A refused call says why, and often what to do next.',
    spec: 'Guards & policy',
    href: '/faq/#shield',
  },
];
