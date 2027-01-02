/**
 * Vouch Protocol FAQ content
 *
 * Single-page FAQ grouped by the questions a newcomer asks, in order:
 * what it is, the pieces, how to start, how it keeps you safe, AI agents,
 * robots, post-quantum, running it, troubleshooting, and tools.
 *
 * Answers stay short and point at the Help guides for depth. Answers may
 * include inline links [text](url) and code fences, which the renderer
 * parses.
 *
 * Every claim here is checked against the code in this repo:
 *  vouch/ (Python SDK)
 *  packages/sdk-ts/ (TypeScript SDK)
 *  go-sidecar/ (Go sidecar)
 *  core/ (Rust core)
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
  /** Older anchors that should land on this section */
  aliases?: string[];
  /** Mono uppercase audience tag, e.g., "Start here" */
  audience: string;
  /** Serif section title */
  title: string;
  /** Top-level agent domain for the page toggle. Defaults to 'agents' (software agents). */
  domain?: 'agents' | 'robotics';
  items: FAQItem[];
}

export const FAQ_SECTIONS: FAQSection[] = [
  // =====================================================================
  // WHAT IT IS
  // =====================================================================
  {
    id: 'about',
    audience: 'What it is',
    title: 'Vouch Protocol in a few minutes',
    items: [
      {
        q: 'What is Vouch Protocol?',
        a: `It's a way for an AI agent to sign what it does.

When your agent sends an email, moves money or files a claim for you, Vouch Protocol lets it sign that action. Anyone can check the signature later and see which agent acted, what exactly it did, and who gave it permission.

Think of it as a tamper-proof receipt for every move an agent makes. The receipt is readable JSON. It works with whatever framework you build agents in, and it checks the same way in every language.`,
        helpLinks: [{ label: 'Python quickstart', href: '/help/#quickstart-python' }],
      },
      {
        q: 'What problem does it solve?',
        a: `It lets you prove what an AI agent did, and who allowed it.

Agents now do real work: they submit claims, place trades and read patient records. When something goes wrong, you need to know which agent did it, who allowed it, and whether it was allowed at all.

The tools we have were built for people. An API key or a login proves someone has access. It doesn't say which action the agent is asking for right now, who passed the permission down to it, or whether that permission still stands.

Vouch Protocol turns each action into a signed record that answers those questions. If your CFO asks "did our agent really send that payment?", you can show the proof in seconds.`,
      },
      {
        q: 'How is it different from API keys, OAuth or JWTs?',
        a: `In three ways.

**The agent owns its identity.** Nobody hands it a shared secret. It makes its own key, so nobody else can act as it.

**Every action says exactly what it's for.** An API key says "let me in". A Vouch Protocol credential says "I am agent A, I want to submit this claim to this address, right now, and here is who allowed it". It can't be reused for anything else, and each one works only once.

**Trust runs out unless it's renewed.** A bearer token stays good until someone remembers to revoke it. A long-running agent with Vouch Protocol renews its trust on a heartbeat. If it goes quiet, it loses its trust on its own. This applies where the guard requires a live pass.`,
      },
      {
        q: 'Can I use it in production today?',
        a: `Yes. These all ship today: signing actions, checking them anywhere, permission chains between agents, revocation, guards in front of your tools, and post-quantum signatures.

Python, TypeScript and Go all run on the same Rust core. Published test vectors keep every language giving the same answers.

Live trust ships too. Agents send heartbeats, and a vitals service checks them, in Python, TypeScript, Go, Rust, C++, .NET, Java and Swift (new in 5.0.0 outside Python).`,
      },
      {
        q: 'Is it free? What is the license?',
        a: `Yes, it's free. All code and the specification are under **Apache 2.0**. The more than 130 design disclosures are public domain under **CC0**.

Use it in commercial products, fork it, build on it. Please don't try to patent the ideas back.`,
      },
      {
        q: 'Who is behind it?',
        a: `Vouch Protocol is a personal open-source project from [Ramprasad Gaddam](https://github.com/vouch-protocol).

He's an AI engineering director with 20+ years in regulated industries (healthcare and manufacturing), 20 patents in cryptography and AI, and active membership in The Linux Foundation, C2PA, the Content Authenticity Initiative, DIF, and IEEE.

It is not affiliated with or endorsed by any employer.`,
      },
      {
        q: 'Where does the name come from?',
        a: `To vouch for someone is to stand behind them in public. A Vouch Protocol credential does the same in code. The agent stands behind its own action, and the people who delegated to it stand behind the agent.`,
      },
      {
        q: 'Where can I read the specification?',
        a: `Most people never need it. This FAQ and the [Help guides](/help/) cover day-to-day use. If you want the formal version, start with the [specifications page](/specs/). It has a short summary and the full report.`,
      },
    ],
  },

  // =====================================================================
  // THE PIECES
  // =====================================================================
  {
    id: 'concepts',
    audience: 'The pieces',
    title: 'The parts, explained simply',
    items: [
      {
        q: 'What is a DID?',
        a: `A DID (decentralized identifier) is a name your agent gives itself, backed by a key only the agent holds. No registrar hands it out, and nobody can take it away.

Vouch Protocol works with three kinds:

- **did:key**, like \`did:key:z6Mk...\`. One public key is inside the name, so there's nothing to host. A verifier is given the second key once. Good for getting started and for agents with no website.
- **did:web**, like \`did:web:agent.example.com\`. It points to a small JSON file on your domain. Good when you own a domain people already know.
- **did:webvh**, like \`did:webvh:Qm...:agent.example.com\`. It points to a signed history of every key change. Good for long-lived agents, where a verifier should see the history behind today's key.`,
        helpLinks: [
          { label: 'DIDs and keys', href: '/help/#did-management' },
          { label: 'did:webvh: issue and verify', href: '/help/#issue-did-webvh' },
        ],
      },
      {
        q: 'What is AgentIdentity?',
        a: `\`AgentIdentity\` holds an identity and signs with it. Many AI tools use "Agent" for the AI that thinks and acts, so \`AgentIdentity\` says more clearly what ours does.

\`\`\`python
from vouch import AgentIdentity
agent = AgentIdentity(persist=False)
\`\`\`

In TypeScript, use \`import { AgentIdentity } from '@vouch-protocol-official/sdk'\`.

An \`AgentIdentityCredential\` is a different thing: it is a credential an authority signs about an agent identity. \`build_agent_identity_credential\` makes one; it does not make an \`AgentIdentity\` object.`,
        helpLinks: [
          { label: 'Python quickstart', href: '/help/#quickstart-python' },
        ],
      },
      {
        q: 'What is a Verifiable Credential, and what is the proof on it?',
        a: `A Verifiable Credential is a small piece of signed JSON. It says "the holder of this DID claims X".

In Vouch Protocol, X is an action, like "I, agent A, am about to submit claim HC-001 to this address". That part lives in an \`intent\` field with an action, a target and a resource.

The proof is the signature. It sits next to the JSON as a separate object, so you can open a credential in any text editor and read it. Change one character and the proof fails. The default proof is Ed25519 (\`eddsa-jcs-2022\`).

Before signing, the JSON is written in one fixed form (JCS, RFC 8785): keys sorted, numbers formatted one way, no stray spaces. So the same data always gives the same bytes. That's why a credential signed in Python checks in TypeScript or Go with no conversion.`,
      },
      {
        q: 'How does a did:key credential name its key?',
        a: `By the key itself. A did:key holds one key, so the key's value doubles as its name. A proof signed by \`did:key:z6Mk...\` names its key \`did:key:z6Mk...#z6Mk...\`, with the key value after the \`#\`. That's the same way the did:key method names keys.

did:web and did:webvh identities work as before. They name the \`#key-1\` entry of their own DID document. Post-quantum keys keep \`#key-2\` (ML-DSA-44) and \`#key-3\` (SLH-DSA).

Credentials signed before 4.3.0 named a did:key's key \`#key-1\`, and they still verify. Any other name for a did:key's Ed25519 proof is refused, such as another key's value or a made-up label.`,
        helpLinks: [{ label: 'DIDs and keys', href: '/help/#did-management' }],
        meta: 'Specification 5.5 and 6.1.2. Shipped in 4.3.0.',
      },
      {
        q: 'Why does the proof carry its own @context?',
        a: `So the proof is complete on its own. The eddsa-jcs-2022 method describes proofs that carry the document's \`@context\`.

So when Vouch Protocol signs a credential, it copies the credential's \`@context\` into the proof. Every proof gets the copy, including each proof in a post-quantum proof set.

The copy doesn't change the signature. Proofs signed before 4.3.0, which have no copy, keep verifying.

A proof is refused when the credential's own \`@context\` doesn't start with the proof's.`,
        meta: 'Specification 5.5 and 7.1. Shipped in 4.3.0.',
      },
      {
        q: 'What is the sidecar, and why keep the key away from the agent?',
        a: `The sidecar is a small separate program that holds the agent's key, so the model never sees it.

That matters because an agent driven by a language model can be tricked by a prompt. If the private key sits anywhere the model can reach, a clever prompt can leak it.

When the agent wants to sign, it asks the sidecar over a local connection. The sidecar checks the request against your policy, signs, and hands back the credential.

There's one sidecar, a small Go program called \`vouch-sidecar\`, and every language talks to it the same way.`,
        helpLinks: [{ label: 'Deploying the sidecar', href: '/help/#sidecar-deployment' }],
      },
      {
        q: 'What is a delegation chain?',
        a: `A chain of permission slips.

You ask your AI assistant to book a flight. The AI assistant asks a travel agent to find flights. The travel agent asks a payment agent to charge your card. Three steps, three grants.

Each grant is signed, and each one can only narrow what it was given. The travel agent can search flights, but it can't sell your house. When the payment agent acts, anyone can walk the chain back to you and check every step.

A grant can also carry live conditions, such as "business hours only". Every agent further down inherits them and can't drop them.`,
        helpLinks: [
          { label: 'Permission chains', href: '/help/#delegation-chains' },
          { label: 'See it: the delegation envelope', href: '/demos/envelope/' },
        ],
      },
      {
        q: 'I run 10 copies of my agent. Do they share one identity?',
        a: `No. Give each copy its own identity.

Each identity can hold only one live heartbeat session. Two copies on one DID look exactly like a stolen key, and your logs can't tell them apart.

So your agent signs each copy a replica grant. The copy gets its own DID and may do only what the grant says. If one copy misbehaves, revoke that copy alone, and the other nine keep working.

The call: \`issue_replica_identity\` (Python), \`issueReplicaIdentity\` (TypeScript), \`IssueReplica\` (Go, .NET), \`issue_replica\` (Rust, C++), \`issueReplica\` (Java, Swift). Each gives back the copy as an identity of its own, which remembers its grant.`,
        helpLinks: [
          { label: 'Copies of an agent', href: '/help/#replica-identities' },
          { label: 'See it: one agent, many copies', href: '/demos/replicas/' },
        ],
      },
      {
        q: 'Can a copy of my agent hand its permission on?',
        a: `Not on its own. Outside a job card, a copy may act, and that's all.

A signer refuses to sign a new grant under a replica grant. Every verifier refuses such a chain too, with the reason \`replica_chain_too_long\`.

Under a job card, a copy may make helpers, as the lead does: \`copy.helper(actions=[...])\`. Each helper gets no more than the copy holds, counts against the same card, and stops with the same stop. A copy can never make another copy.

To give permission to another agent outside a job, issue the grant from your original agent.`,
        helpLinks: [
          { label: 'Copies of an agent', href: '/help/#replica-identities' },
        ],
      },
      {
        q: 'Can I watch my agent\'s helpers live?',
        a: `Yes. If your job's calls are counted at your vitals service (\`vouch vitals --counter\`), run this:

\`vouch job watch card.json --vitals http://127.0.0.1:8088 --vitals-did VITALS_DID\`

Put the did:key the vitals service prints when it starts in place of \`VITALS_DID\`. The command draws the family as a tree in your terminal: who made whom, what each one has used, and who is quiet, paused or stopped. It also prints a link to a live page on the same computer. Only you, the owner of the job card, can read it.`,
        helpLinks: [{ label: 'Watch a swarm grow', href: '/help/#watch-a-swarm' }],
      },
      {
        q: 'How do I make a helper and sign a call under a job card?',
        a: `One line each.

\`\`\`python
helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
request = helper.sign_call("look_up_customer", customer_id="C1")
decision = guard.check_call(request)
\`\`\`

Both lines sign with two keys, Ed25519 and ML-DSA-44. The guard needs one thing: your keys, both of them, in its \`trust.keys\`. See "Are helper calls under a job card post-quantum?".

\`helper\` makes a new identity with a grant for those actions under the card. Its calls count against the card's limits with the whole family's. \`sign_call\` finds the card and signs the call for exactly these arguments. On the tool's server, \`check_call\` gives the same answer as \`check\`, and a changed argument is refused.

The names are the same in every language, in its own style: \`helper\`, \`signCall\` and \`checkCall\` in TypeScript, Java and Swift, \`Helper\`, \`SignCall\` and \`CheckCall\` in Go and .NET, \`helper\`, \`sign_call\` and \`check_call\` in Rust and C++.`,
        helpLinks: [{ label: 'Copies of an agent', href: '/help/#replica-identities' }],
      },
      {
        q: 'Can a helper use my LangChain, OpenAI or Pydantic AI tools under a job card?',
        a: `Yes, from 5.1.0. Pass the helper as the signer:

\`\`\`python
from vouch import sign_tools

helper = lead.helper(actions=["look_up_customer"], parent_credential=card)
tools = sign_tools([look_up_customer], signer=helper, guard=guard)
\`\`\`

Each call is signed under the card the helper holds, so you pass no grant. It works the same in every framework wrapper: LangChain, LangGraph, CrewAI, AutoGen, OpenAI, Google ADK, Pydantic AI, Microsoft Agent Framework, Strands, LlamaIndex and the Claude Agent SDK. In TypeScript, use \`signTools\`, \`signAiSdkTools\` or \`signMastraTools\` (SDK 6.1.0).

You can sign the same tools for several helpers. Each gets its own list back, and signs its own calls.

\`guard\` is optional. With it, each call is checked and counted before the tool runs, in your own program. Leave it out when the tool's server has a guard of its own.`,
        helpLinks: [{ label: 'Write a job card', href: '/help/#job-card-limits' }],
      },
      {
        q: 'Who writes the limits on a job card?',
        a: `You do. That is the main way.

\`\`\`yaml
job: Find out why sales dropped in March
free:
  - read_sales
limited:
  - send_email: { max: 1, to: asha@acme.com }
ask_first:
  - deploy
\`\`\`

Run \`vouch job --limits card.yaml -- python agent.py\`, or pass the same text as \`limits=\` to \`owner.job_card(...)\`. The card is shown, and you sign it on Yes.

If you'd rather start from your prompt, give it with your agent's tools and you get a draft card to check. The draft comes from word rules, with no model. It does not understand your prompt. It only narrows your own rules:

- A tool the prompt does not clearly name asks you first. It is never free.
- Pay, health, personal and secret data is never free unless your rules say so.
- A broad tool such as \`run_sql\` or a shell always asks first. The draft names a narrower tool, or says to give it a read-only login.
- If the prompt is too vague, every tool asks first, and you get one short question.

So "Find out why sales dropped in March" gives \`read_sales\` free and everything else ask-first, \`read_salaries\` included.

Read every line before you say Yes. A draft is a draft.`,
        helpLinks: [{ label: 'Write a job card', href: '/help/#job-card-limits' }],
      },
      {
        q: 'Can Vouch Protocol tell if my agent is still doing what I meant?',
        a: `No. It checks actions, not thoughts.

Each guarded action is checked against the limits you set, before it runs. One that goes past them is refused. Every allowed action is signed, so you can see later exactly what was done and under which limits.

What it cannot see is why the agent did it. A mistake the limits allow still gets through, such as reading April's sales when you meant March. So keep the limits as narrow as the job.`,
        helpLinks: [{ label: 'Write a job card', href: '/help/#job-card-limits' }],
      },
      {
        q: 'What is the heartbeat?',
        a: `A renewal loop for agents that run for a long time.

Every interval, the agent sends a signed heartbeat to a vitals service. The vitals service answers with a short-lived live pass. That's a credential that says "this agent was here and in sequence a moment ago".

If the agent crashes, goes offline or stops sending, the live pass runs out and no new one comes. Trust ends on its own, with nothing to clean up. This applies where the guard requires a live pass.

In code it is one line: \`live_pass = vitals.check(agent.heartbeat(to=vitals.did))\`. For an agent that keeps running, \`agent.start_heartbeats(...)\` sends them on a timer.

Each heartbeat also reveals a secret that the heartbeat before it locked in. That links the heartbeats into one unbroken session, so a second copy of the agent's key gets noticed.

This protects a call only where the guard requires a live pass. Once a guard's policy names a vitals service in \`heartbeat.vitals\`, every tier asks for one, unless a tier says \`"requireSession": false\`. The guard says at start-up which tiers don't ask.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'Which languages can send heartbeats and run a vitals service?',
        a: `All eight: Python, TypeScript, Go, Rust, C++, .NET, Java and Swift (new in 5.0.0 outside Python). The names follow each language's style:

| Language | Send one | Check it | Keep beating |
|---|---|---|---|
| Python | \`agent.heartbeat(to=...)\` | \`Vitals(identity).check(heartbeat)\` | \`agent.start_heartbeats(to=..., every=60)\` |
| TypeScript | \`agent.heartbeat({ to })\` | \`new Vitals(identity).check(heartbeat)\` | \`agent.startHeartbeats(vitals, { every: 60 })\` |
| Go | \`agent.Heartbeat(to)\` | \`signer.NewVitals(identity)\`, then \`v.Check(heartbeat)\` | \`agent.StartHeartbeats(v, time.Minute, nil)\` |
| Rust | \`agent.heartbeat(to)\` | \`Vitals::new(identity)?\`, then \`vitals.check(&heartbeat)\` | \`agent.start_heartbeats(&vitals, every)\` |
| C++ | \`agent.heartbeat(to)\` | \`vouch::Vitals vitals(identity)\`, then \`vitals.check(heartbeat)\` | \`agent.start_heartbeats(vitals, 60)\` |
| .NET | \`agent.Heartbeat(to)\` | \`new Vitals(identity).Check(heartbeat)\` | \`agent.StartHeartbeats(vitals, every: 60)\` |
| Java | \`agent.heartbeat(to)\` | \`new Vitals(identity).check(heartbeat)\` | \`agent.startHeartbeats(vitals, 60, System.err::println)\` |
| Swift | \`agent.heartbeat(to: did)\` | \`Vitals(identity).check(heartbeat)\` | \`agent.startHeartbeats(vitals, every: 60)\` |

\`stop_heartbeats\` (\`stopHeartbeats\`, \`StopHeartbeats\`) ends it, and \`live_pass\` (\`livePass\`, \`LivePass()\`) is the latest pass. For the step-by-step form there is \`HeartbeatSession\`, and \`CanaryChain\` holds the chain of secrets that links one heartbeat to the next.

All eight run the same rules from the shared Rust core. A refusal says why in the same plain words everywhere, for example when an agent sends a heartbeat to itself, sends the same one twice, or misses too many.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'The vitals service and the guard sound alike. What is the difference?',
        a: `They ask different questions.

- **The vitals service asks "are you still alive, and still you?"** It runs beside the agent's owner, or as a shared service (\`vouch vitals\`). A heartbeat comes in every minute or so, and a live pass, good for about 2 minutes, goes out.
- **The guard asks "may you do this?"** It runs at the door of the tool, server or database. One call comes in with its signed credential, and the answer is allowed, or refused with a reason.

The guard can ask for a live pass from a vitals service it trusts before it lets a call through. That is where the two meet.

A vitals service has an identity of its own. It never gives a live pass to a heartbeat from its own key, and a guard refuses a live pass the agent signed itself, so an agent cannot vouch for itself.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'Are heartbeats and accountability optional add-ons?',
        a: `No. They come with every install.

A short-lived credential is fine for one call. But agents now work for hours, and somebody has to be able to tell, minute by minute, that the agent is still alive and still allowed to act.

So heartbeats, live passes (live_passes), authority freshness and the accountability records are part of \`pip install vouch-protocol\`, and of the SDKs in the other seven languages. The Rust core checks live passes, decayed trust and authority state, the same way it checks signatures.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
    ],
  },

  // =====================================================================
  // HOW DO I START
  // =====================================================================
  {
    id: 'start',
    aliases: ['developers'],
    audience: 'Getting started',
    title: 'From install to your first signed action',
    items: [
      {
        q: 'What is the fastest way to start?',
        a: `On Linux or macOS, one line installs the \`vouch\` command. On Windows, use \`pip install vouch-protocol\`.

\`\`\`bash
curl -fsSL https://vouch-protocol.org/install.sh | sh
\`\`\`

Then run \`vouch\` with no arguments and pick from a short menu: sign your git commits, or give an agent its own identity.

Want a full agent setup with no questions? \`vouch onboard --quick\` writes an identity, a policy file (\`vouch-policy.json\`), a verifier and a heartbeat config in one go.

New to this and want to learn by doing? [The first lesson](https://github.com/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.md) builds a protected MCP server (one with customer tools) in about ten minutes. With Vouch Protocol 5.0.0 or newer, [a second notebook](https://github.com/vouch-protocol/vouch/blob/main/examples/notebooks/01-first-guarded-server.ipynb) lets you start a guarded server, sign a call, and share a smaller permission with a second agent.`,
        helpLinks: [
          { label: 'Python quickstart', href: '/help/#quickstart-python' },
          { label: 'Onboarding wizard', href: '/onboard/' },
        ],
      },
      {
        q: 'Can I see it all work in 5 minutes?',
        a: `Yes. The 5-minute quickstart takes you from nothing to a working result, in Python or TypeScript:

1. Install: \`pip install vouch-protocol\` (and \`npm i @vouch-protocol-official/sdk\` for TypeScript).
2. Run \`vouch init\` to make your identity.
3. Sign a credential. It carries two signatures by default: Ed25519, and ML-DSA, which is built to hold up against quantum computers.
4. Check it.
5. Give a helper a job card from one prompt, such as "Look up 3 customers".
6. Watch the guard let 3 lookups through, and refuse the 4th and a delete the prompt never asked for.

Each step is one command or a few lines, and the guide shows what you will see. It needs Vouch Protocol 5.0.0 or newer. The Python steps are also one file you can run: [examples/quickstart_5min.py](https://github.com/vouch-protocol/vouch/blob/main/examples/quickstart_5min.py).`,
        helpLinks: [{ label: '5-minute quickstart', href: '/help/#quickstart-5-minutes' }],
      },
      {
        q: 'How do I use the identity I saved, the next time my Python program runs?',
        a: `One line opens it:

(new in 5.0.0: \`AgentIdentity.load()\` with no key; on 4.4.1, \`sign_tools\` already finds the identity \`vouch init\` saved)

\`\`\`python
from vouch import AgentIdentity

agent = AgentIdentity.load()  # the identity \`vouch init\` saved on this computer
\`\`\`

It is the same identity \`sign_tools\` signs as, so you never keep the DID by hand. If you saved several, name one with \`AgentIdentity.load(did="did:key:...")\` or \`VOUCH_DID\`. If yours is locked with a passphrase, set \`VOUCH_KEY_PASSPHRASE\` first. When nothing is saved yet, the error says to run \`vouch init\`.`,
      },
      {
        q: 'How do I add it to an agent I already have?',
        a: `Make an identity once with \`vouch init --yes\`, then wrap your tools:

\`\`\`python
from vouch import sign_tools

agent.tools = sign_tools([charge_invoice, send_email])
\`\`\`

Now every tool call is signed before it runs. The identity comes from the keystore \`vouch init\` wrote, or from \`VOUCH_KEY\`, so your agent code holds no keys. With no identity saved, a call does not run. It stops with a message that says to run \`vouch init\`. An agent that is already running picks up the new identity within about two seconds, with no restart. Fixed another problem with the identity (it was locked or damaged, several were saved and none was named, \`VOUCH_DID\` named one that isn't saved, or \`VOUCH_KEY\` was broken)? Restart the agent and it signs. For a locked one, set \`VOUCH_KEY_PASSPHRASE\` first.

\`sign_tools\` works with plain functions and with CrewAI, LangChain, LangGraph, AutoGen, AutoGPT, Vertex AI, Google ADK and OpenAI tools.

On the receiving side, \`vouch.verify(credential, public_key=..., mldsa_public_key=...)\` checks a credential from a did:key agent, using both of its public keys. A did:web agent needs neither. Or a guard checks it for you.`,
        helpLinks: [{ label: 'Framework integrations', href: '/help/#integrations' }],
      },
      {
        q: 'Which languages can I use?',
        a: `One Rust core does the cryptography and the protocol rules, and every SDK runs on it. So they all give the same answer, down to the same refusal reason.

- **Python**: \`pip install vouch-protocol\`. The fullest SDK: signer, verifier, guards, policy file, KMS, revocation, heartbeats and the \`vouch\` command.
- **TypeScript**: \`npm install @vouch-protocol-official/sdk\`, for Node and the browser.
- **Go**: the Go module and the sidecar.
- **Browser and Node (WebAssembly)**: \`npm install @vouch-protocol-official/core-wasm\`.
- **.NET**: \`dotnet add package VouchProtocol.Core\`.
- **Java and Kotlin**: on Maven Central, \`implementation("io.github.vouch-protocol:vouch-core:5.1.1")\`, for Java 21 or later.
- **Swift, C and C++**: native wrappers over the same core.

Signed media, sealed envelopes and signed tool checks are in every one of these since 5.0.0 (TypeScript SDK 6.0.0, Go sidecar 1.0.0).

Heartbeats and the vitals service run in all eight (the Rust SDK is \`vouch-core\` with its \`sdk\` feature).

Every one passes the same cross-language [test vectors](https://github.com/vouch-protocol/vouch/tree/main/test-vectors).`,
        helpLinks: [
          { label: 'TypeScript quickstart', href: '/help/#quickstart-typescript' },
          { label: 'Go and sidecar quickstart', href: '/help/#quickstart-go' },
          { label: 'Other languages', href: '/help/#other-languages' },
        ],
      },
      {
        q: 'Can my Go, .NET or Swift program use the identity `vouch init` saved?',
        a: `Yes. \`AgentIdentity.load()\` opens it in Python, Go, Rust, C++, .NET, Java and Swift, and finds the same file in each. In Go it is \`signer.LoadAgentIdentity(signer.Config{UseSaved: true})\` and in Rust \`AgentIdentity::load_saved(None)\`.

It follows \`VOUCH_KEY\`, \`VOUCH_DID\` and \`VOUCH_KEY_PASSPHRASE\`. If several identities are saved and you haven't chosen one, it stops and tells you. An identity whose lock is in your computer's vault opens in each of them with nothing to type.`,
      },
      {
        q: 'Where is my saved key kept, and is it safe on disk?',
        a: `The identity file stays in \`~/.vouch/keys\`. It is sealed, and the key that opens it (a small random lock) is kept in your computer's own vault:

- macOS: the Keychain
- Windows: DPAPI, the encryption Windows ties to your user account
- Linux: the TPM chip through \`systemd-creds\`, else your desktop keyring through \`secret-tool\`

So \`vouch init\` asks for no passphrase, and the identity opens for you, on this computer, with nothing to type. A copy of the file on a stolen disk or in a backup opens nowhere else.

That cuts both ways. The file alone is no backup: it is lost with this computer or your user account. To keep a copy, export it once and store that file somewhere safe:

\`\`\`bash
vouch keys convert --from-keystore <your DID> --out my-key.json
\`\`\`

No vault here, as in CI, containers or a server with no desktop? Then \`VOUCH_KEY_PASSPHRASE\` locks it, or you pass \`--no-passphrase\` to save it with no lock. If you give neither, nothing is saved, and the message prints the exact command to run again. For CI, a key from the platform's secret store in \`VOUCH_KEY\` is the better fit. \`VOUCH_VAULT\` picks one vault by name (\`keychain\`, \`dpapi\`, \`systemd-creds\`, \`secret-service\`), or \`none\`.

On a Mac, the first time a different program opens the lock (say, Go after Python saved it), macOS asks you once to allow it. Files you saved before, plain or with a passphrase, still open as they are.`,
        helpLinks: [{ label: 'DIDs and keys', href: '/help/#did-management' }],
      },
      {
        q: 'How does the heartbeat image keep its key in a container with no vault?',
        a: `A container has no OS vault. So the heartbeat image (\`ghcr.io/vouch-protocol/heartbeat\`) starts \`vouch vitals\` with \`--no-passphrase\` for you. On its first start it makes its own key in \`/data\` and keeps it there with no lock, readable only by the user it runs as. Keep \`/data\` on a volume only that user can read.

Want the key locked? Pass a passphrase from your secret store as \`VOUCH_KEY_PASSPHRASE\`, and give the same one on every start. It wins over \`--no-passphrase\`.

Have a key already? Mount its file and pass \`--key <file>\` in place of \`--create-identity\`.

Running \`vouch vitals --create-identity\` yourself on a machine with no vault, and with neither of those? It refuses to start, and the message names \`--no-passphrase\`, \`VOUCH_KEY_PASSPHRASE\` and \`--key\`.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'Is a thing called the same in every language?',
        a: `Yes. Each SDK spells it its own way, but it is the same word. The roots you trust are \`trusted_root\` in Python, \`trustedRoot\` in TypeScript, \`WithTrustedRoot\` in Go, and the \`trustedRoot\` option of \`verifyWithKeys\` in C++, .NET, Java and Swift.

An empty list of roots trusts nobody.

The help guide lists the names per language. It also says which of the three signatures (Ed25519, ML-DSA-44, SLH-DSA) each signing call makes.`,
        helpLinks: [{ label: 'One name in every language', href: '/help/#shared-names' }],
      },
      {
        q: 'Why does every SDK run on one Rust core?',
        a: `Because a rule written once can't drift.

Before, each language had its own copy of the checks, and small differences crept in: a reason worded differently here, an edge case missed there.

Now the rules live once, in Rust. Python calls them through a built-in extension, TypeScript through WebAssembly, Go through cgo, and Swift, Java, Kotlin, .NET and C++ through native bindings. The same credential gets the same answer in every language, down to the words of the refusal.

You still install one package per language, with nothing extra to set up.`,
        helpLinks: [{ label: 'Other languages', href: '/help/#other-languages' }],
      },
      {
        q: 'Will a check give the same answer on Windows, a phone and a microcontroller?',
        a: `Yes, from 5.1.0.

Some checks need maths. A robot's trust fades over time, and the check asks if it is still above a line. Computers can differ in the very last digit of such a sum, so right at the line one could say yes and another no. Vouch Protocol works the sum out itself, so every platform gets the same number.

For example, a trust weight that sits exactly on the 0.9 "critical" line is allowed everywhere. One the smallest step below it is refused everywhere.

The same goes for a node's standing, a predicted orbit position, whether a peer is inside a radio beam, and the tones of the sound mark. It also goes for a robot's speed worked out from its parts, a reputation score, and the wait a bigger AI step has to sit through.`,
      },
      {
        q: 'What does vouch init make, and do I need to host anything?',
        a: `On its own, \`vouch init\` makes a **did:key**, and you don't need to host anything. \`vouch whoami\` prints the DID when you need to share it. Signatures use two keys. The name holds one, and \`vouch whoami --mldsa-key\` prints the other. Anyone who has both can check your signatures, even offline.

Want a name on your own domain? There are two more options, and each needs one file on your website:

- \`vouch init --domain agent.example.com\` makes a **did:web**. Verifiers read its key from \`https://agent.example.com/.well-known/did.json\`, and \`vouch did-document --out did.json\` writes that file for you.
- \`vouch init --webvh agent.example.com\` makes a **did:webvh**. \`vouch did-log --out did.jsonl\` writes its signed history, which you upload to the address it prints.`,
        helpLinks: [{ label: 'The vouch command', href: '/help/#cli-reference' }],
      },
      {
        q: 'Can I make a did:webvh identity from TypeScript, Go or another language?',
        a: `Yes, from any of them. It writes and signs the first entry of the history log for your Ed25519 key, and gives you the new DID and the \`did.jsonl\` to host.

The same key, domain, path and time give the same DID in every language.

The call: \`vouch.did.webvh.create_log\` (Python), \`createDidWebvhLog\` (TypeScript), \`signer.CreateDIDWebVHLog\` (Go), \`did_webvh::create_log\` (Rust), \`vouch::create_did_webvh_log\` (C++), \`DidWebvh.CreateLog\` (.NET), \`DidWebvh.createLog\` (Java, Swift). On the command line, \`vouch init --webvh\`.`,
        helpLinks: [
          { label: 'Creating one from any language', href: '/help/#create-did-webvh' },
        ],
      },
      {
        q: 'Do I need to run the sidecar?',
        a: `Not to get started. Your Python or TypeScript code can sign directly.

Run the sidecar when a language model drives the agent. It keeps the key in its own process, away from the model.

It also helps in a mixed stack. Any language can ask it to sign over HTTP (\`POST /sign\`), with no Vouch Protocol SDK installed.

\`vouch sidecar\` finds the Go binary and starts it. The first time, it downloads the binary and checks it against the release's \`SHA256SUMS\`. It reads \`vouch-policy.json\` to decide what it may sign.`,
        helpLinks: [{ label: 'Deploying the sidecar', href: '/help/#sidecar-deployment' }],
      },
      {
        q: 'How do I know the sidecar binary I downloaded is genuine?',
        a: `The \`vouch\` packages check it for you before it ever runs.

Each GitHub release ships ready-made binaries, one per platform, with a \`SHA256SUMS\` file and a build provenance record.

When \`vouch sidecar\` or \`vouch-sidecar-ts\` downloads a binary, the package already knows the SHA-256 hash (a fingerprint of the file) that binary should have for that release. The download must match that pinned hash and the release's \`SHA256SUMS\` before it's made executable.

A copy kept in \`~/.vouch/bin\` is hashed again before every run. If it doesn't match, it's deleted, never run.

Set \`VOUCH_SIDECAR_NO_DOWNLOAD=1\` if you'd rather fetch the binary yourself.`,
        helpLinks: [{ label: 'Deploying the sidecar', href: '/help/#sidecar-deployment' }],
      },
      {
        q: 'Where does a service find its signing key?',
        a: `In \`VOUCH_KEY\`. It's the one setting for every Vouch Protocol service, and it takes one of these:

- a path to a key file
- \`kms:aws:<key>\` or \`kms:gcp:<key version>\` for a key in AWS KMS or Google Cloud KMS
- the key itself, inline
- \`ephemeral\` or \`ephemeral:<domain>\` for a throwaway key you ask for by name

With \`VOUCH_KEY\` unset, the keystore \`vouch init\` wrote (\`~/.vouch/keys\`) is used. Its lock is in your computer's vault, so nothing more is needed. \`VOUCH_DID\` picks the identity, and \`VOUCH_KEY_PASSPHRASE\` unlocks one saved with a passphrase. \`vouch init --env\` prints both lines for your shell.

Key files use one format: JSON with an \`id\` and a \`verificationMethod\` list of W3C Multikey entries. Have an older key? \`vouch keys convert\` moves it over once.`,
        helpLinks: [{ label: 'DIDs and keys', href: '/help/#did-management' }],
      },
      {
        q: 'What is the policy file?',
        a: `\`vouch-policy.json\` is the one file that tells every Vouch Protocol service what to allow.

The guards, the MCP signer, the vitals service, the sidecar and the media server all read it. Each one looks for it in this order: the path you pass, then \`VOUCH_POLICY\`, then \`./vouch-policy.json\`. Only the MCP signer reads \`~/.vouch/policy.json\` in place of the last one, because an AI assistant can start it in any folder.

\`\`\`bash
vouch policy init --root yourcompany.com     # for a server: whose agents may call
vouch policy init --signer --action ACTION   # for a signer: what it may sign
vouch policy check                           # check it and list every problem
\`\`\`

Its main parts are \`trust\` (whose credentials you accept), \`credential\` (how long one may live), \`checks\`, \`rules\` (which DID may do which action on which resource), \`freshness\`, \`network\`, \`heartbeat\` and \`signing\`.

Unknown or duplicate keys are refused, and \`vouch policy check\` points at each problem.`,
        helpLinks: [{ label: 'The policy file', href: '/help/#policy-file' }],
      },
      {
        q: 'Can I write the rules in Python instead of JSON?',
        a: `Yes. \`Rules\` writes the same rules as the policy file, in Python:

(\`Rules\` is new in 5.0.0; on 4.4.1 write the rules in a policy file.)

\`\`\`python
from vouch.policy import Rules

rules = Rules(target="crm", roots=["did:key:z6Mk..."]).allow("read_customer", resource="customers/**")
\`\`\`

It is read the same way the file is, so the checks are the same, and so are the messages when something is wrong. \`Rules()\` on its own allows nothing. Each \`.allow(...)\` adds one rule, and every rule needs a resource.

Pass it wherever a policy goes: \`Guard(rules)\`, \`FastMCP("crm", policy=rules)\`, or \`vouch.verify(credential, policy=rules)\`. \`vouch.verify\` then checks the credential against those rules too.`,
        helpLinks: [{ label: 'Write the rules in Python', href: '/help/#rules-in-python' }],
      },
      {
        q: 'Which pip extras are there?',
        a: `The base \`pip install vouch-protocol\` has everything signing and checking need. Everything else is an extra named after the feature, for example \`pip install "vouch-protocol[langchain]"\` or \`"vouch-protocol[mcp]"\`.

There's one extra per profile (such as \`robotics\` or \`budgets\`), per server (\`mcp-signer\`, \`vitals\`, \`media-server\`), per guard adapter (\`mcp\`, \`fastapi\`, \`hasura\`) and per framework. There are also support extras such as \`redis\`, \`metrics\`, \`tracing\`, \`spiffe\`, \`aws\` and \`gcp\`. \`all\` installs everything.`,
        helpLinks: [{ label: 'Installing only what you use', href: '/help/#install-extras' }],
      },
    ],
  },

  // =====================================================================
  // HOW IT KEEPS YOU SAFE
  // =====================================================================
  {
    id: 'safety',
    aliases: ['shield'],
    audience: 'Keeping you safe',
    title: 'Guards, revocation and live trust',
    items: [
      {
        q: 'What is a guard, and what does it check?',
        a: `A guard sits in front of a tool, like a door check. It refuses any call that doesn't carry the right signed credential.

Before the tool runs, the guard checks the credential, in this order:

1. It comes from an issuer you trust (checked before any key is fetched).
2. It covers this exact call: the same action, target and resource.
3. Its lifetime and any delegation chain fit the policy.
4. Your rules let this DID do it.
5. The signature is good and nothing in it is revoked.
6. It hasn't been used before.

If any check fails, the call is refused with a short, fixed reason such as \`untrusted issuer\` or \`credential already used\`. Over HTTP that becomes 401, 403, 503 or 413.

One guard engine runs behind MCP servers, FastAPI routes, the Hasura webhook, OpenAI tool calls and A2A agent cards. The MCP signer, the vitals service and the Go sidecar read the same policy file for their own checks. So a rule means the same thing everywhere.`,
        helpLinks: [{ label: 'Guards and policy rules', href: '/help/#guard-engine' }],
      },
      {
        q: 'If I trust a root, do I have to list every agent it delegates to?',
        a: `You don't write a rule for each agent. Name the root in \`trust.roots\`. An agent that carries a valid grant chain from that root is then accepted, within what its grant allows.

An agent with a web address identity (did:web) needs nothing more. A did:key agent signs with two keys, and its name holds only one, so the server also needs its [second key pinned](/help/#two-keys).

This is on by default once roots are set (the setting is \`trust.acceptDelegates\`). Each grant in the chain is checked from the root down, and a grant can only narrow the one above it.

To start, run \`vouch policy init --root yourcompany.com\`. To add another company later, run \`vouch trust partner.com\`.`,
        helpLinks: [{ label: 'Guards and policy rules', href: '/help/#guard-engine' }],
      },
      {
        q: 'How do I let an agent into a folder but keep a few files out?',
        a: `Add an \`except\` list to the rule. It names the parts the rule leaves out.

(\`except\` and \`--except\` are new in 5.0.0; not in 4.4.1.)

\`\`\`json
{
  "action": "read_file",
  "resource": "reports/**",
  "except": ["reports/salaries.csv", "reports/passwords.txt"]
}
\`\`\`

The agent can read \`reports/q3.txt\`. It can't read either file in the list. You can write the same rule from the command line:

\`\`\`bash
vouch policy init --root yourcompany.com --action read_file --resource reports --except reports/salaries.csv --except reports/passwords.txt
\`\`\`

The \`except\` holds for everyone its rule's block covers. In the \`"*"\` block, that is every caller. Under your own DID, it is you and every agent that works under your grant. For those calls of the same action and target, no other rule can open the files again. Not another rule in the file, not a rule for everyone (\`"*"\`), and not the rules of an agent you hand authority to. A signer won't sign such a call either.

An \`except\` closes the files to the action its own rule names. The rule above stops \`read_file\`, but it does not stop \`delete_file\`. To keep the files closed to every tool, put the same \`except\` on each rule that reaches the folder. Don't add a rule whose action is \`*\` only to hold the \`except\`: that rule also lets every tool use the rest of its resource.

Where an \`except\` holds, a call must name a plain path such as \`reports/q3.txt\`, whose parts hold only letters, digits, \`.\`, \`_\` and \`-\`, or an https address with a host name, such as \`https://api.example/items\`. Anything else is refused there, such as a space, an escape such as \`%70\`, a shell sign such as \`$HOME\`, or a letter outside plain ASCII such as the \`é\` in \`résumé.pdf\`. This holds for every call the rule's action and target cover, also outside the folder. So with the rule above, every \`read_file\` call must name a plain path, and a tool that signs only its arguments needs a resource of its own, such as \`resource="reports/{path}"\`. The caller gets the usual \`resource outside scope\`, with no detail. Only the server's log names the \`except\`.`,
        helpLinks: [{ label: 'Keep part of it out', href: '/help/#policy-except' }],
        meta: 'Specification 10.7.',
      },
      {
        q: 'How do I give an agent its grant without changing its code?',
        a: `Save the grant in a file, and name the file when you start the agent:

\`\`\`bash
VOUCH_GRANT=grant.json python3 agent.py
\`\`\`

Every call the agent signs is now signed under that grant. If the grant covers reading reports, the agent can read reports, and a call to delete one doesn't run.

The agent's tools have to say what they act on, for example \`resource="reports/{name}"\`. If one doesn't, its call is refused, and the refusal shows the line to write.

You can swap the file at any time, because it's read again for each call. If the file is missing or out of date, nothing runs. And while it's set, a model can't bring a wider grant of its own.`,
        helpLinks: [{ label: 'Permission chains', href: '/help/#delegation-chains' }],
      },
      {
        q: 'Why put the check in the tool server and not in the model?',
        a: `Because a model can be talked out of it. If the only thing between a prompt and a harmful action is the model deciding to follow a rule, a clever enough prompt wins.

The tool server doesn't care what the model was told. It asks for a credential that covers this exact call, checks the signature itself and applies its own rules. If anything is off, the tool never runs.`,
      },
      {
        q: 'Can someone replay a credential they copied?',
        a: `No. Every short-lived credential works once. The verifier remembers each one it accepts until it expires. A second try is refused with "this credential was already used", and the code \`nonce_replay\`.

That memory lives in one process. If you run several servers, give them one shared store, for example Redis through \`network.replayStore\` in the policy file or \`VOUCH_REPLAY_STORE=redis://...\`. Servers that share a store agree, even when each allows a different clock difference.

So sign a fresh credential for every call. Long-lived credentials (over 12 hours), such as a contributor badge, are meant to be shown many times, so they aren't remembered.`,
        helpLinks: [{ label: 'A protected web endpoint', href: '/help/#protect-an-endpoint' }],
      },
      {
        q: 'How long does a credential stay valid?',
        a: `As long as the signer chooses, within limits.

From the command line, \`vouch sign "approve order 42" --valid-for 2h\` sets it for one credential.

The sidecar's policy sets two limits. \`signing.defaultValidity\` (5 minutes unless you change it) applies to callers that don't ask. \`signing.maxValidity\` (1 hour unless you change it) is the most anyone may ask for.

The verifier has its own cap too: \`credential.maxLifetime\`, 1 hour by default and never more than 12 hours.`,
      },
      {
        q: 'Can my server limit how long a grant may last?',
        a: `Yes. Add \`maxGrantLifetime\` (new in 5.0.0; not in 4.4.1) to the credential section of the server's policy:

\`"credential": { "maxGrantLifetime": "30d" }\`

Now a call is refused when any grant in its chain lasts longer than 30 days, or has no end date. Every grant counts, so a short grant at the end does not hide a long one above it. A grant that lasts exactly 30 days is fine.

The limit can be from \`1m\` to \`400d\`. Leave it out and a grant lasts as long as whoever gave it chose. A sidecar or MCP signer with this setting also refuses to make a longer grant.`,
        helpLinks: [{ label: 'Permission chains', href: '/help/#delegation-chains' }],
      },
      {
        q: 'What if a credential runs out while it is being checked?',
        a: `The answer is no. A check can take a few seconds, for example when it looks up a key or a list on the web. If the credential's time runs out in those seconds, it is refused.

The same goes for anything the check depends on, such as a grant above it or a status list. This works the same in Python, TypeScript and Go. Sign a new credential, with enough time for the check.`,
        helpLinks: [{ label: 'When a credential runs out', href: '/help/#late-credential' }],
      },
      {
        q: 'Do my rules apply to calls made under a grant?',
        a: `Yes. Each call an agent makes under a grant is held to your policy's rules, one call at a time. A grant lets the agent act, and your rules still say what it may do.

A grant is never the credential for a call. To check a grant on its own with a policy, say so: \`vouch.verify(grant, policy=policy, as_grant=True)\`.`,
        helpLinks: [{ label: 'Use a policy in code', href: '/help/#policy-file' }],
      },
      {
        q: 'Is the report from vouch scan safe to share?',
        a: `Yes. It names the kind of key, the file, the line and a short hash. The key itself shows as \`[hidden]\`, also with \`--json\`. A key that looks typed, or a seed in a setting, gets no hash at all.

\`vouch scan\` also finds post-quantum keys and recovery shares, and looks in folders such as \`.github\`. If it can't open a file, it names it and exits with status 3, so a build stops there.`,
        helpLinks: [{ label: 'vouch scan', href: '/help/#cli-reference' }],
      },
      {
        q: 'Whose key checks a signed record, such as a trail export?',
        a: `The key of the party the record names. A trail export names who exported it, and an outcome commitment names its issuer. The signature has to come from that party. A record that names someone else is refused.

A \`did:key\` party holds one key, so only that key can sign for it. For any other party, such as a \`did:web\`, pass that party's own key when you check.`,
        helpLinks: [{ label: 'Audit trails', href: '/help/#audit-trails' }],
      },
      {
        q: 'What if the reputation store cannot answer?',
        a: `You get an error, not a score. For example, when Redis is down, a read raises \`ReputationStoreError\`. Catch it and treat the agent as one you don't know. An unknown score is never shown as a neutral one.

A signed reputation proof also counts only between its \`validFrom\` and \`validUntil\` dates.`,
        helpLinks: [{ label: 'Reputation', href: '/help/#reputation' }],
      },
      {
        q: 'How do I stop an agent at my server right now?',
        a: `Run one command in the folder that holds the server's \`vouch-policy.json\`:

\`\`\`bash
vouch revoke did:key:z6Mk...
\`\`\`

From the next call on, the server refuses that agent, and every call under a grant it gave or was given. No restart is needed. To stop one grant and leave the agent alone, name the file the grant is in: \`vouch revoke grant.json\`.

\`vouch revoke\` on its own shows who is stopped. \`vouch revoke --undo did:key:z6Mk...\` lets the agent in again.`,
        helpLinks: [{ label: 'Stopping an agent or a grant', href: '/help/#stop-an-agent' }],
      },
      {
        q: 'Can I stop an agent from Python?',
        a: `Yes (new in 5.0.0). Ask the guard on your server:

\`\`\`python
guard.revoke("did:key:z6Mk...")    # stop this agent
guard.unrevoke("did:key:z6Mk...")  # let it in again
\`\`\`

It changes the same list as \`vouch revoke\`, so it counts from the next call on, with no restart. To stop one grant, pass the grant, or its file as a path: \`guard.revoke(Path("grant.json"))\`. Text is always read as an agent's DID. \`guard.revoked()\` shows who is stopped. A script with no guard uses \`vouch.policy.revoke(what, policy="vouch-policy.json")\`.

Only you, the server's owner, can do this. No agent can reach these calls, so a stopped agent can't let itself back in. The other SDKs use the same names.`,
        helpLinks: [{ label: 'Stopping an agent or a grant', href: '/help/#stop-an-agent' }],
      },
      {
        q: 'Can I take a grant back on every server at once?',
        a: `Yes, when you gave it with \`--status-list\`:

\`\`\`bash
vouch delegate --to did:key:z6Mk... --action read --resource reports --status-list https://yourcompany.com/status/agents.json --out grant.json
\`\`\`

That gives the grant a place in a small list on your website. To take it back, run \`vouch revoke grant.json\` on the same computer, and put the file it names on your web server again. Every server that checks the grant reads that list, five minutes later at most.`,
        helpLinks: [{ label: 'Stopping an agent or a grant', href: '/help/#stop-an-agent' }],
      },
      {
        q: 'How do I revoke a credential, or a whole agent?',
        a: `There are two levels.

**One credential.** When you issue it, give it a status entry: a pointer to one bit in a status list you publish. To revoke it, set the bit and publish the list again. Verifiers check the bit by default and refuse a revoked credential.

**A whole agent.** For a stolen key or a retired agent, revoke its DID in the revocation registry. Every credential it signed stops working.

Vouch Protocol runs a test registry at [revocation.vouch-protocol.com](https://revocation.vouch-protocol.com) with a good credential and a revoked one, so you can watch a verifier tell them apart.`,
        helpLinks: [
          { label: 'Revoking one credential', href: '/help/#credential-status' },
          { label: 'Revoking a whole agent', href: '/help/#revocation' },
          { label: 'Try revocation for real', href: '/help/#try-revocation' },
        ],
      },
      {
        q: 'Can my agent read its own key from disk?',
        a: `Not if you start it with \`vouch run\` on Linux.

\`vouch run -- python agent.py\` starts the agent inside a fence the kernel enforces. The agent can open files in its workspace, the system folders a program needs, and any paths you add. Opening, writing and removing any other file is refused, for the agent and for anything it starts.

The Vouch Protocol key store is always outside the fence. So the sidecar keeps the key away from the model, and the fence keeps it away from the agent on disk.

The fence also closes local services by default, such as the session bus and SSH or GPG agents, which could otherwise act for the agent from outside. When the agent ends, \`vouch run\` stops anything it left running.

The fence doesn't close everything. On its own, the network stays open (a signed grant can close it, see the next question). The agent can also still change the permission bits and times of files it can name. The fenced runs guide lists exactly what is refused and what is left open.

\`vouch run --plan -- python agent.py\` shows the fence without running anything. It needs Linux 5.13 or newer and no administrator rights.`,
        helpLinks: [{ label: 'Fencing an agent with vouch run', href: '/help/#fenced-run' }],
      },
      {
        q: 'Can the kernel hold my agent to what its signed grant allows?',
        a: `Yes, on Linux. Start the agent with \`vouch run --grant FILE --grant-issuer DID\`, and the kernel itself enforces the grant, for the agent and for every process it starts.

The grant lists what the agent may do: which files it may read and write, which hosts and ports it may connect to, and which hosts it may ping. Anything not on the list is refused. That covers every file open, create, remove and rename, every outgoing connection, and every packet the agent's sockets send. The agent also can't signal or trace a process outside its own tree.

A few things keep it honest:

- You name who must have issued the grant, with \`--grant-issuer\`.
- A grant file the agent can write to is refused, so it can't rewrite its own rules.
- \`--audit FILE\` records every allow and deny as one line of JSON.
- If the kernel can't enforce the file and connection rules, \`vouch run\` stops instead of running the agent half-fenced.

It uses a small helper program, \`vouch-ebpf\`, and needs administrator rights to load it.`,
        helpLinks: [{ label: 'Kernel enforcement from a grant', href: '/help/#fenced-run' }],
      },
      {
        q: 'Can the kernel stop an agent that holds private data, untrusted input and a way out all at once?',
        a: `Yes, with labels in the grant you give \`vouch run --grant\`. Each entry can say what it is: \`private_data\` (data that must not leak), \`untrusted_input\` (content you do not control) or \`exfiltration\` (a way to send data out). These are the same three names \`vouch trifecta\` uses.

\`\`\`json
[
  {"kind": "file", "path": "/srv/customers", "ops": ["read"], "labels": ["private_data"]},
  {"kind": "file", "path": "/srv/work", "ops": ["read", "write"], "labels": []},
  {"kind": "connect", "host": "api.example.com", "port": 443}
]
\`\`\`

The kernel counts which of the three the agent and its sub-agents have touched in one run. Any two pass. The step that would add the third is refused, in any order, and the count can't be reset during the run. Here, once the agent has read the customer files, a connection to api.example.com is refused, because a host name always counts as \`exfiltration\` and \`untrusted_input\`. \`vouch run\` then tells you which label was refused and what to change.

A few rules keep the count honest:

- Once any entry has labels, every entry that allows write must list its labels too. Write \`[]\` for none.
- A host name, and port 53 for name lookups, always keep \`exfiltration\` and \`untrusted_input\`.
- No link may be made in a labeled place. No link, folder or file with a second name (a hard link) may be moved into or within one, so copy it in instead. A labeled folder that already holds a file with a second name is refused before the agent starts, and the message gives the command that fixes it. So is one with a mount that shows it at a second path, when the grant reaches that path with fewer labels. A link that leads out only gets a warning, since what is read through it counts the labels of where it leads, so a Python \`.venv\` link is fine.
- The agent's input and output count from the start: a terminal counts as nothing, a pipe or socket counts. A file, folder or device handed in, as in \`vouch run ... < customers.csv\`, also counts the labels the grant gives its path, and one that can't be tied to one path (deleted, or with a second name), or that the grant doesn't reach, counts as private_data. A shell here-string (\`<<<\`) often comes in as a deleted file, so it counts as private_data too; \`vouch run\` says so, and \`--breaker-start\` says what it really carries. \`vouch run\` names each stream and what it counted. \`--breaker-start\` says what they carry.

File labels need BPF LSM in the kernel. Without it \`vouch run\` refuses to start, or runs with the count off under \`--kernel-optional\`. A grant without labels works exactly as before.`,
        helpLinks: [{ label: 'Kernel enforcement from a grant', href: '/help/#fenced-run' }],
      },
      {
        q: 'Can someone who copies my agent\'s key file work under its job card?',
        a: `Not when the card is counted at your vitals service. Name it in the card: \`countedAt: {"vitals": "<its DID>"}\`. If the service also has a post-quantum key, the card can name that too, in \`vitalsKeys\` beside it (new in 5.1.0).

Then every call under the card needs two more things:

- A job pass from that vitals service, good for 30 seconds. The vitals service gives one only to the agent's running heartbeat session, and only for a card it counts, signed by an owner it trusts.
- A second signature over that very call, by a session key the running agent made in memory and never saved.

A copied key file has neither, so every guard refuses the call, with \`job_pass_missing\` or \`job_session_proof_missing\`.

If two copies of the key run at once, the vitals service sees two sessions and stops giving that agent job passes, old ones too. Only you, the job's owner, can lift that: \`vouch job unfreeze <agent DID> --vitals <URL> --card <card file>\`.

Someone who takes over the running agent itself, with its memory, can still act as it until you stop the job or pause that agent.`,
        helpLinks: [{ label: 'Reading a refusal', href: '/help/#reading-a-refusal' }],
      },
      {
        q: 'What stops a copied key from running two sessions?',
        a: `The vitals service notices, because each session names the one before it. This is called session lineage.

Each new heartbeat session names the session it follows, and the vitals service keeps one chain per agent. If the same key opens two sessions that both follow the same one, the key is held in two places.

The vitals service keeps the proof: the two signed openings, which anyone can check with \`verify_equivocation_proof\`. In \`enforce\` mode it also freezes that agent until its key is rotated.

Pick the mode with \`--session-lineage\`:

- \`report\` (the default) records and reports without refusing.
- \`enforce\` refuses.
- \`off\` ignores lineage.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'An agent lost its mandate a second ago. What stops its live pass from still working?',
        a: `A counter kept by the agent's authority. This is called authority freshness.

The authority behind an agent publishes a signed \`AuthorityState\`. It holds a status, such as \`active\`, \`suspended\` or \`revoked\`, and a counter that only goes up. Any change bumps the counter.

Each live pass records the counter it was issued under. A guard compares the two. For sensitive and critical actions, a guard that requires a live pass and has the new counter from the authority refuses the old live pass, however much time it has left, with a reason such as \`authority_epoch_stale:seen=7,live_pass=5\`.

You choose how strict to be for each action, in the \`freshness\` part of the policy file:

- \`routine\` uses time alone. It's the default.
- \`sensitive\` adds the counter check, with no network call.
- \`critical\` also asks for a live co-signed reading at the moment of the action.`,
        helpLinks: [
          { label: 'Authority freshness', href: '/help/#authority-freshness' },
          { label: 'See it: authority freshness', href: '/demos/authority-freshness/' },
        ],
      },
      {
        q: 'What is a live co-sign, and when do I need one?',
        a: `It's your authority's group signing its current state at the moment of one action. Use it for your most serious actions, such as moving a large sum.

The verifier sends a fresh one-time number, the nonce. The group signs its state with that number right now. The verifier accepts it only if the number matches, it's at most 30 seconds old, the group's key signed it and the status is active. So an old co-sign can't be used again. The group key can need 2 of 3 people.

Anyone with the group's public key can check it. Make and check: \`build_live_authority_cosign\` and \`verify_live_authority_cosign\` (Python), \`buildLiveAuthorityCosign\` and \`verifyLiveAuthorityCosign\` (TypeScript), \`signer.BuildLiveAuthorityCosign\` and \`signer.VerifyLiveAuthorityCosign\` (Go), \`authority_state::build_live_cosign\` and \`verify_live_cosign\` (Rust), \`vouch::build_live_authority_cosign\` and \`verify_live_authority_cosign\` (C++), \`LiveCosign.Build\` and \`Verify\` (.NET), \`LiveCosign.build\` and \`verify\` (Java, Swift).`,
        helpLinks: [
          { label: 'Live co-sign for serious actions', href: '/help/#live-cosign' },
          { label: 'Authority freshness', href: '/help/#authority-freshness' },
        ],
      },
      {
        q: 'Why does a heartbeat carry the authority state\'s digest and not the state itself?',
        a: `So nobody along the way can fake the authority's counter (its epoch).

The authority signs its \`AuthorityState\`. The agent's heartbeat signs only a digest of that state, a short fingerprint, and the full state travels next to it.

The vitals service checks the state under an authority it trusts, and only then records the epoch in the live pass. A verifier then checks the attached state itself.

So neither the agent nor anyone on the path can invent a newer or older epoch.`,
        helpLinks: [{ label: 'Authority freshness', href: '/help/#authority-freshness' }],
      },
      {
        q: 'Can I end all of one agent\'s grants at once?',
        a: `Yes. Give each grant the agent's current number, \`intent.delegateeEpoch\`. When you want the grants gone, raise the number and publish it to your guards. Every grant with the old number stops working.

Say a worker agent holds three grants with the number 0. Its authority publishes the number 1. A guard that has heard of it refuses all three.

Publish the new number to every guard first, and only then give new grants with it. A guard that has not heard it yet still accepts the old grants until they end. Once a guard checks numbers, it also refuses a grant with no number, so put a number in every grant before you turn this on. Python, TypeScript and Go check this.`,
        helpLinks: [{ label: 'Grant epochs', href: '/help/#grant-epochs' }],
      },
      {
        q: 'Can I give a grant that covers everything?',
        a: `No. \`vouch delegate\` refuses \`*\` as an action or a resource, because a grant names what it covers. It prints what to type instead. To cover a folder, name the folder, such as \`--resource reports\`. That covers everything under it.`,
        helpLinks: [{ label: 'Permission chains', href: '/help/#delegation-chains' }],
      },
      {
        q: 'Does a "*" rule let my own signer sign?',
        a: `Only when your policy trusts it. A \`*\` rule is for the callers you trust. The sidecar and the MCP signer sign by it when \`trust\` accepts their own DID, or under a grant that starts at one of your roots. Otherwise, run \`vouch policy init --signer --action ACTION\` to write a rule for your signer.`,
        helpLinks: [{ label: 'Rules for your own signer', href: '/help/#signer-rules' }],
      },
      {
        q: 'Can a request swap in a different grant from the one I set?',
        a: `No. When you set \`VOUCH_GRANT\` for the MCP signer or the sidecar, a request that brings its own grant is refused.`,
        helpLinks: [{ label: 'Rules for your own signer', href: '/help/#signer-rules' }],
      },
      {
        q: 'What if the shared stop list goes missing?',
        a: `Every call is refused until you put it back. That way a stopped agent never gets back in by accident. You make a shared list once, with \`vouch revoke --list PATH --new-list\`, and the other servers use it without \`--new-list\`.

You can also stop a heartbeat vitals service, an escrow or an authority. What it says then no longer counts, and neither does what it said before.`,
        helpLinks: [{ label: 'Stopping an agent or a grant', href: '/help/#stop-an-agent' }],
      },
      {
        q: 'Does vouch verify agree with my server?',
        a: `Yes, when you give it the same policy: \`vouch verify --policy vouch-policy.json credential.json\`. It uses the policy's keys, proofs, limits and rules, and it looks things up only where the policy lets it. A rule that needs a live session or a fresh sealed intent is checked only by a guard, so \`vouch verify\` says no there.`,
        helpLinks: [{ label: 'Guards and policy rules', href: '/help/#guard-engine' }],
      },
      {
        q: 'Which web addresses will a server look things up on?',
        a: `Set \`network.fetchHosts\` in the policy and the Python and TypeScript guards fetch DID documents, logs and status lists only from the hosts you list, matched exactly. A status list address must be \`https\`, with no user name or password in it. The Go guard asks your fetch function only for addresses on those hosts too.`,
        helpLinks: [{ label: 'Guards and policy rules', href: '/help/#guard-engine' }],
      },
      {
        q: 'Can I ask for a fresh sealed intent on the riskiest calls?',
        a: `Yes. Set \`intentSealMaxAge\` on a tier in the policy. The guard then needs a receipt for the call's sealed intent from your escrow, no older than you allow. No tier asks for it unless you set it.`,
        helpLinks: [{ label: 'Guards and policy rules', href: '/help/#guard-engine' }],
      },
      {
        q: 'Does a risky action need a witness before its wait counts?',
        a: `In Python, yes, by default. A witness says when the wait began. Pass the time you first saw the announcement: \`check_execution(execution, intent, key, seen_at=first_seen)\`. An escrow receipt or a transparency log receipt works too.

So if an agent announces a one-day wait and you saw it an hour ago, the action is refused until the day is over. A veto also counts from anybody whose key you pass in. If you want your own rule for how risky an action is, pass it as \`min_class\`.`,
        helpLinks: [{ label: 'Proof of Deliberation', href: '/help/#accountable-autonomy-overview' }],
      },
      {
        q: 'Can one reason be reused for another action?',
        a: `No. A justification is for one action only. The intent inside it must be the intent you sign, or signing stops.`,
        helpLinks: [{ label: 'Accountable autonomy', href: '/help/#accountable-autonomy-overview' }],
      },
      {
        q: 'Can I check a reputation proof as of an earlier date?',
        a: `Yes. \`verify_reputation_proof\` and \`verify_reputation_credential\` take \`at=\`, the moment to check, and \`clock_skew_seconds=\` from 0 to 120. The proof counts between its \`validFrom\` and \`validUntil\` dates. If the score store cannot answer, you get \`ReputationStoreError\`, so treat that agent as one you do not know. This is in Python. New in 5.0.0: \`at=\`, \`clock_skew_seconds=\` and \`ReputationStoreError\`.`,
        helpLinks: [{ label: 'Reputation', href: '/help/#reputation' }],
      },
      {
        q: 'How do I keep Pacing Profile totals over a restart?',
        a: `Save them and pass them back. Give \`AdmissionController\` the saved \`tally\` and \`admitted\`, \`NonceLedger\` the saved \`remaining\` and \`consumed\`, and \`LivenessChain\` the saved \`commitment\` and \`last_seen\`. A new \`LivenessChain\` has not lapsed, so pass the saved state. In the other languages the state goes in and comes back out of each call: \`admitWorkload\` takes and returns \`tally\` and \`admitted\`, and \`authorizeOversightStep\` returns the new \`ledger\`. Save them and pass them back.`,
        helpLinks: [{ label: 'The Pacing Profile', href: '/help/#pacing-profile-overview' }],
      },
      {
        q: 'Why do I need a key to check a log receipt or an outcome?',
        a: `A receipt is only worth something if you know who signed it. For a log or a committer with a \`did:key\`, the key is in the name. For any other party, such as a \`did:web\`, pass the key you know for them: \`log_public_key=\` for \`check_inclusion\` and \`check_consistency\`, and \`committer_public_key=\` for \`verify_attestation\`. Without it you get \`log_public_key_required\` or \`committer_public_key_required\`. New in 5.0.0: these two reasons.`,
        helpLinks: [{ label: 'Proving a track record', href: '/help/#outcome-evidence' }],
      },
      {
        q: 'Can I check a grant before I sign under it?',
        a: `Yes. Signing checks a grant by itself, so this is only for a look first. It checks the signatures of one grant or a whole chain and fetches nothing. It gives back \`refusal\`, empty when all is well, and \`unchecked\`, a list of what it had no key for.

It is \`check_parent_grants\` in Python (\`vouch.delegation.grants\`) and C++, \`check_parent_grants_json\` in Rust, \`checkParentGrants\` in TypeScript, Java and Swift, \`CheckParentGrants\` in Go and .NET.`,
        helpLinks: [{ label: 'Check grants', href: '/help/#grant-checks' }],
      },
      {
        q: 'Why is a signed call refused with "credential did not verify"?',
        a: `Most often, the server has only one of the agent's two keys.

A signed call carries two signatures by default. A did:web agent's web document lists both public keys, so the server can fetch them. A did:key name holds only one. The server's log then says that the policy pins no ML-DSA key for that DID.

To fix it, print the second key on the agent's machine:

\`\`\`bash
vouch whoami --mldsa-key
\`\`\`

Then pin it on the server, with the agent's DID and that key:

\`\`\`bash
vouch trust --mldsa-key DID=KEY
\`\`\`

Do the same for a did:key owner who gives grants. From 5.1.0 on, pinning the owner is enough when its grants name the agents' keys. If both keys are already pinned, the credential was changed after signing, has run out of time, or was signed with another key. The server's log says which check failed.`,
        helpLinks: [{ label: 'Pin a did:key\'s second key', href: '/help/#two-keys' }],
      },
      {
        q: 'Do I have to tell my server the keys of every agent?',
        a: `No. From 5.1.0 on, your server needs the company's keys and no others.

Say Acme has fifty agents, and each one signs with two keys. Your server is told Acme's two keys, once. Each grant Acme gives names the keys of the agent it is for. So the server checks both signatures of all fifty, and of the next agent Acme adds.

The agent writes down its name and its public keys, and sends the file to Acme. Nothing in it is secret:

\`\`\`bash
vouch whoami --keys > agent.txt
\`\`\`

Acme gives its grant to that file:

\`\`\`bash
vouch delegate --to agent.txt --action read --target acme --resource docs --out grant.json
\`\`\`

Your server names Acme once, with the same kind of file from Acme:

\`\`\`bash
vouch policy init --root owner.txt --target acme
\`\`\`

The server and the one who gives the grant both need 5.1.0. The log says who named an agent's key.`,
        helpLinks: [{ label: 'Pin a did:key\'s second key', href: '/help/#two-keys' }],
      },
      {
        q: 'Can a grant carry extra conditions, such as business hours?',
        a: `Yes. These conditions are called caveats. For example: only for shipped orders, at most 200 dollars, only in business hours.

A caveat travels down the chain of grants. An agent further down can add more, and cannot drop one. The verifier checks every caveat, offline.

It is in all eight SDKs. In Python it is \`vouch.profiles.reasoning.caveats\`.`,
        helpLinks: [{ label: 'Executable caveats', href: '/help/#accountable-autonomy-overview' }],
      },
      {
        q: 'Can Vouch Protocol warn me about a dangerous mix of tools?',
        a: `Yes. An agent that can read private data, read text a stranger wrote, and send data out is at risk from hidden instructions. People call this the lethal trifecta.

\`\`\`bash
vouch trifecta --scopes read_email,browse_web,send_email
\`\`\`

It says which abilities make up each of the three, and exits with 1, so a build can stop there.`,
        helpLinks: [{ label: 'Spot a dangerous mix of tools', href: '/help/#dangerous-mix' }],
      },
    ],
  },

  // =====================================================================
  // AI AGENTS
  // =====================================================================
  {
    id: 'agents',
    aliases: ['accountable-autonomy', 'root-of-trust'],
    audience: 'AI agents',
    title: 'Putting it to work in your agents',
    items: [
      {
        q: 'Which frameworks does it plug into?',
        a: `A long list, on both the signing side and the receiving side.

To sign, Python has integrations for LangChain, LangGraph, CrewAI, AutoGen, AutoGPT, OpenAI (function calling and the Agents SDK), Microsoft Agent Framework, Pydantic AI, AWS Strands Agents, LlamaIndex, the Claude Agent SDK, Google Vertex AI and ADK, A2A agent cards, n8n, Goose, Streamlit, MLflow and safetensors. Each one has a pip extra of the same name. In TypeScript, \`signAiSdkTools\` covers the Vercel AI SDK and \`signMastraTools\` covers Mastra.

No wrapper runs a tool unsigned on its own. If a call can't be signed, because there's no identity or it reaches outside the agent's grant, the tool doesn't run. In Python, the computer's admin account can let such calls run (see the next question). The TypeScript wrappers always refuse. The newer wrappers (Agent Framework, Pydantic AI, Strands, LlamaIndex, the Claude Agent SDK and Mastra) and OpenAI Agents SDK tools give the model the reason as the tool's answer. A function you signed yourself with \`@signed\` refuses for itself, inside any of them, and the framework reports that the way it reports any tool error. The others stop with an error that says what to fix, such as "run \`vouch init\`".

To receive, the guard adapters cover MCP servers, FastAPI, Hasura, OpenAI tool calls and A2A. They all run the same guard engine, so one policy file applies everywhere.

Examples for each are in [examples/05_integrations/](https://github.com/vouch-protocol/vouch/tree/main/examples/05_integrations).`,
        helpLinks: [
          { label: 'Framework integrations', href: '/help/#integrations' },
          { label: 'Agent Framework, Pydantic AI, Strands, LlamaIndex, Claude Agent SDK, Mastra', href: '/help/#more-agent-frameworks' },
        ],
      },
      {
        q: "What happens when a signed function can't be signed?",
        a: `It doesn't run. It's refused, and the message says what to fix, such as "run \`vouch init\`".

Two things change that in Python. (The TypeScript helpers always refuse.)

**It can ask you, once.** If no identity is saved at all and you're running the program yourself at a terminal, the first signed call asks:

\`\`\`text
No Vouch Protocol identity is saved on this computer, so pay can't be signed. Create one now and carry on? [y/N]
\`\`\`

Type y and the identity is made right there, the way \`vouch init\` makes it: saved in a file only you can read, with its lock in your computer's vault (or locked with \`VOUCH_KEY_PASSPHRASE\` when there is no vault). A short note says how to keep a backup. The call then signs and runs. Press Enter, say no, or don't answer within 60 seconds, and the call is refused (or runs unsigned, if the computer's admin account turned that on). Press Ctrl-C, and the program stops as usual, so the call never runs. It won't ask again until the program restarts. If you want to type a passphrase, run \`vouch init\` first, and the question never comes.

It never asks in CI, without a terminal, in a container, inside a full-screen program, or under a grant. Anything typed before the question shows up is thrown away. It doesn't ask when an identity is saved but can't be used, because a new one would hide the real problem. And the question goes to your terminal, never to the model, so a model can't answer it.

**The admin account can let such calls run unsigned.** Only your computer's admin account can turn it on: \`vouch unsigned run\` prints the one line to run with \`sudo\`. From then on, for your user on that computer, a call that can't be signed runs without a credential, and the log warns once for each kind of reason. A call under a grant, or one refused for its own arguments (such as a path with a \`..\` part), is still refused. \`vouch unsigned refuse\` prints the line that turns it back.

No code argument and no environment variable turns it on. The choice is a file only the admin account can write, named after your user in \`/etc/vouch/unsigned-calls\`.`,
        helpLinks: [
          { label: "When a call can't be signed", href: '/help/#when-a-call-cant-be-signed' },
        ],
      },
      {
        q: 'How do I protect an MCP server?',
        a: `Change one import. Every tool on the server then refuses to run without a credential that covers the call.

\`\`\`python
from vouch.guard.mcp import FastMCP          # replaces: from mcp.server import MCPServer
                                             # (or from mcp.server.fastmcp import FastMCP on mcp 1.x)
\`\`\`

\`\`\`ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
// replaces: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
\`\`\`

The client sends its credential in the request's \`_meta\`, under \`com.vouch-protocol/credential\`, so the model never sees it. In Python this needs \`pip install "vouch-protocol[mcp]"\`.

The server reads the policy file and won't start without one. This writes one for grants from your company:

\`\`\`bash
vouch policy init --root yourcompany.com
\`\`\`

Any agent holding a grant from your company may then call, and may do what its grant allows. A did:key agent also needs its [second key pinned](/help/#two-keys). The server tells each agent that connects what a call needs. A tool can opt out on purpose with \`@mcp.tool(unprotected=True)\`.

A grant usually names a folder or a table, such as \`reports\`. Tell the server what each call acts on, and such a grant covers the tool:

\`\`\`python
@mcp.tool(resource="reports/{path}")
def read_file(path: str) -> str:
    ...
\`\`\`

The server shows that template to the agents that connect, so they know what to sign. The signature covers what the template names, so name every argument that matters. For a tool that spends, \`amount="amount"\` names the argument that holds the amount.

The rules are an allow-list for every caller, your own company included, and a grant can only make a permission smaller. The server reads them when it starts, so restart it after a change. [The first lesson](https://github.com/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.md) builds a protected MCP server (one with customer tools) in about ten minutes.`,
        helpLinks: [{ label: 'A protected MCP server', href: '/help/#protected-mcp-server' }],
      },
      {
        q: 'Does it work with the newest version of MCP?',
        a: `Yes. In Python, \`vouch-protocol[mcp]\` works with both lines of the MCP Python SDK:

- **mcp 2.x** speaks the newest revision of MCP, from 2026-07-28. It needs Python 3.11 or newer.
- **mcp 1.x**, from 1.24 on, speaks the revisions before it. Many agent frameworks still pin it, so it keeps working too.

pip picks the line that fits the rest of your project. You change nothing in your code.

The newest revision changes how a call travels. There is no handshake any more, so a call can come with no session at all. A tool can also ask the caller a question, and the caller then sends the same call again with the answer.

None of that lets a call through unchecked. Each call needs a credential of its own, and each one is used once. So when a call is sent again with an answer, it needs a new credential. \`vouch connect\` signs each one for you. The check comes first, before the tool's own checks on its arguments and before any middleware on the server.

In TypeScript, \`@vouch-protocol-official/mcp-guard\` works with both lines too. On \`@modelcontextprotocol/sdk\` 1.24 and newer, import \`McpServer\` from \`@vouch-protocol-official/mcp-guard\`. On \`@modelcontextprotocol/server\` 2.x, import it from \`@vouch-protocol-official/mcp-guard/server\`.`,
        helpLinks: [{ label: 'A protected MCP server', href: '/help/#protected-mcp-server' }],
      },
      {
        q: 'How do I call a protected MCP tool from my own Python code?',
        a: `One line signs the call and sends it:


\`\`\`python
result = await agent_id.call(session, "read_customer", id=1, target="crm")
\`\`\`

\`agent_id\` is your \`AgentIdentity\`, and \`session\` is your MCP client session (on mcp 2.x, a \`Client\`). The server says what to sign for each tool, and \`call\` signs exactly that, with a new credential for each call. With a grant, leave out \`target=\`: the grant's target is used.

If the server doesn't say clearly what to sign, or the call doesn't fit, nothing is sent. You get \`CallNotSent\`, and the message says what to fix.`,
        helpLinks: [{ label: 'One line from Python', href: '/help/#call-from-python' }],
      },
      {
        q: 'How do I protect a web API?',
        a: `Add a \`RouteGuard\` as a FastAPI dependency. It reads your policy file by itself:

\`\`\`python
from fastapi import Depends, FastAPI
from vouch.guard.fastapi import RouteGuard

route_guard = RouteGuard()
app = FastAPI()

@app.post("/charge")
async def charge(passport=Depends(route_guard(action="charge"))):
    ...
\`\`\`

The credential arrives in the \`Vouch-Credential\` header.

The policy says who may sign (\`trust.issuers\`, \`trust.keys\` or \`trust.roots\`). With none of them set, the guard refuses to start, and the error tells you what to add.

TypeScript has the same guard, and the Hasura webhook takes the same policy.

Go, Rust, C++, .NET, Java and Swift have it too (new in 5.1.0): \`HttpGuard\` (\`HTTPGuard\` in Go) checks a request before your handler runs, with the same answers.`,
        helpLinks: [{ label: 'A protected web endpoint', href: '/help/#protect-an-endpoint' }],
      },
      {
        q: 'Can I cap what an agent spends, or how often it calls?',
        a: `Yes, both.

**One call**: a grant can say how much a single call may spend: \`vouch delegate --to AGENT_DID --action pay --resource pay --max-spend 100\`. On the server, name the argument that holds the amount, with \`@mcp.tool(resource="pay/{to}", amount="amount")\`. The agent signs the amount, and the server refuses a call that spends another one.

**Per day**: give the agent a signed budget credential, with limits per payment and per day. Check every payment with a \`BudgetVerifier\`. It checks and records in one step, so two payments at the same moment can't both use the same headroom. The day's and the month's total carry on when you renew the budget. To keep them over a restart too, add \`store=FileLimitStore("/var/lib/myapp/limits.json")\` (new in 5.0.0; not in 4.4.1), with the file's full path.

**Call rate**: a rate limiter caps how many calls one DID can make in a window. \`MemoryRateLimiter\` serves one process. \`RedisRateLimiter\` serves many, and says no when Redis can't be reached.`,
        helpLinks: [{ label: 'Budgets and rate limits', href: '/help/#budgets' }],
      },
      {
        q: 'Identity proves who acted. What stops an authorized agent from doing harm?',
        a: `Vouch Protocol keeps a record of each action that goes through a guard, much as institutions do for people they trust.

An agent can do something it's allowed to do and still cause damage. Vouch Protocol can't read its mind. What it can do is make the agent explain itself, wait, and leave a trail:

- **State the reason**: the agent writes down why it's acting, ties each reason to a real document by its hash (a fingerprint of the file), and locks that in before it acts.
- **Wait out a veto**: an action that can't be undone must announce itself, wait out a window, and survive any objection from a separate DID.
- **Carry rules down the chain**: conditions set at the top bind every agent below.
- **Prove the output**: tie an output to the model and the context it came from.
- **Log it in public**: send key actions to an append-only log that can't hide or rewrite an entry.

Each one is an ordinary signed credential.`,
        helpLinks: [
          { label: 'Accountable autonomy', href: '/help/#accountable-autonomy-overview' },
          { label: 'Guards and policy rules', href: '/help/#guard-engine' },
          { label: 'See them in the browser', href: '/demos/' },
        ],
      },
      {
        q: 'Where is the audit trail saved? Is it automatic?',
        a: `Yes, it is automatic (new in 5.0.0). Each guard writes \`vouch-audit.jsonl\` next to your policy file. With rules written in code and no policy file, it is in the current folder.

- One line for each decision, allowed or refused, written before the answer goes back.
- Each line holds the time, the agent's DID, the tool or route, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id. It never holds the call's arguments or secrets.
- Each line is linked to the one before it, so a changed or missing line shows.

Read it with \`vouch history <DID>\`. \`vouch policy check --show\` prints where a guard records. Guards in all 8 SDKs and the MCP guard all do this.`,
        helpLinks: [{ label: 'Audit trails', href: '/help/#audit-trails' }],
      },
      {
        q: 'Can I turn the audit trail off, or make it strict?',
        a: `Put one setting in your policy file:

- \`"audit": false\` turns recording off.
- \`"audit": {"file": "logs/audit.jsonl"}\` uses that file. A path that is not whole is read from the policy file's folder.
- \`"audit": {"required": true}\` refuses a call whose entry could not be written, with the reason \`audit not written\`. Use it for strict compliance. A required trail also waits until each entry is saved to disk before the caller gets the answer, so each call takes a few milliseconds longer. Without it, the guard hands each entry to the system, which saves it to disk soon after.

You can also set it in code, and code wins over the policy. In Python: \`Guard(policy, audit=False)\`. In TypeScript: \`new Guard(policy, { audit: false })\`. Every SDK has the same option.`,
        helpLinks: [{ label: 'Audit trails', href: '/help/#audit-trails' }],
      },
      {
        q: 'How do I keep a log nobody can quietly edit?',
        a: `Every guard already keeps one for its own decisions. To record other events, use an \`AuditTrail\`. Each entry holds the hash (a fingerprint) of the one before it, so changing or removing an entry breaks the chain.

A log cut short at the end still looks fine on its own. To catch that, keep a signed head (\`signed_head\`) somewhere the writer can't rewrite. Then \`verify_against_head\` reports \`truncated\` when entries are missing from the end.

TypeScript, Go, Rust, C++, .NET, Java and Swift have the same \`AuditTrail\`.`,
        helpLinks: [{ label: 'Audit trails', href: '/help/#audit-trails' }],
      },
      {
        q: 'How do I see everything one agent did, and can I trust it?',
        a: `Run \`vouch history <did>\`. It lays out everything your machine keeps about that agent in one timeline: the audit trail, the flight recorder, transparency log receipts, the grants it gave and got, a heartbeat vitals service's records and live_passes.

It also checks each record:

- **ok** means it checks out against a key you gave it or the agent's own did:key.
- **FAILED** means it was edited. It's shown, never hidden, because that's exactly what you're looking for.
- **unchecked** means nothing can vouch for it.

An agent can't vouch for its own audit trail, so give \`--audit-head\` a signed head from a keeper you trust. The command never goes to the network, and it never shows call arguments or keys.

If a signer uses post-quantum proofs, give its ML-DSA-44 key too, with \`--key DID=mldsa:MULTIKEY\`. Then the whole proof set is checked, and a record from that signer with no ML-DSA-44 proof is marked FAILED. Without that key, history has no way to know a post-quantum proof was expected, so a record that lost that proof would still look fine.`,
        helpLinks: [{ label: 'One agent\'s history', href: '/help/#agent-history' }],
      },
      {
        q: 'Can an agent prove a track record it cannot fake?',
        a: `Yes. The agent signs its prediction or verdict before the result is known, so the call can't change later.

It can sign only a salted fingerprint of the call (a hash with a random value mixed in), so the call stays private until later. Once the result is in, a settlement record reveals the call and binds the real outcome to it. A neutral party can sign that record.

Reputation works the same way. A score is computed from signed receipts by a public function. So anyone can fetch the receipts and compute it again, instead of trusting a server's number. A signed score or threshold proof counts only between its dates, so an old one can't pass for a current one.`,
        helpLinks: [
          { label: 'Proving a track record', href: '/help/#outcome-evidence' },
          { label: 'Reputation', href: '/help/#reputation' },
        ],
      },
      {
        q: 'Can I use one identity on several devices, or split a key between people?',
        a: `Yes to both.

**Several devices**: each device makes its own key and keeps it. Your root identity signs a grant for each device, and the device signs under that grant. The private key never travels. Lose a device and you revoke it. Lose the root and you rebuild it from a threshold of backup shares.

**Several people**: with threshold signing (FROST), a key is split among custodians, and any threshold of them can sign together. The full key never exists in one place, not even while signing. The result is a normal Ed25519 signature.`,
        helpLinks: [
          { label: 'One identity on many devices', href: '/help/#cross-device-identity' },
          { label: 'Signing with several custodians', href: '/help/#threshold-signing' },
        ],
      },
      {
        q: 'What is the root of trust for agents?',
        a: `An optional way to show who stands behind an agent. Think of a country, its passport offices and the passports they issue.

A verifier pins one root. The root recognizes issuers. A recognized issuer vouches for an agent. To check any agent, the verifier walks that short chain back to the root it already trusts.

There's no central root. Anyone can run one with \`vouch root init\`: a company for its fleet, a marketplace for the agents it lists.

\`vouch agent enroll\` writes a portable identity bundle, and \`vouch agent verify --bundle FILE --root DID\` checks it. With did:key at every step, the whole chain checks offline, once you pin each signer's ML-DSA key.`,
        helpLinks: [{ label: 'A root of trust for agents', href: '/help/#root-of-trust' }],
      },
      {
        q: 'What is the Pacing Profile?',
        a: `A set of checks (\`vouch.profiles.pacing\` in Python) that let one party prove it kept to an agreed pace of AI development, to someone who can't see inside.

For example: did anyone go over a compute limit? Were safety thresholds fixed before the results came in? Did oversight grow with capability?

Every record is an ordinary signed credential, so it checks like any other.

All of them are in every language since 5.0.0.`,
        helpLinks: [{ label: 'The Pacing Profile', href: '/help/#pacing-profile-overview' }],
      },
      {
        q: 'Does a signed tool keep its grant if I sign it again?',
        a: `Yes. Signing a signed function again changes only the settings you give. A grant, a signer or a spending cap stays.`,
        helpLinks: [{ label: 'Framework integrations', href: '/help/#integrations' }],
      },
      {
        q: 'Where do I put @signed?',
        a: `Directly on the function, under your other decorators. Then it signs the arguments your function really gets.`,
        helpLinks: [{ label: 'Where @signed goes', href: '/help/#where-signed-goes' }],
      },
      {
        q: 'Can each task get only the tools it needs?',
        a: `Yes, with the tool governor profile in Python (\`vouch-protocol[governor]\`). It turns the owner's request into short grants for that one task, and each tool checks every call against them. For example, a grant to send one email to one person cannot be used for a second email or another address.`,
        helpLinks: [{ label: 'Tool-call governor', href: '/help/#tool-governor' }],
      },
      {
        q: 'Is Vouch Protocol an A2A extension?',
        a: `Yes, from 5.1.0. A2A lets an agent card list extensions, and each one keeps its own data in its own place. List [our extension](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md) in the card's \`capabilities.extensions\`, and \`sign_agent_card\` puts the credential there. Every language can sign a card and check one.

An A2A message can also carry a signed call, in the message's \`metadata\`. A card that does not list the extension works as before.`,
        helpLinks: [{ label: 'The A2A extension', href: '/help/#a2a-extension' }],
      },
      {
        q: 'How long does a signed agent card last?',
        a: `30 days, when the card lists the Vouch Protocol A2A extension and you do not say another time. That is also the most a guard takes by default. \`sign_agent_card(agent, card, valid_seconds=86400)\` makes it one day.

A card you replaced still passes until its credential ends. So choose a shorter time if your addresses change often. New in 5.1.0.`,
        helpLinks: [{ label: 'The A2A extension', href: '/help/#a2a-extension' }],
      },
      {
        q: 'Why does my signed agent card not match after my A2A library served it?',
        a: `The library wrote the card in another way. For example, A2A's Python library adds a \`url\` when the card also lists an older interface. That makes it another card.

Give \`sign_agent_card(agent, card)\` the library's own \`AgentCard\`, and serve the JSON it returns. It signs the card the way the library serves it. On the other side, check the text of the card as you received it.`,
        helpLinks: [{ label: 'The A2A extension', href: '/help/#a2a-extension' }],
      },
      {
        q: 'Can my agent card have an A2A signature too?',
        a: `Yes, when the card lists the Vouch Protocol extension. Sign with Vouch Protocol first, then with your A2A library, because A2A's signature covers the whole card.

The Vouch Protocol check does not verify A2A's \`signatures\`, and someone can add or remove them without breaking the credential. If you rely on them, verify them with your A2A library.`,
        helpLinks: [{ label: 'The A2A extension', href: '/help/#a2a-extension' }],
      },
      {
        q: 'What does a signed agent card have to get right?',
        a: `Its addresses must be the signer's own, written as plain \`https\`. A card signed by \`did:web:agents.acme.com\` can list \`https://agents.acme.com/a2a\`, and an address on another host is refused unless your policy lists the signer, or a grant from one of your trusted roots names that address. Every language checks this.`,
        helpLinks: [{ label: 'A protected web endpoint', href: '/help/#protect-an-endpoint' }],
      },
      {
        q: 'Can I check who wrote which lines of code?',
        a: `\`vouch attribute verify\` checks the signatures and that every region is accounted for. Add \`--check-files\` to check the files on disk too.`,
        helpLinks: [{ label: 'The vouch command', href: '/help/#cli-reference' }],
      },
      {
        q: 'Can the Go guard read an agent\'s DID document?',
        a: `Yes. Give it one function that gets JSON from a URL, with \`signer.WithGuardDIDDocumentFetcher(getJSON)\`. The guard works out the address from the agent's \`did:web\` name and reads the keys from the document. If the agent lists a post-quantum key there, the guard asks for that signature too.

It asks your function only for agents your policy accepts, and only for hosts in \`network.fetchHosts\`. Your function should use HTTPS only, follow no redirects, reach public addresses only, set a time limit and a size limit, and reject a document that names a member twice. \`signer.WithGuardDIDLogFetcher\` does the same for \`did:webvh\`. New in 5.0.0.`,
        helpLinks: [{ label: 'Guards and policy rules', href: '/help/#guard-engine' }],
      },
      {
        q: 'Which languages can put a guard in front of their code?',
        a: `All eight: Python, TypeScript, Go, Rust, C++, .NET, Java and Swift. Each checks a credential the same way and gives the same answers, because they share one core.

You give a guard your policy file, or rules written in code, and ask it about one call. In Java: \`new Guard(Policy.load()).run(credential, call, () -> readReport())\` runs \`readReport\` only when the call is allowed. Python has \`vouch.guard.require\`, TypeScript \`requireGuard\`, Go \`signer.GuardFunction\`, Rust \`sdk::Guard::run\`, .NET \`Guard.Run\`, Swift \`Guard.run\`, and C++ has \`vouch::Guard\`. New in 5.0.0: the guard in Go, Rust, C++, .NET, Java and Swift.`,
        helpLinks: [{ label: 'Guards in every language', href: '/help/#guards-every-language' }],
      },
      {
        q: 'Can a guard check an A2A agent card, an OpenAI tool call or a Hasura request?',
        a: `Yes, in every language. The names:

- Agent card: \`check_agent_card\` (Python), \`checkAgentCard\` (TypeScript, Java, Swift), \`CheckAgentCard\` (Go, .NET), \`check_agent_card\` (Rust, C++).
- OpenAI tool call: \`check_tool_call\` (Python), \`checkToolCall\` (TypeScript), \`CheckOpenAIToolCall\` (Go, .NET), \`checkOpenAIToolCall\` (Java, Swift), \`check_openai_tool_call\` (Rust, C++).
- Hasura: \`HasuraWebhook\` in every language.

A guard can also ask a list of revoked agents. Go asks only through a function you give it. New in 5.0.0: these checks outside Python.`,
        helpLinks: [{ label: 'Guards in every language', href: '/help/#guards-every-language' }],
      },
      {
        q: 'How does my client know what to sign for a tool?',
        a: `The guarded MCP server (such as one for your files or GitHub) says so. Each tool carries it in \`_meta\`: a resource template, or \`{"arguments": "all"}\` when the whole set of arguments is signed. \`call\` reads that and signs exactly it.

A tool whose resource or amount is worked out by a function says nothing there, because only the server knows the function. So \`call\` does not send a call to it, and tells you why. New in 5.0.0: \`call\`.`,
        helpLinks: [{ label: 'Call a guarded tool', href: '/help/#mcp-call' }],
      },
      {
        q: 'Can I keep an audit trail and commit to outcomes outside Python?',
        a: `Yes. TypeScript, Go, Rust, C++, .NET, Java and Swift can keep an audit trail, commit to an outcome before an action, read an agent's history, pass on a permission with limits, and make a big action wait so a person can stop it.

The audit trail is \`AuditTrail\` in every language. Outcomes are \`commit_outcome\` (Python, C++), \`commitOutcome\` (TypeScript), \`signer.CommitOutcome\` (Go), \`sdk::commit_outcome\` (Rust) and \`Accountability.commitOutcome\` (.NET spells it \`CommitOutcome\`; Java and Swift \`commitOutcome\`). Waiting is \`commit_intent\` or \`commitIntent\`, in the same style. New in 5.0.0: these records outside Python.`,
        helpLinks: [{ label: 'Records in every language', href: '/help/#accountability-languages' }],
      },
      {
        q: 'Can I sign pictures, send sealed envelopes and check signed tools outside Python?',
        a: `Yes. TypeScript, Go, Rust, C++, .NET, Java and Swift can sign a picture or a sound and check who made it, send a credential in a sealed envelope, sign where an agent can be reached, and check a signed tool before calling it. Your own code still opens the files and connects to the network.

For pictures it is \`sign_image_native\` in Python, \`signImageNative\` in TypeScript, Java and Swift, and \`SignImageNative\` in Go and .NET. New in 5.0.0: these outside Python.`,
        helpLinks: [{ label: 'Sign pictures and sound', href: '/help/#signed-media' }],
      },
      {
        q: 'Can I check an AP2 or x402 payment against a spending limit?',
        a: `Yes. You sign a budget for the agent. Before money moves, you pass the payment's amount, currency and payee to \`verify_mandate_within_budget\`, and it says yes or why not.

For daily and monthly totals, use a \`BudgetVerifier\`. Vouch Protocol checks the limit. Your payment library moves the money.`,
        helpLinks: [{ label: 'Check an AP2 or x402 payment', href: '/help/#agent-payments' }],
      },
      {
        q: 'Can I sign a plain JSON document?',
        a: `Yes. \`build_proof\` puts a signature on any JSON document, and \`verify_proof\` checks it.

\`\`\`python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch.crypto.data_integrity import build_proof, verify_proof

key = Ed25519PrivateKey.generate()
document = {"@context": ["https://www.w3.org/ns/credentials/v2"], "id": "urn:uuid:1", "note": "hello"}
document["proof"] = build_proof(document, key, "did:web:example.com#key-1")

print(verify_proof(document, key.public_key()))  # True
document["note"] = "changed"
print(verify_proof(document, key.public_key()))  # False
\`\`\`

This adds one signature, Ed25519. To add ML-DSA as well, use \`sign_dual\`.`,
        helpLinks: [{ label: 'Which signatures each call makes', href: '/help/#shared-names-signatures' }],
      },
      {
        q: 'Can I load my audit trail into BigQuery?',
        a: `Yes. \`vouch audit export audit.jsonl --format bigquery --out actions\` checks the trail first, then writes the two files BigQuery loads. A trail that was changed is refused, and nothing is written.`,
        helpLinks: [{ label: 'Send a trail to BigQuery', href: '/help/#audit-export' }],
      },
      {
        q: 'What is the canary chain?',
        a: `It is a way to catch a copied key. Each heartbeat promises a secret and reveals the one promised last time. A second copy of the agent does not know the secret, so its chain breaks and the vitals service can tell.`,
        helpLinks: [{ label: 'Trust that stays live', href: '/help/#state-verifiability-quickstart' }],
      },
    ],
  },

  // =====================================================================
  // SWARMS
  // =====================================================================
  {
    id: 'swarms',
    audience: 'Swarms',
    title: 'Swarms of agents and job cards',
    items: [
      {
        q: 'What if my agent makes 100 helpers?',
        a: `Each helper gets its own identity and signs its own calls, so you can see which one did what. Each gets the same permission or less, never more.

There is no built-in cap on how many helpers an agent makes, because a cap pushes people to share keys instead.

All 100 share one set of limits from your job card, so 100 helpers can't do more than one agent could.`,
        helpLinks: [
          { label: 'Job cards', href: '/help/#job-cards' },
          { label: 'Swarms of agents, explained', href: '/concepts/swarms/' },
        ],
        meta: 'Specification 9.2.1. New in 5.0.0.',
      },
      {
        q: 'Do they share one limit?',
        a: `Yes. Every call by the agent and any helper that goes through a guard counts against the limits on the job card you approved.

"20 different customers" means 20 for the whole family, never 20 each. Looking up the same customer twice uses one slot.`,
        helpLinks: [{ label: 'Try it: one limit for the whole family', href: '/demos/job-card/' }],
        meta: 'Specification 9.2.1. New in 5.0.0.',
      },
      {
        q: 'My agent called its own tools past the card and nothing was refused. Why?',
        a: `The card is checked by a guard, a small check in front of each tool. A tool your agent calls as a plain Python function, with no guard in front, is never checked or counted.

Give each tool a guard. Wrap the tools with \`sign_tools(tools, guard=guard)\`, or call tools on a server that has a guard. Then a call past the card is refused before the tool runs.

When the agent stops, \`vouch job\` tells you what the guards checked. If no call reached a guard, it says so: the card checked nothing.`,
        helpLinks: [{ label: 'Job cards', href: '/help/#job-cards' }],
        meta: 'Specification 9.2.1. The message when no call reached a guard is new in 5.1.1.',
      },
      {
        q: 'My agent works all night. How does it stay trusted, and how do I stop it?',
        a: `Heartbeats keep trust live while the agent works. The job card keeps it inside the job.

Its heartbeat shows it is alive and still allowed. It does not show the agent is behaving. Guards decide that, one call at a time, against the job card.

To stop it in the middle, run \`vouch revoke\` with the card's file, or \`vouch revoke st_...\` with the id \`vouch job\` printed, and every call under the card is refused from then on. Work done before the stop stays done.`,
        helpLinks: [
          { label: 'Long sessions, explained', href: '/concepts/long-sessions/' },
          { label: 'Stopping an agent', href: '/help/#stop-an-agent' },
        ],
      },
      {
        q: 'Can I stop them all?',
        a: `Yes, at a server. Revoke the lead, and every helper under it is refused there at once. Other servers see it within about 5 minutes.

To stop a whole job, revoke it by the id \`vouch job\` prints (or by its card file):

\`\`\`bash
vouch revoke st_...
\`\`\`

Every call under that card is then refused on this computer. Work done before the stop stays done.`,
        helpLinks: [{ label: 'Stopping an agent or a grant', href: '/help/#stop-an-agent' }],
      },
      {
        q: 'What if a helper is made in secret?',
        a: `It still works under your job card. A helper can only act through a grant that comes from the card, and that grant carries the card's limits.

So whatever it does counts against the same family limits, and anything off the card is refused. A call made with the lead's own key counts the same way.`,
        helpLinks: [{ label: 'Job cards', href: '/help/#job-cards' }],
      },
      {
        q: 'What about actions I never asked for?',
        a: `Anything not on the job card is refused, before your tool does anything, and the guard says why.

Things that cannot be undone, like a deploy, a delete or a payment, wait for your yes. You say yes to that one call, for that one agent, with \`vouch job approve\`.`,
        helpLinks: [{ label: 'Why was my call refused?', href: '/help/#why-refused' }],
      },
    ],
  },

  // =====================================================================
  // ROBOTICS
  // =====================================================================
  {
    id: 'robotics',
    // Older per-capability anchors land on this one robotics section.
    aliases: ['robotics-identity', 'robotics-provenance', 'robotics-capability',
      'robotics-handshake', 'robotics-blackbox', 'robotics-passport', 'robotics-liveness',
      'robotics-revocation', 'robotics-safety-record', 'robotics-perception', 'robotics-lease',
      'robotics-disconnected', 'robotics-quorum', 'robotics-lifecycle', 'robotics-conformance',
      'robotics-pq', 'robotics-embodiment', 'robotics-custody', 'robotics-access',
      'robotics-fusion', 'robotics-wear', 'robotics-consent', 'robotics-halos',
      'robotics-evidence-pack', 'robotics-vla-loop'],
    audience: 'Robots',
    title: 'Identity and accountability for robots',
    domain: 'robotics',
    items: [
      {
        q: 'Does Vouch Protocol work for robots?',
        a: `Yes. A robot is an AI agent with a body, so everything Vouch Protocol does for software agents applies: a DID, signed actions, delegation, revocation and heartbeats.

A body brings new questions. Is this the same machine? How hard may it push? What did its camera see? Who stopped it?

The robotics profile (\`vouch.profiles.robotics\`) answers each one with a signed credential that anyone can check offline, in any language.`,
        helpLinks: [
          { label: 'Getting started with robots', href: '/help/#robotics-getting-started' },
          { label: 'Robotics overview', href: '/robotics/' },
        ],
      },
      {
        q: 'Can I use Vouch Protocol in self-driving cars?',
        a: `Yes. A self-driving car, robotaxi, truck or delivery vehicle is a robot on the road, and the robotics profile covers it.

Twelve guides walk through it with code that runs: vehicle identity, software updates, the operating domain, remote operation, perception and localization, car-to-car messages and platooning, depots and charging, the event recorder, revocation in a tunnel with no signal, wear and resale, passenger consent, and the in-car AI assistant.

Start with the [autonomous vehicles guide](https://github.com/vouch-protocol/vouch/blob/main/docs/guides/autonomous-vehicles/README.md).`,
      },
      {
        q: 'What can it do for a robot?',
        a: `The capabilities fall into five groups:

- **Identity, bodies and ownership**: an identity tied to the robot's hardware, a record of which model and settings it ran, a passport anyone can scan, and a signed history of owners and keys.
- **Limits and stops**: force, speed and zone limits checked before every move, a verifiable emergency stop, a two-person rule, and trust that fades when the robot goes quiet, where the verifier asks for a heartbeat.
- **Evidence and logs**: an encrypted black box anyone can audit, signed sensor frames, a safety record, and evidence mapped to safety regulations.
- **Fleets and buildings**: a handshake between robots from different companies, door and elevator access, and handoffs between people and robots.
- **No connection**: authority the robot can check with no network, from a warehouse aisle to orbit.`,
        helpLinks: [
          { label: 'Identity, bodies and ownership', href: '/help/#robotics-identity-and-bodies' },
          { label: 'Limits, stops and live trust', href: '/help/#robotics-safe-actions' },
          { label: 'Evidence, logs and regulations', href: '/help/#robotics-evidence' },
          { label: 'Fleets, partners and buildings', href: '/help/#robotics-fleets' },
          { label: 'Working without a connection', href: '/help/#robotics-disconnected-ops' },
        ],
      },
      {
        q: 'How is a robot\'s identity different from a software agent\'s?',
        a: `It adds a hardware root. That's a small chip, such as a TPM or a secure element, holding a key the rest of the machine can't read out.

The robot signs its identity with its own key, and the chip signs a binding that ties that key to the robot's DID. A verifier checks both. Copy the identity onto other hardware and the chip's signature no longer matches, so a cloned robot fails.

On a laptop, a software stand-in plays the chip, so you can build and test with no special hardware.`,
        helpLinks: [{ label: 'A hardware-rooted identity', href: '/help/#robotics-identity' }],
      },
      {
        q: 'How do I stop a robot, and prove who stopped it?',
        a: `There are three tools, for three situations.

**Right now**: a kill switch credential says who stopped the robot, what it covers and why. Give the robot a list of authorities allowed to stop it, and a stop from anyone else is refused.

**Everywhere**: to cancel a credential for every verifier, set its bit in a status list. For a stolen or captured robot, revoke its whole DID.

**Before a dangerous step**: a physical quorum asks for approvals from several people first. One approver signing twice still counts once.`,
        helpLinks: [
          { label: 'Limits, stops and live trust', href: '/help/#robotics-safe-actions' },
          { label: 'Revoking a robot', href: '/help/#robotics-revocation' },
        ],
      },
      {
        q: 'What happens if a robot\'s limits have a typo, or a move leaves a value out?',
        a: `The move is refused.

A robot's limits use five names: \`maxForceN\`, \`maxSpeedMps\`, \`maxSpeedNearHumansMps\`, \`allowedZones\` and \`shiftWindows\`. Limits that set none of them, or that spell one wrong, allow nothing. So \`{"maxForceNN": 20}\` stops the robot, and the reason says which name is unknown.

A move has to give each value its limits name. If the limits cap force, the move says its force. If they list zones, the move says its zone. A move that leaves one out comes back as \`field_missing\`. A move that doesn't say whether a person is near is checked against the slower near-people speed. To say no one is near, say so: \`near_humans=False\` in Python, \`near_humans: Some(false)\` in Rust, \`nearHumans: false\` in TypeScript and JSON, \`NoHumansNear: true\` in Go.

The same goes for a robot's heartbeat. It counts the robot as live only when its moves were checked against limits it could read. A heartbeat built with no limits says nothing about how the robot moved, so it does not count.

The same rules hold for leases, grants for a region, operating domains and handovers, in every language. A check also stops when its request spells a name wrong, such as \`subjectDID\` for \`subjectDid\`, so a pin on the robot is never skipped.`,
        helpLinks: [{ label: 'Physical limits', href: '/help/#robotics-capability' }],
      },
      {
        q: 'Can a robot be trusted with no connection home?',
        a: `Yes. Credentials check offline against keys the robot already holds. So two robots can recognise each other and pass authority with no network.

A delegation lease is a short-lived grant the robot checks on its own. It bounds force, speed and zones for a fixed window, and a lease handed down can only narrow the one above it.

The hard part is revocation. A disconnected robot only has the status list from its last contact. A freshness check weighs how old that copy is against how serious the action is, and says no when the copy is too old.

Before it leaves, during a contact window, the robot loads the keys it will trust.`,
        helpLinks: [{ label: 'Working without a connection', href: '/help/#robotics-disconnected-ops' }],
      },
      {
        q: 'Can a group of robots vouch for a reading together?',
        a: `Yes, and nobody can skip the checks along the way.

The group checks cover agreement between nodes, a confirmed location, cross-checked perception, a node's standing and quarantine. They take the robots' signed credentials as they are, and the Rust core verifies each one before it counts it. No language can hand in a list that says "already checked".

They also fail closed: when something is missing, the answer is no. Give them member credentials but no set of trusted issuers, and they trust nobody. No vote counts, a node's standing is zero, and votes nobody vouched for can't put a robot in quarantine.`,
        helpLinks: [{ label: 'Fleets, partners and buildings', href: '/help/#robotics-fleets' }],
      },
      {
        q: 'How long can a robot\'s black-box log be?',
        a: `As long as the robot keeps running.

By default, one call reads up to 64 MiB and a million entries. An operator can raise that in \`vouch-policy.json\`, with \`robotics.maxInputBytes\` up to 1 GiB and \`robotics.maxItems\` up to 50 million.

A longer log is checked in pieces. \`verify_log_stream\` in Python (\`verifyLogStream\` in TypeScript, \`VerifyLogStream\` in Go) reads a JSON Lines file a piece at a time. Memory stays small, and the final answer is the same as checking the whole log at once.

The same works for checking that one robot identity isn't attested on two bodies at once.`,
        helpLinks: [{ label: 'Evidence, logs and regulations', href: '/help/#robotics-evidence' }],
      },
      {
        q: 'Can it help a robot meet the EU AI Act or ISO safety standards?',
        a: `It can turn the robot's credentials into evidence.

Built-in profiles map clauses of ISO 10218, ISO/TS 15066, the EU Machinery Regulation, the EU AI Act and UL 3300 to the credentials that cover them. \`check_conformance\` goes clause by clause, and an assessor signs the report.

"CONFORMS" means the credentials cover the clauses the profile maps. That's a narrower statement than legal compliance, and the profiles are a reference mapping, not legal advice. Each report also says how well-sourced its clause references are.`,
        helpLinks: [{ label: 'Checking against safety regulations', href: '/help/#robotics-conformance' }],
      },
      {
        q: 'What does Vouch Protocol check before a Gemini Robotics robot moves?',
        a: `Gemini Robotics-ER 2 plans a task and asks for your robot's tools by function calling. Vouch Protocol checks each call before the tool runs.

The tool has to be in the robot's signed grant, from an operator the robot trusts. The point has to be inside the signed work area, and the force and speed inside the signed limits. A trusted emergency stop, a revoked grant, a stale heartbeat (when you give one) or a used-up call rate also refuses the call. A risky tool waits for a person's signed approval of that exact call. When a tool needs a person's yes, a step handed to the robot's own controller can only do what the tools that run without a person may do, so a grip that needs a person's yes is refused when it is asked for as a plain instruction.

New in the next release: the operator can list the risky tools in the grant itself, for example \`needs_approval=["grip"]\` in \`issue_robot_grant\`. Then every guard under that grant asks a person before a grip, and we recommend doing it.

A refused call never reaches the hardware. The model is told why in plain words, so it can plan another step, and every decision goes into a record.

This is the permission and record layer. It works alongside the robot's own stop and safety controller, which stay in place. It works in Python, TypeScript, Rust, Go, C++, .NET, Java and Swift, new in 5.0.0.`,
        helpLinks: [{ label: 'Gemini Robotics-ER 2', href: '/help/#robotics-gemini' }],
      },
      {
        q: 'How do I add it to my Gemini Robotics tools?',
        a: `Install it, have the operator issue a grant, and wrap your tool functions once.

\`\`\`
pip install "vouch-protocol[gemini-robotics]"
\`\`\`

In Python, \`issue_robot_grant\` makes the grant and \`guard_robot_tools\` wraps the tools. Their names, arguments and docstrings stay the same, so the model sees the same function declarations. In TypeScript the same guard is \`guardRobotTools\`. Rust, Go, C++, .NET, Java and Swift have it too. List the tools that need a person in the grant with \`needs_approval\` (\`needsApproval\` in TypeScript).

For plain calls, hand \`robot_tools.tools\` to the model. For the Live API, send back what \`robot_tools.respond_async(message.tool_call)\` returns.`,
        helpLinks: [{ label: 'Gemini Robotics-ER 2', href: '/help/#robotics-gemini' }],
      },
      {
        q: 'Why does the Gemini Robotics guard ask for two keys for each operator?',
        a: `Because every grant, approval and order carries two signatures, Ed25519 and ML-DSA, and the guard checks both.

ML-DSA is a post-quantum signature: it stays hard to forge even for a future quantum computer. A check can only test it with the signer's ML-DSA public key, so you name that key next to the Ed25519 one:

\`\`\`
trust={operator_did: {"ed25519": operator_key, "mldsa": operator_mldsa_key}}
\`\`\`

This is the same pin a policy's \`trust.keys\` uses. \`approvers\`, \`peers\` and \`stop_authorities\` take pins the same way, and the controller's \`check_motor_command\` takes the robot's own pin as \`robot_key\`.

A grant from an operator pinned by the Ed25519 key alone is refused, and so is a grant with its ML-DSA signature cut off. An emergency stop is different: one signed by a stop authority's Ed25519 key still stops the robot, so a stop never fails for a missing key.

No ML-DSA keys yet? Pass \`post_quantum=False\` to \`guard_robot_tools\`, \`check_motor_command\` and \`issue_robot_grant\` (\`postQuantum: false\` in TypeScript). The guard logs a warning, and accepts an operator pinned by the Ed25519 key alone. A pin that names an ML-DSA key still needs that signature.`,
        helpLinks: [{ label: 'Gemini Robotics-ER 2', href: '/help/#robotics-gemini' }],
      },
      {
        q: 'What happens on an emergency stop, or when an approval comes late?',
        a: `The robot does not move.

A stop signed by someone allowed to stop this robot refuses every call. A call that waited for a person is checked again right before the robot moves, so a stop that came in the meantime still counts. If a tool handed a step to the robot's own controller, \`check_motor_command\` also refuses each motor command after the stop. The robot's own emergency stop stays in charge of the hardware.

An approval has to arrive in time (60 seconds unless you set another), and it holds for one call only. In a Live session, call \`robot_tools.supersede()\` when you send new text or speech, or after a reconnect. A call still waiting is dropped, and an approval that arrives later does nothing.`,
        helpLinks: [{ label: 'Gemini Robotics-ER 2', href: '/help/#robotics-gemini' }],
      },
      {
        q: 'Does it work with ROS 2?',
        a: `Yes. The \`vouch_ros2\` package is a ROS 2 node that sits between a planner and the robot's actuators. It runs on ROS 2 Jazzy and Humble, and it's built and tested in the official ROS containers on every change.

For each proposed action it does three things:

1. Checks the request is signed by a planner the robot trusts, for this robot, and hasn't been seen before.
2. Checks the action fits the robot's force, speed and zone limits.
3. Writes the decision into the black box.

Only allowed actions reach the actuators.

A fleet doesn't have to list every planner on every robot. An operator can sign a short grant for a planner instead, and the robot only trusts the operator. A grant can only narrow what the robot may do.`,
        helpLinks: [{ label: 'The ROS 2 action gate', href: '/help/#robotics-ros2' }],
      },
      {
        q: 'Does Vouch Protocol run on a Raspberry Pi?',
        a: `Yes. There are ready-made wheels for both 64-bit and 32-bit Raspberry Pi OS, so \`pip install vouch-protocol\` needs no compiler. It covers the Pi 2, 3, 4, 5 and Zero 2 W.

Install it into a virtual environment and upgrade pip first, so pip knows the newest wheel names.

The original Pi Zero and Pi 1 use an older chip and have no ready-made wheel. The Pico is a microcontroller, so it doesn't run Python packages, but it can run the Rust core directly (see the next question).`,
        helpLinks: [{ label: 'Raspberry Pi', href: '/help/#raspberry-pi' }],
      },
      {
        q: 'Can Vouch Protocol run on a microcontroller?',
        a: `Yes. The Rust core builds without the standard library, for small chips with no operating system. I build and test it for the Raspberry Pi Pico and the ESP32-C3.

It verifies Ed25519 credentials, writes JSON in its fixed signing form, reads did:key, checks that a grant only narrows the one above it, and checks a robot command against its signed limits. You pass in the time. The answers are the same bytes and verdicts as on a laptop.

Verifying one credential takes about 287 KiB of flash on the Pico and 357 KiB on the ESP32-C3. Give the main stack about 48 KiB.

On a board, a few things return an error: anything that needs a random source, the system clock, reading gzip, and JSON nested more than 32 levels deep. Pass in a seed or a nonce where you need one. From 5.1.0, the trust fading, orbit and radio beam checks work on a board too.`,
        helpLinks: [{ label: 'Microcontrollers', href: '/help/#microcontrollers' }],
      },
      {
        q: 'Which languages can I use for robots?',
        a: `All of them. The robotics capabilities live once in the Rust core, with the same results in Python, TypeScript and Go. The browser build, Swift, Kotlin and Java, .NET, C and C++ call the same code.

A robot credential signed in one language checks in every other. Status lists, which say whether a credential was revoked, are read by the same core.`,
        helpLinks: [{ label: 'Getting started with robots', href: '/help/#robotics-getting-started' }],
      },
      {
        q: 'Can I prove a robot\'s custody and wear history?',
        a: `Yes. The robot signs a custody head that names the last handoff and the new owner, so \`verify_ownership_chain\` names a current owner only when the chain ends there. A wear history is accepted only when it is whole at both ends and its newest reading is fresh, one day old at most by default.`,
        helpLinks: [{ label: 'Identity, bodies and ownership', href: '/help/#robotics-identity-and-bodies' }, { label: 'Narrower limits as parts wear', href: '/help/#robotics-wear' }],
      },
      {
        q: 'What must a robot permission name?',
        a: `One robot, by its DID. A permission that names no single robot is refused by the MCP signer's robot check. A permission tied to a place also needs a length of time (\`valid_seconds\`).`,
        helpLinks: [{ label: 'Limits, stops and live trust', href: '/help/#robotics-safe-actions' }],
      },
      {
        q: 'Why does is_live say my robot is not live?',
        a: `A robot counts as live only when its heartbeat says its moves were checked against its limits (\`scopeChecked\` is true). So build the motion collector with the robot's scope, such as \`MotionCollector(scope=scope["physicalScope"])\` in Python. The heartbeat must also be recent, hold at least one move, and report no move outside the limits. With no setting of your own, a robot may miss 2 heartbeats. New in 5.0.0: the \`scopeChecked\` rule and the grace of 2.`,
        helpLinks: [{ label: 'Keep a robot live', href: '/help/#robot-liveness' }],
      },
      {
        q: 'Can it check a robot stays in its approved area and speed?',
        a: `Yes. An operator signs the zones, top speed, limits such as wind, and hours a robot may run in. \`check_in_domain\` compares what the robot saw with that. Another check, \`kinematically_reachable\`, catches a position the robot could not have reached in the time.`,
        helpLinks: [{ label: 'Approved area and speed', href: '/help/#robotics-odd' }],
      },
      {
        q: 'Does it work with NVIDIA Halos?',
        a: `It sits beside it. A certified safety stack shows a design is safe. Vouch Protocol keeps a signed record of what one robot did in service, and ties it to the robot and to the certified setup it ran on.`,
        helpLinks: [{ label: 'Certified safety stacks', href: '/help/#robotics-halos' }],
      },
      {
        q: 'What happens to its records when a robot is sold or retired?',
        a: `The seller signs a transfer to the new owner, the robot can get a new key, and a retired robot gets a signed decommission record. A verifier follows the chain from the first owner.`,
        helpLinks: [{ label: 'Identity, bodies and ownership', href: '/help/#robotics-identity-and-bodies' }],
      },
    ],
  },

  // =====================================================================
  // POST-QUANTUM
  // =====================================================================
  {
    id: 'post-quantum',
    audience: 'Post-quantum',
    title: 'Signatures that outlast quantum computers',
    items: [
      {
        q: 'Why do credentials now carry two signatures?',
        a: `So it stays hard to forge even after quantum computers arrive. From 5.0, every new identity has two keys, and \`sign\` and \`delegate\` use both: Ed25519 (today's signature) and ML-DSA-44 (the post-quantum one). Verifiers expect both.

Think of a door with two locks. If one is ever picked, the other still holds. And a thief can't just remove the second lock, because a credential without it is refused.

\`\`\`python
agent.sign(action="read", target="crm", resource="customers/7")                      # two signatures
agent.sign(action="read", target="crm", resource="customers/7", post_quantum=False)  # Ed25519 only
\`\`\``,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'How do I accept a credential signed with Ed25519 only?',
        a: `Say so on the verifier. By default it is refused. Here \`public_key\` is the signer's Ed25519 public key.

\`\`\`python
# A credential signed the old way, with Ed25519 alone.
credential = agent.sign(action="read", target="crm", resource="customers/7", post_quantum=False)
ok, passport = vouch.verify(credential, public_key=public_key, require_post_quantum=False)
\`\`\`

In a policy file it is \`"credential": {"requirePostQuantum": false}\`. This helps with older signers and with keys held in a cloud key service, which sign Ed25519 only. If you already know the signer's ML-DSA key, the second signature is still required.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Do reasoned actions and escrow receipts carry two signatures too?',
        a: `Yes, from 5.0. A reasoned action (the agent's reason, sealed before it acts) and an escrow receipt (a third party's stamp of when the reason was handed over) are signed with Ed25519 and ML-DSA-44, like any other credential. The check needs both signatures, so give it the ML-DSA keys too.

\`\`\`python
from vouch.profiles.reasoning import (
    build_justification, check_reasoned_action, evidence_anchor, sign_reasoned_action,
)

why = build_justification(intent, [evidence_anchor("user asked", ref="msg:1", evidence=user_message)])
cred = sign_reasoned_action(agent, intent=intent, justification=why)  # Ed25519 and ML-DSA
reason = check_reasoned_action(cred, agent_pub, mldsa_public_key=agent.public_key_mldsa_multikey())
assert reason is None
\`\`\`

With an escrow, also pass \`escrow_public_key\` and \`escrow_mldsa_public_key\`.

A guard finds the escrow's ML-DSA key in your policy's \`trust.keys\`, next to the escrow's Ed25519 key, so pin both there. For an older record signed with Ed25519 alone, pass \`require_post_quantum=False\`.`,
        helpLinks: [{ label: 'Accountable autonomy', href: '/help/#accountable-autonomy-overview' }],
      },
      {
        q: 'How do I trust the post-quantum key of a did:key?',
        a: `Pin it next to the Ed25519 key. A did:key holds only the Ed25519 key inside its name, so the verifier has to be told the other one.

\`\`\`json
"trust": {
  "keys": {
    "did:key:z6Mk...": { "ed25519": "z6Mk...", "mldsa": "u..." }
  }
}
\`\`\`

On a server, \`vouch trust --mldsa-key DID=KEY\` writes that entry for you. In Python you can also pass \`mldsa_public_key=\` to \`vouch.verify\`. An agent checking its own credential needs nothing, because it knows its own keys. A did:web or did:webvh lists both keys for you.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'What are ML-DSA-65 and ML-DSA-87?',
        a: `Stronger sizes of the same post-quantum signature. ML-DSA-44 is the default. ML-DSA-65 is an option you pick when you make the identity:

\`\`\`
vouch init --post-quantum-suite mldsa65-jcs-2024
\`\`\`

ML-DSA-87 is built, but every verifier refuses it for now. The W3C draft does not define it yet, and it is switched on once the draft does. Keys and signatures get bigger as the number goes up.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Why do ML-DSA keys now start with u?',
        a: `Because that is how the W3C draft writes them: base64url, which starts with \`u\`. Ed25519 keys still start with \`z\`.

An ML-DSA key starting with \`z\` is refused. So an identity saved before 5.0 has to be made again.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'vouch init says my identity was made before 5.0. What do I do?',
        a: `Run the command it prints:

\`\`\`bash
vouch init --replace-old-identity
\`\`\`

It makes the identity again. The old file is kept, with \`.before-5.0\` added to its name.

A did:key gets a new DID, so update anything that names the old one. A did:web keeps its DID with new keys, so publish its new DID document.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Does checking a waited action need the escrow\'s post-quantum key?',
        a: `Yes, when you give the check an escrow receipt. Pass the escrow's ML-DSA key to \`check_execution\` as \`escrow_mldsa_public_key\` (\`escrowMldsaPublicKey\` in TypeScript).

The receipt then needs both signatures. A receipt with the Ed25519 signature alone is taken only if you pass \`require_post_quantum=False\` and no escrow ML-DSA key.`,
        helpLinks: [{ label: 'Accountable autonomy', href: '/help/#accountable-autonomy-overview' }],
      },
      {
        q: 'Why does Vouch Protocol care about post-quantum?',
        a: `Because a large enough quantum computer will be able to forge today's signatures, Ed25519 included. Nobody knows when. Governments have already set migration deadlines (NIST CNSA 2.0, U.S. NSM-10).

Records you sign today may need to hold up for years. So it makes sense to sign them now with an algorithm built to survive that day, as well as the one we use today.`,
      },
      {
        q: 'How does the post-quantum proof set work?',
        a: `The credential carries two separate signatures (proofs) over the same document:

- \`eddsa-jcs-2022\`: today's Ed25519 signature
- \`mldsa44-jcs-2024\`: the post-quantum one. It's the ML-DSA-44 cryptosuite from the W3C Quantum-Resistant Cryptosuites work, the post-quantum signature from NIST FIPS 204.

Each proof checks on its own. A verifier that only knows Ed25519 checks the first and gets a valid classical signature. A Vouch Protocol verifier checks both, and by default refuses a credential that has only the first.

A verifier that only takes Ed25519 has to say so (\`require_post_quantum=False\`). The proof set uses standard W3C Data Integrity primitives.

An issuer can add a third proof, \`slhdsa128-jcs-2024\` (SLH-DSA, the hash-based signature of FIPS 205), or use it in place of the ML-DSA-44 proof. Add the key with \`vouch init --add-post-quantum-key --slh-dsa\`. The Ed25519 proof is always there, and every proof in the set must verify. A verifier can name the suites it requires with \`credential.requireSuites\` in \`vouch-policy.json\`.

Older credentials: the earlier \`mldsa44-jcs-2026\` identifier still verifies. The earlier composite \`hybrid-eddsa-mldsa44-jcs-2026\` proof is refused by every verifier as of 4.0, so issue those credentials again as a proof set.`,
        helpLinks: [
          { label: 'Post-quantum signing', href: '/help/#hybrid-pq' },
          { label: 'Try it in your browser', href: '/demos/post-quantum/' },
        ],
      },
      {
        q: 'What is SLH-DSA, and why offer it?',
        a: `SLH-DSA is a post-quantum signature from NIST FIPS 205, built only on hash functions. It's a backup that rests on different maths.

ML-DSA-44 rests on lattice maths. If lattices ever turn out weaker than we think, an SLH-DSA proof still stands.

It's an option. A proof set can carry an \`slhdsa128-jcs-2024\` proof next to the ML-DSA-44 proof, or in its place, and the Ed25519 proof is always there. Add the key with \`vouch init --add-post-quantum-key --slh-dsa\`.

Its signature is large, so a credential that carries it grows by about 10.5 KB.`,
        helpLinks: [
          { label: 'Post-quantum signing', href: '/help/#hybrid-pq' },
          { label: 'Try it in your browser', href: '/demos/post-quantum/' },
        ],
      },
      {
        q: 'Can my service insist on post-quantum proofs?',
        a: `Yes, with one line in \`vouch-policy.json\`:

\`\`\`json
"credential": { "requireSuites": ["eddsa-jcs-2022", "mldsa44-jcs-2024"] }
\`\`\`

A credential that's missing any suite you name is refused before any signature is checked. The same rule covers every grant in its chain and the status lists it points to. Leave the line out and the default holds: both signatures are expected.

You can also pin an issuer's post-quantum keys in \`trust.keys\` (\`mldsa\`, \`slhdsa128\`). That issuer's credentials must then carry those proofs.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Are job cards post-quantum too?',
        a: `Yes. Job cards, yeses and stops carry both signatures by default: Ed25519 and ML-DSA-44. They are two separate signatures, not one combined one. A new identity has both keys from the start.

A guard checks them with your pinned keys, so pin both in its policy under \`trust.keys\`. \`vouch job\` prints the line to copy. Then a card made with any other key is refused, and so is a card that has lost a signature. A yes or a stop like that does nothing.

The key a card names for itself counts only when the guard opts out with \`"credential": {"requirePostQuantum": false}\`. A key with Ed25519 alone signs the card, the yes and the stop once, for guards that opt out that way.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Are helper calls under a job card post-quantum?',
        a: `Yes. Every call a helper makes carries both signatures, Ed25519 and ML-DSA-44.

A helper gets both keys when it is made, and its grant names them. Your job card names the lead agent's keys in the same way. So the only setup is your own pin in the guard's policy, with both keys:

\`\`\`json
"trust": {"keys": {"did:key:z6Mk...": {"ed25519": "z6Mk...", "mldsa": "u..."}}}
\`\`\`

The guard reads all other keys from the card and the grants. Make twenty helpers, and no server has to be told of one of them.

A helper made with 5.0.0 has no second key in its grant, and a card for a DID alone names none either. Under a card whose owner is pinned with both keys, the guard then checks that agent's Ed25519 signature. The log and the answer (\`one_signature\`, \`oneSignature\` in TypeScript) name the agent. Make the helper or the card again, and both signatures are checked. When the owner is not pinned this way, the guard refuses the call.

A key that a grant does name always needs its signature, also when the card above it names none. An agent with a \`did:web\` or \`did:webvh\` name publishes its keys in a DID document: when your server cannot get that document, the call is refused, unless you pin both of the agent's keys. An answer that is not the agent's own document is always refused, also when both keys are pinned. A \`did:webvh\` log that fails its checks, or that says the DID is deactivated, is refused in the same way.

Do you want one signature for every call? Say so in the policy, with \`"credential": {"requirePostQuantum": false}\`. Then make the card for the agent's DID alone, and pass \`post_quantum=False\` to \`helper\` and \`sign_call\` (\`postQuantum: false\` in TypeScript).`,
        helpLinks: [{ label: 'Job cards and post-quantum', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Do audit exports, budgets and receipts carry two signatures?',
        a: `Yes, by default, in every language. Each record carries an Ed25519 signature and an ML-DSA one, and a check needs both:

\`\`\`python
from vouch import Signer, generate_identity
from vouch.accountability.audit_trail import AuditTrail, signed_export, verify_export

signer = Signer.from_keypair(generate_identity(domain="agent.example.com"))
trail = AuditTrail()
trail.append("read", actor=signer.get_did(), resource="customers/7", decision="allow")

export = signed_export(trail, signer)
ok, reasons = verify_export(export, signer)
print(ok)  # True
\`\`\`

To check someone else's record, give their two public keys, for example \`verify_export(export, their_key, mldsa_public_key=their_mldsa_key)\`. They print both with \`vouch whoami\`. If signing says that your signer has no ML-DSA key, run \`vouch init --add-post-quantum-key\`, or sign with \`post_quantum=False\`.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Can I still read a record made with an older version?',
        a: `Yes. Most of them have one signature, so say that you accept that: \`verify_export(old_export, their_key, require_post_quantum=False)\`. On the command line, use \`vouch history --no-require-post-quantum\` or \`vouch attribute verify --no-require-post-quantum\`. For a signed picture, use \`vouch media verify photo.jpg --no-require-post-quantum\`. For the job logs of your own vitals service, start it once with \`vouch vitals --no-require-post-quantum-logs\`, and it signs them again with both. A service that signs new records can keep the default for those.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Which messages stay Ed25519?',
        a: `Count answers, live passes, vitals answers and sidecar heartbeats. They last seconds and are checked within seconds. Post-quantum signatures protect records that must stay trustworthy for years.

The entries of a did:webvh log stay Ed25519 too, because the did:webvh standard allows only that there. The DID document inside the log can list your ML-DSA key, so your credentials still carry both signatures.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Can the vitals counter check the owner with both keys?',
        a: `Yes. Give it the owner's pins. On the command line:

\`\`\`bash
vouch vitals --counter --trusted-authority YOUR_DID --mldsa-key YOUR_DID=KEY
\`\`\`

\`vouch whoami --mldsa-key\` prints the key. In Python, pass \`owner_keys={did: {"ed25519": ..., "mldsa": ...}}\` to \`VitalsCounter\`. With a pin, the owner's card, reads and family codes are checked with both keys.

Calls under a card are counted only for an owner pinned this way. The counter warns at start-up about an owner with no ML-DSA pin.`,
        helpLinks: [{ label: 'Watch a swarm', href: '/help/#watch-a-swarm' }],
      },
      {
        q: 'How do I turn it on?',
        a: `It is already on. \`sign\` makes both signatures, and there's nothing extra to install.

\`\`\`python
from vouch import Signer, generate_identity

keys = generate_identity("agent.example.com")
signer = Signer.from_keypair(keys)   # carries both keys
signed = signer.sign(
  action="submit_claim", target="claim:HC-001",
  resource="https://insurance.example/claims/HC-001",
)
\`\`\`

It makes an Ed25519 proof and an ML-DSA-44 proof, and an SLH-DSA proof too when the signer holds that key.

In TypeScript, call \`signer.sign(...)\`. The sidecar signs both too. To switch a signer back to Ed25519 alone, pass \`post_quantum=False\` (TypeScript \`postQuantum: false\`), or set \`"signing": {"hybrid": false}\` for the sidecar.

The verifier needs the ML-DSA-44 public key too. It comes from the issuer's DID document, or you pass it in (\`mldsa_public_key=\` in Python, \`mldsaPublicKey\` in TypeScript). Servers in Go need a function that fetches DID documents: \`signer.WithGuardDIDDocumentFetcher(fetch)\`. Python and TypeScript servers fetch them by themselves.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Is it slower, or bigger?',
        a: `A little slower: still well under a millisecond to sign on a laptop.

The bigger change is size. A credential grows from about 1 KB to about 4.5 KB with ML-DSA-44, and by about 10.5 KB more with SLH-DSA.

Guards read the credential from the \`Vouch-Credential\` header and accept up to \`credential.maxBytes\` (256 KiB by default). So make sure every server and proxy on the path accepts a header that large. Or send the credential in the JSON body.`,
      },
      {
        q: 'My web server says the header is too large. What do I do?',
        a: `Send the credential in the request body instead. No header limit applies there.

Many servers stop a header at 8 KB. A call under a job card is about 13.5 KB, and even with one signature it is just over 8 KB.

If your request has a JSON body, add one member to it:

\`\`\`python
from vouch import AgentIdentity
from vouch.guard import http_resource

agent = AgentIdentity.load()
url = "https://api.example.com/charge"
body = {"amount": 5}
credential = agent.sign(
    action="charge", target="shop", resource=http_resource("POST", url, body)
)
to_send = {**body, "vouchProtocol": {"credential": credential}}  # POST this to url, as JSON
\`\`\`

The signature still covers the rest of the body, so nobody can change the amount on the way. Use one place: a request with a credential in the body and in a header is refused.

One thing to set: a route with its own \`resource\`, or with \`bind_body=False\`, does not look in the body, because the signature does not cover it there. Write \`body_credential=True\` on that route. The guard then takes the credential from the body, and refuses a body it can't read whole as JSON.

A GET has no body, so there you raise the limit of the server. In nginx that is \`large_client_header_buffers 4 64k;\`. (New in 5.1.0.)`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Can I load the key file `vouch init` made straight into the signer?',
        a: `Yes, in Python. New in 5.0.0: give \`Signer\` the path of the file. \`vouch init --no-passphrase\` writes one; a plain \`vouch init\` keeps the key's lock in your computer's vault and writes none (see the last part below).

\`\`\`python
from pathlib import Path
from vouch import Signer

signer = Signer(private_key=Path("~/.vouch/keyfiles/did-key-z6Mk....json"))  # the path vouch init printed after "Key file:"
\`\`\`

You can leave \`did\` out, because the file names it. If the file holds a post-quantum key, \`signer.sign_post_quantum(...)\` signs with it. The \`agent.key.json\` from the MCP demo setup loads the same way.

Only you may be able to read the file. If other users can read or change it, it is refused, and the message shows the \`chmod 600\` that fixes it.

A wrong DID, a locked identity file or a post-quantum key from another identity is refused with a message that says why. A damaged file is refused too.

An identity whose lock is in the OS vault, or that is locked with a passphrase, has no key file. Its file is the one \`vouch init\` printed after \`Identity saved to:\`, in \`~/.vouch/keys\`. Open it by its path: \`from vouch.keys import load_identity_file\`, then \`Signer.from_keypair(load_identity_file(path))\`, adding the passphrase for one saved with a passphrase. \`path\` is that file's full path.

Giving \`Signer\` a key file is Python only for now. In TypeScript, \`readKeyFile\` reads a key file's text. The other SDKs read key files through \`VOUCH_KEY\`, which takes the file's path or its text, or the saved identity. Every key in the file comes along, so the agent goes on signing with both.`,
        helpLinks: [{ label: 'Load the key file', href: '/help/#load-key-file' }],
      },
      {
        q: 'How do I sign post-quantum with an identity I already have?',
        a: `Add the second key once, then sign as usual.

\`\`\`
vouch init --add-post-quantum-key
\`\`\`

In Python, \`agent.add_post_quantum_key()\` does the same: it makes the key, saves it where the identity is saved and keeps the same DID. After that, \`agent.sign(...)\` adds both signatures. An identity with no post-quantum key refuses to sign until you add one or pass \`post_quantum=False\`. An identity saved before 5.0 that already holds an ML-DSA key has to be made again, because those keys are now written in another form.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
    ],
  },

  // =====================================================================
  // OPERATING IT
  // =====================================================================
  {
    id: 'operators',
    aliases: ['sidecars', 'compliance', 'standards'],
    audience: 'Running it',
    title: 'Deployment, keys and operations',
    items: [
      {
        q: "Does Vouch Protocol help with India's DPDP Act?",
        a: `Yes, with the parts that are about proof.

When an AI agent touches personal data, the Digital Personal Data Protection Act, 2023 and the DPDP Rules, 2025 ask you to show who accessed it, on whose authority, and to keep logs for a year. The security safeguards, breach reporting and one-year logs apply from 13 May 2027.

Vouch Protocol gives you:

- **Security safeguards (section 8(5), Rule 6):** every agent action signed, guards that refuse calls outside an agent's grant, and signed audit trails for the logs and review the Rules ask for.
- **One-year logs (Rules 6(1)(e) and 8(3)):** hash-linked trails with signed heads, so a year-old log shows it wasn't edited.
- **Breach reports (section 8(6), Rule 7):** revocation to stop an agent, and signed history for the 72-hour report to the Board.
- **Processors (section 8(1)):** delegation grants that state what each processor's agent may do, and until when.
- **Consent (section 6):** a consent as a purpose-limited grant, and withdrawal as a revocation every verifier sees.

Choosing the lawful ground, the notice, encrypting the data itself, erasure, children's consent and grievances stay with your organisation. The full mapping is on the [compliance page](/compliance/). Have your counsel review it before you rely on it.`,
      },
      {
        q: 'What do the version numbers mean, and is an upgrade safe?',
        a: `Every Vouch Protocol package uses three numbers, like 4.4.0. Read them from the right:

- **The last number** (4.4.**0** to 4.4.**1**) means bug fixes only. Same features, same output. Upgrade without thinking about it.
- **The middle number** (4.**3** to 4.**4**) means something new arrived: a new flag, a new check, or a change in what signatures look like. It can also tighten a security check on purpose, so a record made the old, weaker way is refused. The release notes list every such change under "Security-relevant behaviour", and every call that needs a new setting under "Changed". Read them before you upgrade.
- **The first number** (**4** to **5**) means the everyday parts changed shape: how you sign, verify or name keys. Plan the upgrade.

Each package has its own number, and only a package that changed gets a new one. So 5.0.0 shipped as Python 5.0.0, TypeScript SDK 6.0.0 and Go sidecar 1.0.0, and 4.4 shipped as Python 4.4.0, TypeScript SDK 5.4.0 and sidecar 0.8.0.

An example: 4.4 adds new commands, such as \`vouch revoke\` and \`vouch connect\`. So it's not a 4.3.1. Signing and verifying work the same way, so it's not a 5.0.

It also makes some checks stricter:

- a private key file that other users can read is refused
- an action under a grant with a spending limit must say what it spends
- a Python MCP server answers only to the names in \`network.allowedHosts\`, when your policy has that list

The CHANGELOG starts with what to look through before you upgrade. Upgrade the servers that check calls before the agents that sign them. Ordinary credentials signed before 4.4 still verify.`,
        helpLinks: [{ label: 'Versions and upgrades', href: '/help/#versions-and-upgrades' }],
      },
      {
        q: 'How do I run the sidecar in production?',
        a: `Get the binary, write a policy file, and start it:

\`\`\`bash
vouch policy init --signer --action transfer   # what it may sign
vouch-sidecar --port 8877
\`\`\`

There are three ways to get it:

- download \`vouch-sidecar\` from a \`sidecar-v*\` release on GitHub and check it against \`SHA256SUMS\`
- pull the signed container image \`ghcr.io/vouch-protocol/sidecar\`
- build it from \`go-sidecar/\`

The policy's rules must allow the sidecar's own DID the actions it signs. The key comes from the keystore, or from \`VOUCH_KEY\` or \`--key\`.

The sidecar is one small binary, so it also suits a serverless function or a small container.`,
        helpLinks: [{ label: 'Deploying the sidecar', href: '/help/#sidecar-deployment' }],
      },
      {
        q: 'Can I keep the signing key in a cloud KMS?',
        a: `Yes, with an Ed25519 key in **AWS KMS** or **Google Cloud KMS**. The private key never leaves the service, and every signature it returns is checked against its public key before use.

Point \`VOUCH_KEY\` (or the sidecar's \`--key\`) at it:

\`\`\`bash
vouch-sidecar --key kms:aws:alias/vouch-agent --did did:web:agent.example.com --policy vouch-policy.json
\`\`\`

Azure Key Vault and Azure Managed HSM don't offer Ed25519 keys. On Azure, use a passphrase-locked identity file, or a key in AWS or Google Cloud.

A cloud key signs the Ed25519 proof only. So sign with \`post_quantum=False\`, and have the verifier accept that with \`require_post_quantum=False\`. The post-quantum key stays with a saved identity.`,
        helpLinks: [{ label: 'Keys in a cloud KMS', href: '/help/#kms-integration' }],
      },
      {
        q: 'How do I run a heartbeat vitals service?',
        a: `Run \`vouch vitals\`. It needs \`pip install "vouch-protocol[vitals]"\`.

\`\`\`bash
vouch vitals --create-identity --policy vouch-policy.json
\`\`\`

The agent does the calling. Every interval it sends a signed heartbeat (\`POST /heartbeat\`), and the vitals service answers with a short-lived live pass.

List the agents it should accept under \`heartbeat.vitalsService.agents\` in the policy file. Three settings tune the loop: \`interval\` (60 seconds by default), \`maxMissed\` (2) and \`livePassValidity\` (2 minutes).

For more safety, run several vitals services under different operators, and have the verifier ask for live passes from more than one. The container image is \`ghcr.io/vouch-protocol/heartbeat\`, and the Kubernetes config that \`vouch onboard\` writes runs three vitals services for the Regulated tier.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'What happens to heartbeats when my agent\'s computer sleeps?',
        a: `The agent recovers by itself. \`HeartbeatScheduler\` does it for you.

When the computer wakes up, the vitals service answers that the session lapsed. The scheduler starts a new session that follows the old one, and the next heartbeat opens it and gets a live pass.

This works the same with one vitals service and with a quorum.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'My heartbeat is refused with audience_missing. What do I do?',
        a: `Name the vitals service in the heartbeat. Most vitals services take only heartbeats that name them, so a copy meant for one vitals service gets nothing from another.

\`GET /healthz\` on the vitals service shows its DID, and the refusal from \`vouch vitals\` lists the names to use. Put them in \`audience\`:

\`\`\`python
session = HeartbeatSession(subject_did=agent.did, signer=agent.signer, audience="did:web:vitals.example.com")
\`\`\`

For a quorum, set \`audience\` to the list of its members.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'How should I run a status list in production?',
        a: `Three things matter.

**Save which slots are used.** \`StatusList\` gives each credential its own slot (an index) in the list. Save its state after every change, or a restart hands out used slots again. \`FilesystemStatusListStore\` does this on one machine. For several issuers, keep the same state in Redis, Postgres or S3.

**Publish it properly.** Sign the list with the same issuer that signs the credentials. Serve it at a stable HTTPS address with no redirect.

**Plan the size.** One list holds at least 131,072 credentials. Start a new list as one fills up.`,
        helpLinks: [{ label: 'Revoking one credential', href: '/help/#credential-status' }],
      },
      {
        q: 'What metrics does it expose?',
        a: `Prometheus metrics, from \`vouch.tools.metrics\` (install the \`metrics\` extra). They count signatures and verifications, with their success rate and latency, cache hits and misses, credential issuances, reputation lookups and revocation checks.

OpenTelemetry tracing is optional. The sidecar sends traces to the collector you name with \`--otel-endpoint\`.`,
        helpLinks: [{ label: 'Metrics and observability', href: '/help/#metrics-and-observability' }],
      },
      {
        q: 'How do I see Vouch Protocol decisions in my traces?',
        a: `Turn on the OpenTelemetry spans. They're off until you do.

- In Python, install the \`tracing\` extra and call \`vouch.telemetry.enable()\`.
- In TypeScript, call \`enableTelemetry(tracer)\` with your own tracer.

Then a refused call shows up in the same trace as the request, as one guard step with a fixed reason for the refusal (and the sign step, when the caller traces too).

Traces often go to shared systems that keep them for a long time. So a span leaves out the call's arguments, keys and proof values. It also leaves out who a refused credential claimed to be, because before verification that's only a claim.

On a refused call, the trace shows no text the caller chose: the action is \`<action>\`, and the credential and session ids stay off. The guard's log line shows a short digest of the tool name and the resource, such as \`sha256:c9f8123bd2726fc2\` for \`read_file\`, so you can still match tries and search for one tool.

Want to see refusals from partners you know? Name their DIDs with \`record_refused_issuers\` (\`recordRefusedIssuers\` in TypeScript). Only those exact DIDs are recorded.`,
        helpLinks: [{ label: 'OpenTelemetry traces', href: '/help/#opentelemetry' }],
      },
      {
        q: 'Does Vouch Protocol work with SPIFFE and SPIRE?',
        a: `Yes. If SPIFFE already gives each of your workloads an identity, the SPIFFE bridge ties an agent to the workload it runs as. A credential copied off the agent's machine is then no use anywhere else.

1. The agent signs a small binding: "I am this agent, and I run as this SPIFFE ID". \`vouch bind alice.pem\` does it from the command line. In code, the SDK checks the agent's current SVID (its SPIFFE identity document) before it signs.
2. A server hands its guard the bindings it accepts, and passes the SPIFFE ID of each mutual TLS caller.
3. A credential that arrives from any other workload is refused.

It's in all eight SDKs (Python needs the \`spiffe\` extra), and it's off unless you turn it on. New in 5.0.0, the guards in Rust, C++, .NET, Java and Swift read the ID from the caller's certificate too.

The MCP guard and the HTTP guards can also read the caller's SPIFFE ID from the client certificate of the TLS connection, so you don't pass it by hand. They check that it chains to the trust bundle of the domain it names, and they never read it from a header.`,
        helpLinks: [{ label: 'The SPIFFE bridge', href: '/help/#spiffe-bridge' }],
      },
      {
        q: 'How does a guard learn who the mTLS caller is?',
        a: `It can read it straight from the TLS connection, so you don't pass the caller's SPIFFE ID by hand. Turn it on, and give it the trust bundle of each trust domain you accept.

- In Python, that's a \`PeerCertificate\`, given as \`peer_certificate=\` to your MCP server or your route guard. An MCP server also needs the name your callers use, \`hostname="tools.example.org"\`. On uvicorn, add \`--http vouch.integrations.uvicorn_tls:HTTPProtocol\` to the command that starts it.
- In TypeScript, it's the \`peerCertificate\` option on \`checkRequest\`, and on \`McpServer\` and \`guardServer\` from \`@vouch-protocol-official/mcp-guard\`, for servers on \`@modelcontextprotocol/sdk\` 1.x. There each request comes with its TLS connection.
- In Go, it's \`spiffe.NewPeerReader\`.
- In Rust, C++, .NET, Java and Swift (new in 5.0.0), it's a \`PeerCertificate\` given to the guard, and you pass each call the certificate chain your TLS layer checked. Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881). An ML-DSA certificate marked for encryption is refused too. Anything else, such as Ed25519, P-521, SHA-1 or a smaller RSA key, is refused by name.

Each one feeds the SPIFFE bridge.

The ID is only taken from a certificate that chains to the bundle of the domain the ID names. A forwarded header, a certificate from another domain, or a request with no TLS gives no caller. A guard that asks for a SPIFFE match then refuses the call.`,
        helpLinks: [{ label: 'The SPIFFE bridge', href: '/help/#spiffe-bridge' }],
      },
      {
        q: 'Does it help with HIPAA, SR 11-7 or the EU AI Act?',
        a: `It gives you building blocks those rules ask for. It isn't a certification on its own.

- **Audit**: every agent action is a signed record that a third party can check without your help.
- **Integrity**: any change to a record breaks its signature.
- **Who acted**: DIDs and delegation chains tie each action to an agent, and back to the person who allowed it.
- **Human oversight**: veto windows and heartbeats give oversight a hook a machine can check.

The [threat model](https://github.com/vouch-protocol/vouch/blob/main/docs/THREAT_MODEL.md) maps each part to what it protects against.`,
      },
      {
        q: 'Which open standards is it built on?',
        a: `Existing open specifications. Vouch Protocol uses them instead of new cryptography:

- **Verifiable Credentials 2.0** for the shape of a credential
- **Data Integrity proofs** for the signature
- **DIDs** (did:key, did:web and did:webvh) for agent identity
- **Multikey** for encoding public keys
- **BitstringStatusList** for revoking single credentials
- **RFC 8785 (JCS)** for writing JSON the same way every time
- **NIST FIPS 204 (ML-DSA)** for the post-quantum signature
- **C2PA** for media provenance, which Vouch Protocol works alongside

A Vouch Protocol credential is a standard Verifiable Credential with one addition: an \`intent\` object that names the action, target and resource.`,
      },
      {
        q: 'How do I sign under a grant through the sidecar, or ask a person first?',
        a: `Send the grant as \`parentCredential\`, or start the sidecar with \`VOUCH_GRANT\`. It checks every request against the grant. With \`signing.consent\` set to \`always\`, it asks the person at the machine each time. With \`first-use\`, it asks once for each caller, until the sidecar stops. A browser page can call it only when its origin is in \`network.allowedOrigins\` and it sends the sidecar's token.`,
        helpLinks: [{ label: 'Deploying the sidecar', href: '/help/#sidecar-deployment' }],
      },
      {
        q: 'Can several vitals services have to agree before a session is renewed?',
        a: `Yes. That is a quorum, such as two of three. Each vitals service that agrees signs the live pass with its own key, and the verifier counts only the ones whose own proof checks out.`,
        helpLinks: [{ label: 'Heartbeat quickstart', href: '/help/#state-verifiability-quickstart' }],
      },
      {
        q: 'Does my verifier insist on a post-quantum proof when I give it the key?',
        a: `Yes. When you pin a post-quantum key in the policy, or your own key lookup returns one, that signer's post-quantum proof is required.`,
        helpLinks: [{ label: 'Post-quantum signing', href: '/help/#hybrid-pq' }],
      },
      {
        q: 'Can the signing key stay in a cloud key service or hardware key?',
        a: `Yes. You give Vouch Protocol the public key and a function that signs. The private key never enters your program. Every credential is checked against your public key before you get it.

In Python it is \`AgentIdentity.from_backend(did, public_key, sign)\`, and \`Signer.from_backend\` for a bare signer. TypeScript has \`Signer.fromBackend\`, Go \`signer.NewBackend\`, Rust \`sdk::AgentIdentity::from_backend\`, C++ \`vouch::AgentIdentity::from_backend\`, .NET \`AgentIdentity.FromBackend\`, Java and Swift \`AgentIdentity.fromBackend\`.

An identity like this can sign and delegate. It cannot sign post-quantum or save itself, because the key is not there. So pass \`post_quantum=False\` when it signs. New in 5.0.0: \`AgentIdentity.from_backend\` in Python and the Rust, C++, .NET, Java and Swift names.`,
        helpLinks: [{ label: 'Open a saved identity', href: '/help/#open-saved-identity' }],
      },
      {
        q: 'Which languages have budgets, pacing, reputation and task limits?',
        a: `All eight, since 5.0.0: Python, TypeScript, Go, Rust, C++, .NET, Java and Swift. They use the same names and the same refusal words. A budget is a \`BudgetVerifier\`, a score is a \`ReputationEngine\`, a training pace starts at \`paceEpoch\`, a list of devices at \`enrollCensusDevice\`, and a task's limits start at \`compileTask\`.`,
        helpLinks: [{ label: 'Limits in every language', href: '/help/#limits-every-language' }],
      },
      {
        q: 'Do spending totals survive a restart?',
        a: `They do when you give the \`BudgetVerifier\` a file: \`store=FileLimitStore("/var/lib/myapp/limits.json")\`, from \`vouch.limit_store\`. Several processes on one computer can share that file. Use the full path. The file and its folder must belong to the user that runs the program. TypeScript, Go, Rust, C++, .NET, Java and Swift have \`FileLimitStore\` too, and every language uses that same file, so programs in different languages on one computer count against the same limits. A new file is made for your user only. \`FileLimitStore\` is new in 5.0.0. One file for every language, and the file store on Windows in Python and TypeScript, are new in 5.1.0. The move from 5.0.0 needs a new file too: Python kept a database there, such as \`limits.db\`. This version refuses that file and does not read its totals, so every total starts again at zero in \`limits.json\`.`,
        helpLinks: [{ label: 'Limits that survive a restart', href: '/help/#limits-survive-restart' }],
      },
      {
        q: 'If my governor restarts, do cancels still hold?',
        a: `Yes, when you give \`IssuingEpochs\` a \`store\`. It writes down each worker's epoch before it publishes it, so after a restart it carries on. \`cancel\` returns only when every tool says it holds the new epoch. \`publish_to(tools, vitals)\`, from \`vouch.profiles.governor.authority\`, makes the publish function for you. Every language has \`IssuingEpochs\`. New in 5.0.0.`,
        helpLinks: [{ label: 'Limits that survive a restart', href: '/help/#limits-survive-restart' }],
      },
    ],
  },

  // =====================================================================
  // TROUBLESHOOTING
  // =====================================================================
  {
    id: 'troubleshooting',
    audience: 'Troubleshooting',
    title: 'When something does not work',
    items: [
      {
        q: 'The signature looks right, but verification still fails. Why?',
        a: `The failure tells you. Every one comes back with a short, fixed reason (\`.reason\` in Python, \`error\` in TypeScript). The common ones:

1. **No key**: the verifier couldn't find the issuer's key. Check that the did:web document resolves.
2. **Key not bound to the issuer**: the proof's key isn't listed under \`assertionMethod\` in the issuer's DID document.
3. **Outside the validity window**: the credential expired, or isn't valid yet.
4. **Already used**: the verifier accepted this credential before. Sign a fresh one per call.
5. **Revoked, or status unavailable**: the status bit is set, or the status list couldn't be fetched and checked.
6. **Untrusted chain start**: the credential carries a delegation chain, and either no trusted root was given or the chain starts somewhere else. If you are the caller, get a chain that starts with someone the server trusts. If you own the server, you decide on purpose whether to trust that start.`,
      },
      {
        q: 'My policy path goes through a link. Which file is read?',
        a: `The one your system would read. Say \`current\` is a link to \`/srv/app/release\`. Then \`current/../vouch-policy.json\` is \`/srv/app/vouch-policy.json\`.

The same goes for your revoked list, your identity folder (\`VOUCH_DIR\`) and a grant (\`VOUCH_GRANT\`). If your policy names a list this way, run \`vouch revoke\` to see that it shows the list you mean.`,
        helpLinks: [{ label: 'Paths through a link', href: '/help/#linked-paths' }],
      },
      {
        q: 'My guard prints refused calls, but nothing when a call is allowed. Is it working?',
        a: `Yes. Allowed calls are logged at INFO, and Python shows only warnings until a program sets up logging. So in a Python program that sets up no logging at all, a guarded function prints its first allowed call once, with how to see the rest. (A FastMCP server sets up INFO logging itself, so its allowed lines show already.) To see every allowed call, add one line at the start of your program:

\`\`\`python
import logging
logging.basicConfig(level=logging.INFO)
\`\`\`

A program that adds a log handler or sets a log level decides for itself what it shows.`,
      },
      {
        q: 'It says "Delegation violates resource-narrowing rule". What do I do?',
        a: `Your agent holds a grant, and the call asks for something outside it. The rest of the message says it in plain words and names both. For example, \`You asked to sign for 'payroll/q3', and the grant you sign under covers only 'reports'\`. Sign for something inside the grant, such as \`reports/q3\`. Or ask whoever gave you the grant for a wider one.

A call that asks for another action than the grant gives starts with \`Delegation violates the non-expansion rule\`, and then says \`This asks for more than the grant you sign under allows, on 'action'\`. The code for both is \`scope_exceeds_parent\`.`,
      },
      {
        q: 'Which policy file do the MCP signer and the sidecar read?',
        a: `Both read the file \`--policy\` names, else the one \`VOUCH_POLICY\` names. After that they differ:

- **The MCP signer** reads your own policy, \`~/.vouch/policy.json\`. It never reads a \`vouch-policy.json\` only because it sits in the folder it starts in, because an editor can start it in someone else's project.
- **The sidecar** reads \`vouch-policy.json\` in the folder it starts in.

Each one prints, at start, the file it read and how it found it. To have both read one file, name it with \`VOUCH_POLICY\`.`,
      },
      {
        q: 'The sidecar answers 415. What is wrong?',
        a: `The request did not say its body is JSON. Add the header \`Content-Type: application/json\`:

\`\`\`bash
curl -H 'Content-Type: application/json' -d '{"intent": {"action": "read", "target": "files", "resource": "reports/q3"}}' http://127.0.0.1:8877/sign
\`\`\`

The sidecar asks for that header so a web page cannot post a form to it. The answer's lines after the reason show this same example.`,
      },
      {
        q: 'What does the help field on a refusal mean?',
        a: `When something is refused, the answer can carry a short \`help\` sentence. It tells you what to do next, in plain words. For example, a guard that got no credential says: "This server only accepts signed requests. Sign this one and send it again, or tell the user if you cannot sign."

The \`reason\` and \`detail\` are the same as before, so anything that matches on them keeps working. The help is extra. It is a \`help\` key in the JSON, a \`.help\` attribute in code, a \`Vouch-Help\` header from the sidecars, and a \`What to do:\` line at the command line. A refusal with no help line simply has none.`,
        helpLinks: [{ label: 'Reading a refusal', href: '/help/#reading-a-refusal' }],
      },
      {
        q: 'How does my program tell one refusal from another?',
        a: `Match on the \`code\`. When a chain of grants is the problem, or a credential was already used, the refusal has one fixed word for it. The word is spelled the same in every language.

For example, a server gets the same credential twice. The second answer is:

\`\`\`json
{"error": "refused", "reason": "credential already used", "tool": "read_customer", "code": "nonce_replay", "help": "This credential was already accepted once, and each credential works only once. Sign a new one for this call, and check whether the earlier call already ran before you repeat it."}
\`\`\`

Your program sees \`nonce_replay\`. It checks whether the first call ran, and signs a new credential if it still has to.

When there is no \`code\`, match on the \`reason\`. That is fixed text too. The answer a server sends back may leave the code out. The server's own log has it.`,
        helpLinks: [{ label: 'The list of codes', href: '/help/#refusal-codes' }],
      },
      {
        q: 'Can I sign a very large number, such as an amount in wei?',
        a: `Yes. Write it as text:

\`\`\`python
intent = {"action": "pay", "target": "wallet", "resource": "pay/bob", "wei": "100000000000000000001"}
\`\`\`

A plain whole number works up to 18446744073709551615, and down to -9223372036854775808. Many programs round a bigger one while they read it. So signing refuses it, in every language, and tells you which number it is. A credential, an audit trail entry and any other signed record follow the same rule.

Written as text, the number stays exactly as you wrote it.`,
        helpLinks: [{ label: 'Audit trails', href: '/help/#audit-trails' }],
      },
      {
        q: 'Vouch Protocol says my key file can be read by other users. What do I do?',
        a: `On Linux and macOS, a private key file must be readable only by its owner. If anyone else can read or change it, it is refused, in Python, TypeScript and Go alike.

Fix it with one command:

\`\`\`bash
chmod 600 path/to/key.json
\`\`\`

On Kubernetes, a key from a Secret belongs to root. That is fine, as long as only your pod's group can read it. Two lines do that:

\`\`\`yaml
spec:
    securityContext:
        fsGroup: 65532        # your pod's group
    volumes:
        - name: vouch-key
          secret:
              secretName: vouch-agent-key
              defaultMode: 0440   # root and that group, nobody else
\`\`\`

Does the same pod keep other key files on a disk of its own? Then add \`fsGroupChangePolicy: OnRootMismatch\` under \`fsGroup\`, so that Kubernetes leaves those files private. The first start still opens them once. After it, run \`chmod 600\` on those files. Leave the top folder of that disk as it is, or Kubernetes opens them again at the next start.

Windows is not affected.`,
      },
      {
        q: 'Calls are refused with "the replay store could not answer" after the clock changed. Why?',
        a: `A guard remembers each credential it accepted, so nobody can use one twice. It keeps each one for two more minutes after the credential ends, then lets it go.

Say the server's clock jumped an hour ahead, and was then set back. The guard has let go of credentials that, by the clock it now reads, are still good. It can't tell whether one of them was used before. So it refuses calls, and says why.

This stops on its own once the clock passes the end of every credential it let go. Setting a clock back by two minutes or less changes nothing, unless the store is full.

To avoid it, keep the clock in step with NTP. With several servers, the Python guard can share a Redis store (\`"network": {"replayStore": "redis://..."}\`). It keeps each credential until a minute after it ends. Keep the clocks of the guards and of the Redis server within a minute of each other (NTP). In TypeScript and Go, pass a shared store in code.`,
        helpLinks: [{ label: 'Each credential works once', href: '/help/#replay-memory' }],
      },
      {
        q: 'Can VOUCH_DIR start with ~?',
        a: `Yes. \`VOUCH_DIR=~/vouch\` is the folder \`vouch\` in your home folder, in Python, TypeScript and Go.

\`VOUCH_DIR=~name/vouch\` is the folder \`vouch\` in the home folder of the user \`name\`, in Python and Go. The TypeScript SDK can look up only the user it runs as. So for another user it asks you to give the full path, such as \`VOUCH_DIR=/home/name/vouch\`.

The same goes for \`VOUCH_KEY\`, \`VOUCH_GRANT\` and a file of SPIFFE bindings.`,
      },
      {
        q: 'My call is refused with "credential not readable". What is wrong?',
        a: `Your client did send a credential, and it was damaged on the way. The detail says how:

- \`not valid JSON\`: a character was lost or changed, often because the text was cut short or retyped.
- \`nested too deeply\` or \`credential too large\`: something other than a credential was sent.

Send the signed object exactly as you got it. New spacing is fine, a changed character is not.

\`no credential\` is different: nothing was sent, so look at where the client puts it.`,
        helpLinks: [{ label: 'Guards and policy rules', href: '/help/#guard-engine' }],
      },
      {
        q: 'Signing stops with "the parent grant\'s signature does not verify". Why?',
        a: `The grant you are signing under was changed after it was signed, or someone else signed it. A server would refuse it, so your signer tells you first.

Ask the person who gave you the grant for a fresh copy. \`vouch verify grant.json\` checks one before you use it.`,
        helpLinks: [{ label: 'Delegation chains', href: '/help/#delegation-chains' }],
      },
      {
        q: 'A grant worked before I upgraded to 4.4 and is refused now. Why?',
        a: `Look at the guard's log line. It ends with the cause:

- \`[a proof whose key is not known]\`: the grant or the status list carries a post-quantum proof, and its issuer doesn't publish that key. Sign it again with Ed25519 alone: \`sign(..., post_quantum=False)\` for a grant, \`sign_status_list(lst, post_quantum=False)\` for a list.
- \`[a post-quantum proof is missing]\`: its issuer publishes a post-quantum key. Sign it with that key too, which is the default: \`sign\` for a grant, \`sign_status_list(lst)\` for a list.

Earlier versions skipped a proof they couldn't check. From 4.4 on, every proof on a grant counts. Grants made by \`vouch delegate\` carry one Ed25519 proof, so they work as they are.`,
        helpLinks: [{ label: 'Delegation chains', href: '/help/#delegation-chains' }],
      },
      {
        q: 'vouch.verify refuses my did:key credential. Why?',
        a: `Because you haven't said you trust that issuer yet.

A did:key carries its own key, so anyone can make one in a second. A verifier given no key source no longer trusts a did:key just because its signature checks out. It refuses with "the issuer is a did:key that was not pinned or listed".

So say which issuer you trust, and give both of its public keys, because the credential carries two signatures. Pass \`public_key=\` and \`mldsa_public_key=\` to \`vouch.verify\`, or pin both in a policy that names the issuer.

On the command line, \`vouch verify\` accepts your own saved identities. For any other did:key, ask its owner for a keys file, made with \`vouch whoami --keys > agent.txt\`, and run \`vouch verify credential.json --trust agent.txt\`.`,
        helpLinks: [{ label: 'Verifying a credential', href: '/help/#quickstart-python' }],
      },
      {
        q: 'A credential signed in another language is rejected. What is wrong?',
        a: `Usually the JSON wasn't written in the same fixed form (JCS) on both ends. Check three things:

- both ends use the same VC \`@context\`
- timestamps end in \`Z\` for UTC
- numbers follow JCS

For a post-quantum credential, check that the verifier reads \`proof\` as a list, and decodes each proof value by its prefix: \`z\` for Ed25519, \`u\` for ML-DSA-44.

Run the credential through the [test vectors](https://github.com/vouch-protocol/vouch/tree/main/test-vectors) to find the difference.`,
      },
      {
        q: 'I revoked a credential, but a verifier still accepts it. Why?',
        a: `Usually caching. The verifier keeps a fetched status list for 5 minutes, and never past the list's own \`validUntil\`. A revocation shows up when that copy expires.

To see it sooner, shorten the cache (\`StatusListFetcher(cache_ttl_seconds=60)\`) or ask for a fresh copy (\`fetcher.get(url, force_refresh=True)\`). Also check that status checking wasn't turned off with \`check_status=False\`.`,
      },
      {
        q: 'The sidecar will not start. What should I check?',
        a: `1. Is port 8877 (or yours) free?
2. Is there a policy file (\`--policy\`, \`VOUCH_POLICY\` or \`./vouch-policy.json\`), and do its rules allow the sidecar's own DID? \`vouch policy check\` points at each problem.
3. Can it find the key: the keystore \`vouch init\` wrote, or \`VOUCH_KEY\` or \`--key\`?
4. For a locked identity, is \`VOUCH_KEY_PASSPHRASE\` set?

Run it with \`--verbose\` to see the startup details.`,
      },
      {
        q: 'How do I report a bug or ask for a feature?',
        a: `Pick the link that fits. You need a free GitHub account.

- [Report a bug](https://github.com/vouch-protocol/vouch/issues/new?template=bug_report.yml)
- [Request a feature](https://github.com/vouch-protocol/vouch/issues/new?template=feature_request.yml)
- [Share feedback](https://github.com/vouch-protocol/vouch/discussions/new?category=general)
- [Ask a question](https://github.com/vouch-protocol/vouch/discussions/new?category=q-a)

For a security problem, [report it privately](https://github.com/vouch-protocol/vouch/security/advisories/new). Never put it in a public issue.`,
        helpLinks: [{ label: 'Support', href: '/support/#tell-us' }],
      },
      {
        q: 'How do I report a security issue?',
        a: `Privately, through the process in [SECURITY.md](https://github.com/vouch-protocol/vouch/blob/main/SECURITY.md). Please don't open a public GitHub issue for a vulnerability.`,
      },
      {
        q: 'Where can I ask questions?',
        a: `- [GitHub Discussions](https://github.com/vouch-protocol/vouch/discussions/new?category=q-a) for questions about the specification or the code
- [Discord](https://discord.gg/mMqx5cG9Y) for quick questions and community chat`,
      },
      {
        q: 'A credential that used to work is refused now. What must it hold?',
        a: `It needs the Vouch Protocol context, a DID in \`credentialSubject.id\`, \`intent.action\`, \`intent.target\` and \`proof.created\`. In a chain of grants, every link must be complete, and nobody may appear twice (\`delegation_cycle\`). Every call Vouch Protocol signs today already has all of this, so signing again usually fixes it.`,
        helpLinks: [{ label: 'Permission chains', href: '/help/#delegation-chains' }],
      },
      {
        q: 'A request says it did not verify. How do I know which check failed?',
        a: `Read the \`help\` line. It says which check failed in plain words. For example: "This request has expired: the end time it was signed with has passed by this server's clock. Sign a new one for this call. It was valid until 2026-05-01T12:04:00Z."

A time is shown only when the signature checks out, because otherwise the time could have been changed too. In code, the signed time is \`window_time\` in Python, \`windowTime\` in TypeScript and \`WindowTime\` in Go. Python, TypeScript and Go say the same words. New in 5.0.0.`,
        helpLinks: [{ label: 'Why was a call refused', href: '/help/#why-refused' }],
      },
      {
        q: 'The server refused my call. Does the tool even exist?',
        a: `If you can see the tool in the server's tool list, the help says so: "This tool exists, but the server's policy does not allow this identity to use it on this target." So the fix is in the server's policy. Ask its owner.

A tool that the list does not show you gets the same answer as a tool that does not exist. Call through a connected MCP client to get the clearer help. A call your own code makes straight to the server object gets the older words. New in 5.0.0.`,
        helpLinks: [{ label: 'Why was a call refused', href: '/help/#why-refused' }],
      },
      {
        q: 'Why is my agent card refused because of an address?',
        a: `Every address in the card must belong to the signer, written as plain \`https\`. A card signed by \`did:web:agents.acme.com\` can list \`https://agents.acme.com/a2a\`. An address on another host is refused unless your policy lists the signer. \`sign_agent_card\` tells you which member to change before it signs.

For your own computer, \`http://localhost:4000\` is fine when your policy lists the signer. New in 5.0.0.`,
        helpLinks: [{ label: 'Guards in every language', href: '/help/#guards-every-language' }],
      },
    ],
  },

  // =====================================================================
  // TOOLS, COMMUNITY AND THIS SITE
  // =====================================================================
  {
    id: 'tools',
    aliases: ['ai-assistants', 'community', 'conformance', 'using-this-site'],
    audience: 'Tools and community',
    title: 'AI assistants, conformance, contributing and this site',
    items: [
      {
        q: 'Which AI assistants already know Vouch Protocol?',
        a: `Four. They're built from one knowledge base, so their answers agree:

- **Claude skill** for Claude Code: \`/plugin marketplace add vouch-protocol/vouch\`, then \`/plugin install vouch-protocol@vouch\`. Codex reads the same skill: copy its folder to \`~/.agents/skills\`.
- **OpenAI custom GPT**: paste the files from \`openai-gpt/\` into ChatGPT's GPT builder.
- **Gemini Gem**: open the [shared Gem](https://gemini.google.com/gem/1uzc1aCAhxcRN9TCjPnQbw8WYPGPO4XSI?usp=sharing), or paste the files from \`gemini-gem/\` into a new Gem of your own.
- **The Vouch Protocol AI Assistant** on this site. It signs real credentials as it works. Its DID is \`did:web:agent.vouch-protocol.com\`, so you can check what it signs with \`vouch.verify(credential)\`.

For other AI assistants, [llms.txt](https://vouch-protocol.org/llms.txt) is a plain-text map of the protocol.`,
        helpLinks: [{ label: 'AI assistants', href: '/help/#assistants' }],
      },
      {
        q: 'Can I use Vouch Protocol in Codex?',
        a: `Yes. Set it up once:

\`\`\`bash
pip install "vouch-protocol[mcp-signer]"
vouch init -y
vouch policy init --signer --action read
\`\`\`

The last command prints one line that starts with \`codex mcp add\`. Copy it and run it. Codex can now sign its actions, and it can sign only what you allowed, here \`read\`.

It prints the line for Claude Code too.`,
        helpLinks: [{ label: 'Let Codex or Claude Code sign', href: '/help/#mcp-signer-install' }],
      },
      {
        q: 'How do I connect Codex or Claude Code to a protected MCP server?',
        a: `With one command. It works with any protected MCP server, such as one for your files or GitHub. Put the grant you were given in front:

\`\`\`bash
VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp
\`\`\`

It shows what it will sign for you, and prints one line for Codex and one for Claude Code. Copy yours and run it.

From then on, every tool call is signed on its way out. Your AI assistant sees ordinary tools and never touches a credential. A call that your grant doesn't cover isn't sent, and the AI assistant is told why.`,
        helpLinks: [{ label: 'Connect an AI assistant', href: '/help/#connect-an-assistant' }],
      },
      {
        q: 'Can a protected MCP server make my AI assistant sign something else?',
        a: `No. Say the server is one for your files or GitHub. When you run \`vouch connect\`, you see what each tool's calls will be signed for, and that is saved. If the server changes its mind later, your calls are still signed for what you saw. That includes what it fills in when a call leaves something out, such as an amount. Run \`vouch connect\` with the saved name again to see what changed and take it over.

The server also can't choose its own name. That comes from your grant or from you. So a call signed for one server is no use at another.`,
        helpLinks: [{ label: 'Connect an AI assistant', href: '/help/#connect-an-assistant' }],
      },
      {
        q: 'Can prompt injection make the Vouch Protocol AI Assistant sign something bad?',
        a: `Not beyond what its policy allows. Its language model can be tricked like any other. But the signing key lives in a sidecar the model can't reach, and the sidecar signs only what its policy allows.

So a tricked AI assistant can say odd things in chat, and it still can't mint a credential its policy forbids.`,
      },
      {
        q: 'How do I test my own implementation?',
        a: `Run the conformance runner:

\`\`\`bash
pip install vouch-protocol
python -m vouch.tools.conformance
\`\`\`

It grades three levels and prints each check and the highest level you pass:

- **L1** covers credentials: canonical JSON, signing and checking, validity windows and replay.
- **L2** adds revocation, delegation, the sidecar and audit trails.
- **L3** adds the post-quantum proof set, heartbeats and a vitals service quorum.`,
        helpLinks: [{ label: 'Testing conformance', href: '/help/#test-your-implementation' }],
      },
      {
        q: 'How do you know the security claims hold?',
        a: `We test the claims themselves. Every security sentence in the changelog, and every refusal the specification promises, is listed with the tests that prove it. The build fails when a claim has no test.

On top of that:

- The same cases run through Python, TypeScript, Go and the Rust core, and must agree.
- The core's entry points are fuzzed with random input.
- Mutation tests break the code on purpose and check that the tests notice.
- A fresh install of the published packages runs the first-run steps end to end.`,
      },
      {
        q: 'What is the Agent Trust Index?',
        a: `An open benchmark that scans public AI agents and asks one question of each: can this agent prove who it is? That means a DID that resolves to a real public key. The DID counts only when the document a domain serves at \`/.well-known/did.json\` names that domain's own \`did:web\` as its \`id\`. The key counts only when the grader can read it: Ed25519, ML-DSA-44, SLH-DSA-SHA2-128s, P-256, P-384, secp256k1 or RSA, in its exact format. A DID named in an agent card counts only when it belongs to the domain: a did:web on the same host, or a did:key that signed the card.

The first sweep, from the public Model Context Protocol registry on 10 June 2026, scanned 11,680 agents. Only 157, about 1.3 percent, publish an identity that resolves. \`vouch grade\` runs the same check on your own agent.`,
        helpLinks: [
          { label: 'The Index', href: '/agent-trust-index/' },
          { label: 'Methodology', href: '/agent-trust-index/methodology/' },
        ],
      },
      {
        q: 'How do I become a Verified Contributor?',
        a: `Land a merged pull request on the [repository](https://github.com/vouch-protocol/vouch). A workflow then does three things:

1. Signs a Vouch Verified Contributor credential for you.
2. Publishes a certificate page at \`vouch-protocol.org/c/<your-handle>/<pr>\`.
3. Adds you to the [contributors page](https://vouch-protocol.org/contributors).

The badge is a real signed credential, so anyone can check it. New to the project? Start with a [good first issue](https://github.com/vouch-protocol/vouch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).`,
        helpLinks: [{ label: 'The Verified Contributor badge', href: '/help/#verified-contributor' }],
      },
      {
        q: 'My certificate says vouch-protocol.com. Is it still good?',
        a: `Yes. The project signs its certificates as \`did:web:vouch-protocol.org\` now. Contributor, adopter and conformance certificates issued before the move to .org name the earlier identity, \`did:web:vouch-protocol.com\`.

It's the same signer with the same keys, so those certificates keep verifying. Nothing needs to be re-issued.

To check any certificate, old or new, trust the project root under both names:

\`\`\`python
vouch.verify(credential, trusted_root=["vouch-protocol.org", "vouch-protocol.com"])
\`\`\`

An older contributor or adopter certificate carries one signature (Ed25519), so add \`require_post_quantum=False\` when you check one of those.

Each certificate is still checked against the identity it names. One signed as .com never passes as .org, or the other way round.`,
        helpLinks: [{ label: 'The Verified Contributor badge', href: '/help/#verified-contributor' }],
      },
      {
        q: 'Any tips for using this site?',
        a: `- The sun or moon icon at the top switches between light and dark. The site remembers your choice.
- Every code block has a copy button in its top-right corner.
- "Ask the AI Assistant" in the top menu, or the tab at the bottom-right, opens the Vouch Protocol AI Assistant.
- On a long page, an arrow button at the bottom-left takes you back to the top.

If the AI assistant gets something wrong, please [open an issue](https://github.com/vouch-protocol/vouch/issues) with the question and the answer. The code on GitHub is always the final word.`,
      },
      {
        q: 'Does Vouch Protocol work with the Antigravity CLI?',
        a: `Yes. Install the \`gemini-extension\` folder as a plugin: \`agy plugin install <path to gemini-extension>\`, then \`agy plugin enable vouch\`.`,
        helpLinks: [{ label: 'AI assistants', href: '/help/#assistants' }],
      },
      {
        q: 'Is there a VS Code extension?',
        a: `Yes. It inserts a sign and verify starter for Python, TypeScript or Go, runs \`vouch init\` for a did:web identity, and opens the Vouch Protocol AI Assistant. It is in the \`vscode-vouch\` folder on GitHub.`,
        helpLinks: [{ label: 'The VS Code extension', href: '/help/#vscode-extension' }],
      },
      {
        q: 'Is there a browser extension?',
        a: `Yes, for Chrome and Edge. Select text on a page, right-click and sign it. Others with the extension see the signed text and the email address it was signed with, and you choose whose keys to trust.

It uses the email of your browser account. The signed text, your email and your public key are sent to our service to make a short link. It is in the [browser-extension folder](https://github.com/vouch-protocol/vouch/tree/main/browser-extension) on GitHub.`,
        helpLinks: [{ label: 'What the browser extension checks', href: '/help/#signed-media' }],
      },
      {
        q: 'Can I sign my git commits, and check them?',
        a: `Yes. \`vouch git init\` sets git to sign your commits with your Vouch Protocol identity and adds a \`Vouch-DID\` line to each one. Then check them:

\`\`\`bash
vouch git verify -n 20
\`\`\`

It checks that each commit's signature is good and that its \`Vouch-DID\` line names the key that signed it. Add \`--strict\` to fail a build. Commits with no \`Vouch-DID\` line are skipped.`,
        helpLinks: [{ label: 'The vouch command', href: '/help/#cli-reference' }],
      },
      {
        q: 'Can my build fail when a private key is committed?',
        a: `Yes. Add one line to a GitHub workflow:

\`\`\`yaml
- uses: vouch-protocol/vouch/actions/vouch-scan@main
\`\`\`

It runs \`vouch scan\` on the repository and turns red when it finds a private Vouch Protocol key. The Gatekeeper GitHub App does the same for a whole organisation, and checks that commits are signed.`,
        helpLinks: [{ label: 'Stop a leaked key in a pull request', href: '/help/#leak-check' }],
      },
      {
        q: 'How do I grade how my domain proves who its agent is?',
        a: `Run \`vouch grade\` with your domain in place of this one:

\`\`\`bash
vouch grade agent.example.com
\`\`\`

It prints the grade and how to raise it. The [Agent Trust Index](/help/#agent-trust-index) uses the same rules.`,
        helpLinks: [{ label: 'Grade your own domain', href: '/help/#vouch-grade' }],
      },
      {
        q: 'Can I use Vouch Protocol over HTTP, without an SDK?',
        a: `Yes. Run \`vouch media serve\` and send it requests to sign and verify images, or to sign and watermark audio. There are ready-made TypeScript and Python clients and an OpenAPI file in the repo. To sign what an agent is about to do, run the sidecar instead.`,
        helpLinks: [{ label: 'HTTP API clients', href: '/help/#http-api-clients' }],
      },
      {
        q: 'Can I sign a photo or a sound and see if it changed?',
        a: `Yes. After \`pip install "vouch-protocol[media]"\`, \`vouch media sign\` signs a picture and \`vouch media verify\` checks it, so a changed picture fails. The signature goes in a small file next to the picture, so keep the two together. The file has two signatures, so send people your second key as well: \`vouch whoami --mldsa-key\` prints it, and \`vouch media sign\` shows the command they run. Python can also write C2PA Content Credentials, the industry label for where a picture came from. For sound, a watermark shows that it was marked, and a signed record says who made it.`,
        helpLinks: [{ label: 'Signed media', href: '/help/#signed-media' }],
      },
      {
        q: 'Does it work with AAT attenuating tokens?',
        a: `Yes. AAT is an IETF draft for permission tokens that only get narrower. \`vouch mcp-signer --aat-chain\` takes its rules from an AAT chain. The verifier and the bridge to job cards are in [integrations/aat](https://github.com/vouch-protocol/vouch/tree/main/integrations/aat).`,
        helpLinks: [{ label: 'The vouch command', href: '/help/#cli-reference' }],
      },
      {
        q: 'Does it work with Amnesia?',
        a: `Yes. Amnesia is a separate open project that decides what may leave your computer on a git push. \`vouch.integrations.amnesia\` signs each of its decisions, so you keep a record nobody can change unnoticed.`,
        helpLinks: [{ label: 'Framework integrations', href: '/help/#integrations' }],
      },
    ],
  },
];
