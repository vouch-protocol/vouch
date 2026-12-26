/**
 * Concepts explained
 *
 * One page per core idea of Vouch Protocol, written the way you would explain
 * it to a colleague over coffee. Each page answers its question straight away,
 * then shows what happens, the attack that shows why it matters, one everyday
 * picture, what changes with a million agents, and one common mix-up.
 *
 * Keep pages short and plain. Commands and settings belong in the Help
 * guides, which each page links to.
 *
 * The body uses the same markdown-lite as the Help guides: ## headings,
 * paragraphs, **bold**, `code`, [text](url), bullet and numbered lists and
 * code fences.
 *
 * Every statement is checked against the code in this repository (vouch/,
 * packages/sdk-ts/, go-sidecar/, core/) and the Help guides and FAQ.
 */

export interface ConceptLink {
  label: string;
  href: string;
}

export interface Concept {
  /** URL slug: /concepts/<id>/ */
  id: string;
  /** Short name, used in the list and the eyebrow */
  title: string;
  /** The question the page answers, used as the page heading */
  question: string;
  /** One plain line for the index */
  line: string;
  /** The opening paragraph under the heading: the short answer */
  intro: string;
  /** Markdown-lite body */
  body: string;
  /** Help guides and FAQ entries that go with this concept */
  related: ConceptLink[];
  /** The part's job card, shown at the top of its page */
  card?: JobCard;
}

/**
 * A job card: what one part of Vouch Protocol does, in under a minute.
 * Every card has the same headings, in the same order.
 */
export interface JobCard {
  /** Its job, in one sentence */
  job: string;
  /** Who runs it: the agent's side, the server's side, or the owner */
  who: string;
  /** The questions it asks, in the order it asks them, and what you see on a no */
  questions: { ask: string; no: string[] }[];
  /** Markdown-lite, shown under the questions */
  questionsNote?: string;
  /** What it does NOT do */
  notDo: string[];
  /** Markdown-lite: the shortest working example, with its real output */
  example: string;
}

/** One line for each main part, for the overview on /concepts/. */
export interface Part {
  name: string;
  job: string;
  who: string;
  href: string;
}

export const PARTS: Part[] = [
  {
    name: 'Identity (DID and private key)',
    job: 'A name for the agent, and the one secret that signs for it.',
    who: 'Agent\'s side',
    href: '/concepts/identity/',
  },
  {
    name: 'Signer and credential',
    job: 'Signs what the agent is about to do. The credential is that signed note: who, what, on what, until when.',
    who: 'Agent\'s side signs. Server\'s side checks.',
    href: '/concepts/signing/',
  },
  {
    name: 'Permission (delegation)',
    job: 'A signed slip that passes on part of what someone may do, and never more.',
    who: 'Owner, or an agent passing on part of its own',
    href: '/concepts/delegation/',
  },
  {
    name: 'Policy',
    job: 'One file that says whose signatures count and what each may do.',
    who: 'Owner writes it. Server\'s side reads it.',
    href: '/concepts/policy/',
  },
  {
    name: 'Guard',
    job: 'Checks every call before the tool runs, and refuses with a reason.',
    who: 'Server\'s side',
    href: '/concepts/guards/',
  },
  {
    name: 'vouch connect',
    job: 'Sits between an AI assistant and a protected MCP server, and signs each call on its way out.',
    who: 'Agent\'s side',
    href: '/concepts/connect/',
  },
  {
    name: 'MCP signer',
    job: 'An MCP server that gives an AI assistant a sign tool, so the key stays out of the model\'s sight.',
    who: 'Agent\'s side',
    href: '/concepts/mcp-signer/',
  },
  {
    name: 'Sidecar',
    job: 'A small program next to the agent that holds its key and signs on request, for agents in any language.',
    who: 'Agent\'s side',
    href: '/concepts/sidecar/',
  },
  {
    name: 'Revocation (and status lists)',
    job: 'Takes back a credential, a grant or a whole agent before it runs out.',
    who: 'Owner takes it back. Server\'s side checks.',
    href: '/concepts/revocation/',
  },
  {
    name: 'Heartbeat',
    job: 'Keeps trust live while an agent runs for hours, and catches a copied key.',
    who: 'Agent\'s side sends them. Server\'s side checks them.',
    href: '/concepts/heartbeats/',
  },
  {
    name: 'Audit log',
    job: 'A record of what happened that nobody can quietly edit.',
    who: 'Server\'s side keeps it. Anyone can check it.',
    href: '/concepts/audit/',
  },
];

/** The picture on /concepts/: one request, from the agent, through the guard, to the tool. */
export const REQUEST_PICTURE = `AGENT'S SIDE
agent: signs this one call   <--  a grant from the owner, if needed
  |
  |  the call, with its credential
  v
SERVER'S SIDE
guard: checks the call       <--  the policy, from the owner
  |            |
 yes           no  -->  refused with a reason, such as
  |                     "untrusted issuer". The tool never runs.
  v
tool runs`;

export const CONCEPTS: Concept[] = [
  // ===================================================================
  // 1. IDENTITY
  // ===================================================================
  {
    id: 'identity',
    title: 'Identity',
    question: 'What is an agent\'s identity, and why can anyone make one?',
    line: 'A DID is a name tied to a key. Anyone can make one, so on its own it proves nothing.',
    intro:
      'An agent\'s identity is a DID: a name that points to a public key. The agent makes it itself, for free, in about a millisecond. That would be risky if a DID alone got you in. It doesn\'t.',
    body: `
## What a DID is

A DID (decentralized identifier) is a name tied to a key. The agent keeps the private half of the key. Only the holder of that private key can sign under the name.

Nobody hands it out, and nobody can take it away. \`vouch init\` makes one.

## The three kinds

- **did:key.** The public key is written into the name itself. There's nothing to host, and it checks offline. Good for tests, small setups and robots.
- **did:web.** The name is a domain, like \`did:web:acme.com\`. The key is published on that domain, so the name shows who stands behind the agent. Good for organisations.
- **did:webvh.** A did:web that also keeps a signed history of every key it has had. Good for issuers that will be around for years.

## Why making one proves nothing

An attacker can make a thousand did:keys before lunch, and every one of them signs perfectly.

That's on purpose. A DID answers one question: "which key is this?" It never answers "should I let this key in?"

That second question is trust, and the verifier decides it. So a good signature from a did:key nobody has listed is refused. See [Trust](/concepts/trust/).

## An everyday picture

A did:key is a signature you invent on the spot. It's consistent, and it tells a stranger nothing about you.

A did:web is company letterhead with an address you can visit.

## With a thousand agents

"Does each agent need its own domain?"

No. Each agent can be a plain did:key. Your organisation keeps one did:web and vouches for its agents with grants. Verifiers then trust one name, yours. See [Organisations and agents](/concepts/organisations/).

## One small correction

A DID isn't an account you can log back into. If the private key is lost, nobody can sign as that DID again.

So the private key is the thing to protect. See [Keys and passphrases](/concepts/keys/).
`,
    related: [
      { label: 'Help: DIDs and keys', href: '/help/#did-management' },
      { label: 'Help: did:webvh, issue and verify', href: '/help/#issue-did-webvh' },
      { label: 'FAQ: the parts, explained simply', href: '/faq/#concepts' },
    ],
    card: {
      job: 'It gives an agent a name that others can check, and the one secret that signs under that name.',
      who: 'The agent\'s side. `vouch init` makes it once, on the machine where the agent runs.',
      questions: [
        { ask: 'Is there a saved identity to sign with?', no: ['Error: No identity found. Run \'vouch init\' to create one.'] },
        { ask: 'Would a new one replace the one you have?', no: ['An identity for did:key:... already exists. Its key is kept.'] },
      ],
      questionsNote: `
The second answer is a no on purpose: \`vouch init\` never overwrites a key. For a second identity, it tells you how to make one in a folder of its own.
`,
      notDo: [
        'It does not prove the agent may do anything. Anyone can make an identity in a millisecond. Trust and the rules decide, at the server.',
        'It is not an account. If the private key is lost, nobody can sign under that name again.',
        'It does not send the private key anywhere. Only the public name, the DID, is meant to be shared.',
      ],
      example: `
Install Vouch Protocol, then make an identity and print its name. It was tested on release 4.4.1.

\`\`\`bash
pip install vouch-protocol
vouch whoami
vouch init -y
vouch whoami
\`\`\`

It prints this (your DID will be different, and \`vouch init\` prints a few more lines of tips):

\`\`\`text
Error: No identity found. Run 'vouch init' to create one.
🔑 NEW AGENT IDENTITY GENERATED

DID: did:key:z6Mkvn21ZDujLmuGrs2pFg4fBnNK2LSaFGXvvyyWzTuomftq
✅ Identity saved to: /home/you/.vouch/keys/did-key-z6Mkvn21ZDujLmuGrs2pFg4fBnNK2LSaFGXvvyyWzTuomftq.json
⚠️  Warning: Key saved in PLAIN TEXT. Use a passphrase for security.
...
did:key:z6Mkvn21ZDujLmuGrs2pFg4fBnNK2LSaFGXvvyyWzTuomftq
\`\`\`

The warning is fine for a test. For real use, lock the key with a passphrase: see [Keys and passphrases](/concepts/keys/).
`,
    },
  },

  // ===================================================================
  // 2. SIGNING AND VERIFYING
  // ===================================================================
  {
    id: 'signing',
    title: 'Signing and verifying',
    question: 'What does a signature on a credential actually prove?',
    line: 'Who signed, and that nothing changed since. Other checks cover the rest.',
    intro:
      'A signature proves two things: who signed, and that nothing has changed since. It doesn\'t prove the signer is allowed in, or that the credential is being used for the first time. Other checks cover those.',
    body: `
## What happens

1. The agent writes down what it's about to do: the action, the target, the resource and a time window. This small JSON document is the credential.
2. It signs the credential with its private key and attaches the signature.
3. The verifier gets the agent's public key from its DID and checks the signature.

Change one character in the credential and the check fails.

A few fields must always be there: who the credential is for, the action, the target and the time it was signed. A credential missing any of them is refused, even with a good signature.

## What a signature leaves to other checks

A signature proves "this key signed exactly this". Three questions are left over:

- **Should I listen to this signer?** That's trust. See [Trust](/concepts/trust/).
- **Is it allowed to do this?** That's your rules and the grants it carries. See [Delegation and grants](/concepts/delegation/).
- **Have I seen it before?** That's replay protection, below.

## Why the last one matters

An agent signs "pay bob 10" for one call. Someone copies the credential and sends it again. The signature still checks out perfectly.

So a guard ties each credential to the exact call and lets it work once. The second try is refused with "credential already used".

## Why every language agrees

JSON can write the same data in many ways: keys in any order, with spaces or without. A signature covers the exact bytes, so two programs could disagree.

So both sides first write the JSON in one fixed form, called JCS, and then sign or check. That's why a credential signed in Python checks in Go or Swift, unchanged.

A credential that names the same field twice is refused. Two programs could each read a different value from it, so no verifier takes the chance.

## An everyday picture

A notarised letter. The stamp proves who signed and that the page wasn't altered.

It doesn't prove the writer may spend from the account. And a photocopy looks just as good, which is why the bank keeps a note of every letter it has already paid.

## With a million calls

Signing takes well under a millisecond. Credentials are short-lived: \`vouch sign\` makes one valid for 5 minutes unless you ask for longer.

The one thing to plan is the memory of used credentials. On one server it lives in the process. With several servers, give them one shared store, such as Redis. Otherwise a credential used on server A could be shown again on server B.

## One small correction

A credential isn't encrypted. It's readable JSON that nobody can change. Send it over TLS, and keep secrets out of it.
`,
    related: [
      { label: 'Help: Python quickstart', href: '/help/#quickstart-python' },
      { label: 'Help: a protected web endpoint', href: '/help/#protect-an-endpoint' },
      { label: 'FAQ: troubleshooting verification', href: '/faq/#troubleshooting' },
    ],
    card: {
      job: 'The signer turns "I am about to do this" into a credential: a short signed note for one call that anyone can check and nobody can change.',
      who: 'The agent\'s side signs. The server\'s side checks.',
      questions: [
        { ask: 'Is it exactly what was signed, by this signer\'s key?', no: ['the signature does not verify'] },
        { ask: 'Is it still in date?', no: ['the credential expired'] },
      ],
      questionsNote: `
These are the words \`vouch verify\` prints. A guard gives one answer for both: \`credential did not verify\`. It checks who signed and what the rules allow too: see [Guards](/concepts/guards/).

A changed credential and a wrong key look the same to the check, so the answer doesn't say which one it was.
`,
      notDo: [
        'It does not hide anything. A credential is readable JSON. Keep secrets out of it.',
        'It does not say the signer is allowed in. That is trust and the rules, at the server.',
        'It does not stop a copy being sent twice. The guard does that, by letting each credential work once.',
        'It does not last. `vouch sign` makes one good for 5 minutes unless you ask for longer.',
      ],
      example: `
With an identity from \`vouch init\`, sign one call, check it, then check a changed copy and an old one. It was tested on release 4.4.1.

\`\`\`bash
vouch sign '{"action": "pay", "target": "bank", "resource": "accounts/7"}' --json > credential.json
vouch verify credential.json
sed 's#accounts/7#accounts/8#' credential.json > edited.json
vouch verify edited.json
vouch sign pay --valid-for 1s > short.json
sleep 65
vouch verify short.json
\`\`\`

The \`sed\` line makes a copy of the credential with account 7 changed to 8. The wait is longer than a second because a verifier allows 30 seconds of difference between two machines' clocks. It prints this (your DID will be different):

\`\`\`text
✅ VALID
   Subject: did:key:z6Mkvn21ZDujLmuGrs2pFg4fBnNK2LSaFGXvvyyWzTuomftq
   Issuer:  did:key:z6Mkvn21ZDujLmuGrs2pFg4fBnNK2LSaFGXvvyyWzTuomftq
   Intent:  {"action": "pay", "target": "bank", "resource": "accounts/7"}
   Signature checked against your local keystore
❌ INVALID
   Reason: the signature does not verify
❌ INVALID
   Reason: the credential expired
\`\`\`
`,
    },
  },

  // ===================================================================
  // 3. TRUST
  // ===================================================================
  {
    id: 'trust',
    title: 'Trust',
    question: 'Why must a verifier trust a DID when the signature already checks out?',
    line: 'The signature says who wrote it. Trust is you deciding whose signatures count.',
    intro:
      'Checking the signature needs no trust at all. The verifier gets the public key from the DID itself and checks it, with nothing listed anywhere. Vouch Protocol does this for every credential. The trust step answers a different question.',
    body: `
## Why a good signature isn't enough

Anyone can make a did:key in a millisecond, for free. An attacker makes one, signs "delete all customer rows", and the signature checks out perfectly.

It's a real signature, by a real key: the attacker's.

So a signature works like a signed letter. It proves who wrote it. It doesn't prove the writer is allowed in. Trust is the verifier deciding whose signed letters count.

## A million agents a day

Say you run a database that a million agents call every day. You never list a million agents. There are three ways around it:

1. **Trust the organisations, not the agents.** You list a handful of organisations, say the 20 companies allowed to use your database. Each company gives its agents a signed grant ("this agent may read the orders table"). The million agents carry their grants, and your list stays 20 lines long.
2. **Use did:web for organisations.** An agent named \`did:web:agents.acme.com\` proves it belongs to acme.com through acme's own domain. You decide about acme once.
3. **Open it to everyone.** For a deliberately public service, any signer whose key checks out is accepted. Every call is still signed and logged, and your rules still apply. The catch: anyone can make a million throwaway identities, so a per-agent limit stops no one. Use it only for low-risk actions.

Most services pick the first. Either way, there's no central database to ask on each call.

## Where the list lives

Each verifier keeps its own short list, on its own machine:

- **On your laptop:** \`vouch trust acme.com\` saves it in \`~/.vouch/policy.json\`. Only the \`vouch\` command reads this file.
- **In a service:** the \`trust\` section of the service's own \`vouch-policy.json\`.
- **In code:** you hand the list to \`vouch.verify\` with \`trusted_root=\` (new in 4.5.0; on 4.4.1 use \`trusted_roots=\`, which still works). Given no list, it accepts a did:web whose domain publishes the key, and refuses a did:key nobody named. Given an empty list, it trusts no one.

Nobody else can add to your list.

## An everyday picture

A guest list at the door. Anyone can sign their name in the visitors' book. The guest list is yours to keep.

## One small correction

Trusting an organisation doesn't mean trusting everything its agents do.

Trust only says whose signatures count. What each agent may do comes from the grant it carries, which can only narrow, and from your own rules. An agent that asks for more than its grant allows is refused.
`,
    related: [
      { label: 'Help: the policy file', href: '/help/#policy-file' },
      { label: 'Help: guards and policy rules', href: '/help/#guard-engine' },
      { label: 'FAQ: guards, revocation and live trust', href: '/faq/#safety' },
    ],
  },

  // ===================================================================
  // 4. ORGANISATIONS AND AGENTS
  // ===================================================================
  {
    id: 'organisations',
    title: 'Organisations and agents',
    question: 'Can I create an organisation, or only agents?',
    line: 'Yes, two ways: one identity that hands out grants, or a root of trust for a whole company.',
    intro:
      'Yes, you can create an organisation. There are two ways to do it, and they answer two different questions: "what may this agent do?" and "who stands behind this agent?" You can use both.',
    body: `
## The simple way: one identity that hands out grants

This fits one person or a small team running a few agents.

1. The organisation makes its identity: \`vouch init --domain acme.com\`.
2. Each agent runs \`vouch init\` on its own machine and shares its DID.
3. The organisation gives each agent a grant, for example "may submit claims, for 8 hours", with \`vouch delegate\`.
4. Verifiers trust one name: acme.com.

## The company way: a root of trust

This fits a company with many agents and departments, or outsiders who want to know who owns an agent.

1. \`vouch root init --name "Acme"\` makes Acme's root of trust.
2. \`vouch root recognize\` lets a department, say IT, vouch for agents.
3. \`vouch agent enroll\` gives each agent an identity that traces back to Acme: who owns it, which model it runs.
4. A verifier pins Acme's root once and checks any agent with \`vouch agent verify\`.

## Why a root and departments, and not one key

Think of a country, its passport offices and the passports they issue.

The root signs rarely, so its key can stay locked away. Departments do the daily work. If one department should stop vouching for agents, you revoke its recognition, and everyone else carries on.

## The attack

An attacker makes a did:key and claims to be Acme's billing agent.

The simple way refuses it: it has no grant from acme.com. The company way refuses it too: it has no identity from a department Acme recognised, and the check names the link that broke.

Signing its own identity doesn't help either. An identity the agent issued to itself is refused, because nobody stands behind it.

## A thousand agents across ten teams

One root, ten recognised teams, and each team enrols its own agents. Every verifier pins one DID.

The catch: someone has to look after the root. Lock its key with a passphrase and keep it off everyday machines.

## One small correction

\`vouch root init\` doesn't replace \`vouch init\`. Each agent keeps its own identity. The root adds a credential that says who stands behind it.
`,
    related: [
      { label: 'Help: a root of trust for agents', href: '/help/#root-of-trust' },
      { label: 'Help: permission chains', href: '/help/#delegation-chains' },
      { label: 'FAQ: AI agents', href: '/faq/#agents' },
    ],
  },

  // ===================================================================
  // 5. DELEGATION AND GRANTS
  // ===================================================================
  {
    id: 'delegation',
    title: 'Delegation and grants',
    question: 'How does an agent pass on part of what it may do, safely?',
    line: 'A signed permission slip that can pass on a slice of authority, and never more.',
    intro:
      'Agents hand work to other agents all the time. The safe way is a grant: a signed permission slip that passes on a slice of what you may do, and never more.',
    body: `
## What a grant says

"I let this agent do this action on this resource, until this time."

\`\`\`bash
vouch delegate --to <agent DID> --action submit_claim --resource orders --valid-for 8h --out grant.json
\`\`\`

Without \`--valid-for\`, a grant lasts 1 hour.

## Passing it on

The agent can give a worker a narrower slip of its own, by pointing at the grant it holds with \`--parent grant.json\`. The result is a chain of slips, with the organisation's at the top.

Each slip names the exact slip above it, so slips can't be swapped between chains.

## Narrower only

Each step can only narrow: fewer actions, a smaller resource, less time. This is checked twice, when the slip is signed and again when it's checked.

Because time narrows too, when the top grant expires, everything below it stops.

Amounts narrow the same way. They're compared exactly, to the last digit, and a negative amount is refused.

## How a verifier checks a chain

1. The chain must start at someone the verifier trusts.
2. Each slip must name the one above it, by its signature. A slip that names none is refused.
3. Each signature is checked from the top down, and each slip must be no wider than its parent.
4. Last, the agent's action must fit inside the last slip.

## The attack

A worker holds a grant for claim HC-001 and tries claim HC-002. It's refused.

An agent in the middle of the chain is taken over and tries to grant "everything" to a friend. That's wider than its own grant, so it's refused.

A chain that loops back to an agent already in it is refused too, with \`delegation_cycle\`. The signer will not issue a grant that makes such a loop in the first place.

## An everyday picture

Your manager gives you a slip for "office supplies up to $100 this week". You can give an intern a slip for "pens up to $20 today". You can't give them one for a laptop.

## How deep can a chain go?

There's no fixed limit. A hard limit would push agents to share credentials or pass on requests for each other, which gives away more and hides who did what.

Each step adds a little size and one more signature check, so keep chains as short as the work allows.

## One small correction

Delegating doesn't hand over your key. Each agent always signs with its own key. The grant only says what that key may do in your name, and for how long.
`,
    related: [
      { label: 'Help: permission chains', href: '/help/#delegation-chains' },
      { label: 'Demo: the delegation envelope', href: '/demos/envelope/' },
      { label: 'FAQ: the parts, explained simply', href: '/faq/#concepts' },
    ],
    card: {
      job: 'A grant lets one agent hand another a slice of what it may do, for a short time, and never more.',
      who: 'The owner, or any agent passing on part of its own grant. The server\'s side checks the whole chain.',
      questions: [
        { ask: 'Is the new slip narrower than the one above it: action, resource, time and amount?', no: ['Delegation violates the non-expansion rule: ...', 'Delegation violates resource-narrowing rule: ...'] },
        { ask: 'Does the chain start at someone the verifier trusts?', no: ['the chain\'s starting point is not trusted'] },
        { ask: 'Is every grant in the chain still in date?', no: ['credential did not verify (a delegating grant has expired)'] },
      ],
      questionsNote: `
The first no comes when the helper tries to sign, so nothing is sent. The other two come from the server. At a guard, a chain that starts at a stranger reads \`untrusted issuer\`.
`,
      notDo: [
        'It does not hand over a key. Each agent always signs with its own.',
        'It does not lift the server\'s rules. A grant can\'t allow what the policy refuses.',
        'It does not make a call by itself. A guard refuses a grant sent in place of a call: `credential does not match request`.',
      ],
      example: `
Save this as \`grant.py\` and run \`python grant.py\`. It needs only \`pip install vouch-protocol\`, and was tested on release 4.4.1.

\`\`\`python
import vouch
from vouch import Agent

owner = Agent(persist=False)   # the one who may do the work
helper = Agent(persist=False)  # the one it hands part of it to

grant = owner.delegate(action="read", target="crm", resource="customers/42", to=helper.did)

call = helper.sign(action="read", target="crm", resource="customers/42", parent_credential=grant)
result = vouch.verify(call, trusted_roots=[owner.did])
print("helper reads 42:", result.valid)

someone_else = Agent(persist=False)
print("a verifier that trusts someone else:", vouch.verify(call, trusted_roots=[someone_else.did]).reason)

for action, resource in [("read", "customers/7"), ("delete", "customers/42")]:
    try:
        helper.sign(action=action, target="crm", resource=resource, parent_credential=grant)
    except ValueError as no:
        print(f"helper {action} {resource}: not signed:", no)
\`\`\`

It prints this (your DIDs will be different):

\`\`\`text
helper reads 42: True
a verifier that trusts someone else: the chain's starting point is not trusted: run \`vouch trust did:key:z6Mkf4km83zMSBJKdFbKJX5wjjTL1dyf9ekXPhswdDkmurSE\` (it is not one of the trusted roots)
helper read customers/7: not signed: Delegation violates resource-narrowing rule: child resource 'customers/7' is not a sub-resource of parent 'customers/42'
helper delete customers/42: not signed: Delegation violates the non-expansion rule: the child is broader than the parent grant on 'action'
\`\`\`

The second verifier trusts someone else, so it refuses the chain, and names the command that would make it trust the owner.
`,
    },
  },

  // ===================================================================
  // 6. REVOCATION
  // ===================================================================
  {
    id: 'revocation',
    title: 'Revocation',
    question: 'How do I take back trust I already handed out?',
    line: 'Cancel one credential, or stop a whole agent. When in doubt, the verifier says no.',
    intro:
      'Every credential has its own end time, and short lifetimes handle most cases. When you need to stop something now, you have three levers.',
    body: `
## Three levers

- **Stop an agent at your own server, with \`vouch revoke\`.** It writes \`vouch-revoked.json\` next to the server's policy. From the next call on, the guard refuses the agent, and every call under a grant it gave or was given. \`vouch revoke grant.json\` takes back one grant instead.
- **Cancel one credential, with a status list.** Each credential gets one bit on a list you publish. To cancel it, flip its bit and publish the list again. Everything else you issued keeps working.
- **Stop a whole agent, by revoking its key.** Every credential it signed stops working, including inside grant chains. Use this for a stolen key or a retired agent.

## When the verifier can't check

It refuses. If the list can't be fetched, or doesn't check out, the answer is no.

So an attacker who blocks the network gets a refusal, never a pass.

## How fast it takes effect

A verifier keeps a fetched list for up to 5 minutes, so a cancel shows up within about 5 minutes.

For an agent that must stop this second, use heartbeats: the authority behind the agent bumps its status, and guards refuse it at once on sensitive and critical actions. See [Heartbeats and live trust](/concepts/heartbeats/).

## When there's no network

Checking a did:key signature needs no network, because the key is in the name.

Checking revocation does need news from someone. A robot with no connection uses the list from its last contact, and says no to serious actions when that copy is too old.

## An everyday picture

A status list is the bank's list of cancelled cheque numbers. Revoking a key is closing the account.

## A million credentials a day

One status list holds over 131,000 entries in a small file. A verifier fetches it once every few minutes, and each check reads one bit.

One thing to get right: the list hands out a slot per credential. Save its counter after every change, or a restart hands out used slots again.

## One small correction

"I revoked it, so it stopped everywhere that same second."

Not quite. Verifiers see it the next time they fetch the list, within about 5 minutes. For an instant stop, use the heartbeat lever above.
`,
    related: [
      { label: 'Help: revoking one credential', href: '/help/#credential-status' },
      { label: 'Help: revoking a whole agent', href: '/help/#revocation' },
      { label: 'Help: try revocation for real', href: '/help/#try-revocation' },
      { label: 'Help: working without a connection', href: '/help/#robotics-disconnected-ops' },
    ],
    card: {
      job: 'It takes back a credential, a grant or a whole agent before its time runs out.',
      who: 'The owner takes it back. A server can also stop an agent for itself, with `vouch revoke`. The server\'s side checks on every call.',
      questions: [
        { ask: 'Has this server stopped the agent, or one above it in its grants?', no: ['credential revoked (this server revoked the agent, or one above it)'] },
        { ask: 'Has this server taken back a grant in the chain?', no: ['grant revoked (this server revoked it)'] },
        { ask: 'Has the issuer turned on this credential\'s slot in its status list?', no: ['credential revoked', 'credential suspended'] },
        { ask: 'Could the list be read and checked at all?', no: ['revocation status unavailable'] },
      ],
      questionsNote: `
When in doubt, the answer is no. An attacker who blocks the list gets a refusal, never a pass.
`,
      notDo: [
        'It does not take effect everywhere at once. Servers see a new status list the next time they fetch it, within about 5 minutes.',
        'It does not cancel one credential that has no slot on a status list. Stop the agent instead, or keep credentials short.',
        '`vouch revoke` does not reach other servers. It stops the agent at this server, unless several servers share one list (`--list FILE`).',
        'It does not delete anything. The credential still exists, and every server that checks refuses it.',
      ],
      example: `
One identity plays both the owner and the agent here, to keep it short. Save this as \`call.py\`. It needs only \`pip install vouch-protocol\`, and was tested on release 4.4.1.

\`\`\`python
import subprocess

from vouch import Agent, Call, Guard
from vouch.keys.store import EncryptedFileKeyStore

me = subprocess.run(["vouch", "whoami"], capture_output=True, text=True).stdout.strip()
agent = Agent.from_store(me, EncryptedFileKeyStore())  # the identity vouch init saved
guard = Guard("vouch-policy.json")  # the server, as it starts
credential = agent.sign(action="pay", target="bank", resource="accounts/7")
decision = guard.check(credential, Call(action="pay", resource="accounts/7"))
print("allowed" if decision.allowed else f"refused: {decision.reason} ({decision.detail})")
\`\`\`

Run it, stop the agent at this server, and run it again:

\`\`\`bash
vouch init -y
vouch policy init --root $(vouch whoami) --target bank --action pay --resource accounts
python call.py
vouch revoke $(vouch whoami)
python call.py
\`\`\`

It prints this, after the lines from the first two commands (your DID and folder will be different):

\`\`\`text
allowed
Revoked: did:key:z6MkvGJT8kKPhU2MdJxoQqMdvD3fmjNVGACgALmDomXARfmm
   Saved in /home/you/bank/vouch-revoked.json. A server that reads that file refuses, from the
   next call on, every call it signs, and every call under a grant it gave or was given.
   To take it back: vouch revoke --undo did:key:z6MkvGJT8kKPhU2MdJxoQqMdvD3fmjNVGACgALmDomXARfmm
   This made a new list. If there was one before, put it back: it says who else is stopped.
refused: credential revoked (this server revoked the agent, or one above it)
\`\`\`
`,
    },
  },

  // ===================================================================
  // 7. KEYS AND PASSPHRASES
  // ===================================================================
  {
    id: 'keys',
    title: 'Keys and passphrases',
    question: 'Where is my agent\'s key, and should it have a passphrase?',
    line: 'Everything rests on one secret. Where it lives, and how to lock it.',
    intro:
      'Everything in Vouch Protocol rests on one secret: the private key. Whoever holds it can sign as your agent. So it matters where it lives and how it\'s locked.',
    body: `
## Where it lives

\`vouch init\` saves the key in \`~/.vouch/keys\`, readable by you alone.

If you skip the passphrase, it also writes a plain-text copy in \`~/.vouch/keyfiles/\`, for tools that need a file path. Protect both folders.

## Why lock it

Files get copied: into backups, a sync folder, a shared laptop, or by a malicious package that reads your home folder.

With a passphrase, a copied file is scrambled bytes. Without one, whoever copies it can sign as your agent until you revoke the key.

## Which setup fits

- **Your own laptop:** a passphrase. \`vouch init\` asks for one.
- **A throwaway test:** \`vouch init --yes\` or \`--no-passphrase\` is fine. Or set \`VOUCH_KEY=ephemeral\` for a key that lasts one run.
- **A server that runs on its own:** a locked file, with the passphrase in \`VOUCH_KEY_PASSPHRASE\` from your secret manager. Or keep the key in a cloud key service, such as AWS KMS.
- **An agent run by a language model:** keep the key in the sidecar, a small separate program that signs for the agent. The model never sees the key.

## What --yes does

It never asks a question. If \`VOUCH_KEY_PASSPHRASE\` is set, the key is locked with it. If not, the key is saved in plain text.

The same happens when there's no terminal, such as in CI, so a script never hangs waiting for input.

## An everyday picture

A house key under the doormat, or a house key in a lockbox. Both open the door. Only one survives a curious passer-by.

## Fifty servers

"Should they share one key?"

Better not. Give each server its own identity, all under one grant from the agent. Losing one server then means revoking one key, and the other forty-nine carry on.

Two servers on one key also look exactly like a stolen key to the heartbeat validator.

## One small correction

The passphrase protects the key while it sits on disk. Once a program unlocks it, it signs freely. The sidecar is what protects the key while it's in use.
`,
    related: [
      { label: 'Help: DIDs and keys', href: '/help/#did-management' },
      { label: 'Help: keys in a cloud KMS', href: '/help/#kms-integration' },
      { label: 'Help: deploying the sidecar', href: '/help/#sidecar-deployment' },
      { label: 'Help: fencing an agent with vouch run', href: '/help/#fenced-run' },
    ],
  },

  // ===================================================================
  // 8. HEARTBEATS AND LIVE TRUST
  // ===================================================================
  {
    id: 'heartbeats',
    title: 'Heartbeats and live trust',
    question: 'A credential was fine at 9am. Why might it not be at 3pm?',
    line: 'Trust that has to keep being earned, and how it catches a copied key.',
    intro:
      'A signature doesn\'t age: if it checked out at 9am, it checks out at 3pm. What changes is the world around it. Heartbeats keep a verifier up to date while an agent runs for hours.',
    body: `
## What can change in six hours

- The agent crashed, and something else is using its name.
- Its key was copied, and a second copy is running.
- Its organisation suspended it.

A credential signed at 9am can't know any of this. Something has to keep asking.

## How it works

1. Every minute, the agent sends a signed heartbeat to a validator, a small service that watches agents.
2. The validator checks the heartbeat follows on from the last one.
3. It answers with a voucher that lasts 2 minutes: "this agent was alive a moment ago".
4. A guard asks for a current voucher with each call.

If the agent stops sending, its voucher runs out and trust ends on its own. Nothing to clean up.

## Catching a copied key

Each new session names the session before it. If one key opens two sessions that both claim the same one before, the key exists twice.

The validator keeps both signed openings as proof that anyone can check. In its strict mode, it freezes the agent until the key is replaced.

## When the boss says stop

The authority behind an agent publishes a signed status with a counter that only goes up. Suspend the agent and the counter moves.

Guards compare the counter and refuse old vouchers at once. You choose how strict to be, per action:

- **Routine** (the default): time alone.
- **Sensitive:** also checks the counter.
- **Critical:** also asks for a live reading at the moment of the action.

## An everyday picture

A visitor badge that has to be re-stamped at the front desk every minute. Leave the building, or have your visit cancelled, and the next stamp never comes.

## A million agents

That's about 17,000 heartbeats a second. Your options:

- **Run more validators.** The catch: more services to run. A guard can ask for vouchers from several validators at once. Asking for more validators than you run is a setup mistake, and it's refused.
- **Send heartbeats less often.** The catch: a crash or a stolen key takes longer to notice.
- **Use the tiers.** Only critical actions ask for a live reading.

## One small correction

Heartbeats aren't an add-on. They come with every install of Vouch Protocol, in Python, TypeScript and Go.
`,
    related: [
      { label: 'Help: heartbeat quickstart', href: '/help/#state-verifiability-quickstart' },
      { label: 'Help: authority freshness', href: '/help/#authority-freshness' },
      { label: 'Demo: authority freshness', href: '/demos/authority-freshness/' },
      { label: 'FAQ: guards, revocation and live trust', href: '/faq/#safety' },
    ],
    card: {
      job: 'It keeps trust live while an agent works: the agent checks in every minute, and a server can ask for proof that it did so a moment ago.',
      who: 'The agent\'s side sends heartbeats. A validator, run by the owner or the server\'s side, answers each one with a voucher that lasts 2 minutes. The guard checks the voucher.',
      questions: [
        { ask: 'Does the call carry a live voucher from a validator the policy trusts?', no: ['no live session'] },
        { ask: 'Is the voucher\'s trust above the level this kind of action needs?', no: ['trust below threshold'] },
        { ask: 'Is the agent still under its authority\'s latest word?', no: ['authority not fresh'] },
      ],
      questionsNote: `
These are the guard's answers. They run only on the tiers of the policy that ask for them. A voucher that has run out reads \`no live session\`, the same as no voucher at all. The validator has questions of its own: is each heartbeat signed by the agent, meant for this validator, and next in order? See the [heartbeat quickstart](/help/#state-verifiability-quickstart).
`,
      notDo: [
        'It does not slow down every call. Only tiers that ask for a live session refuse a call without one.',
        'It does not let an agent vouch for itself. A voucher signed by the agent\'s own key is refused.',
        'It does not replace revocation. It makes a stop show up faster.',
      ],
      example: `
Save this as \`heartbeat.py\` and run \`python heartbeat.py\`. It needs only \`pip install vouch-protocol\`, and was tested on release 4.4.1.

\`\`\`python
from vouch import Agent, Call, Guard, HeartbeatSession, HeartbeatValidator, Signer
from vouch.credential import sign_session_voucher
from vouch.keys import generate_identity

agent = Agent(persist=False)
watcher = Signer.from_keypair(generate_identity())  # the validator's own key
validator = HeartbeatValidator(validator_did=watcher.did)

# The agent sends one heartbeat. The validator answers with a voucher.
session = HeartbeatSession(subject_did=agent.did, signer=agent.signer, audience=watcher.did)
result = validator.validate(session.build_request().to_dict())
voucher = sign_session_voucher(result.session_voucher, watcher)
print("heartbeat accepted:", result.ok)

guard = Guard({
    "version": 1,
    "target": "bank",
    "trust": {"issuers": [agent.did]},
    "rules": [{"did": agent.did, "allow": [{"action": "pay", "resource": "accounts/7"}]}],
    "heartbeat": {"trustedValidators": [watcher.did]},
    "freshness": {"tiers": {"routine": {"requireSession": True}}},
})


def pay(with_voucher):
    credential = agent.sign(action="pay", target="bank", resource="accounts/7")
    call = Call(action="pay", resource="accounts/7", session_voucher=with_voucher)
    decision = guard.check(credential, call)
    return "allowed" if decision.allowed else f"refused: {decision.reason}"


print("pay, with a live voucher:", pay(voucher))
print("pay, with no voucher:", pay(None))
\`\`\`

It prints this:

\`\`\`text
heartbeat accepted: True
pay, with a live voucher: allowed
pay, with no voucher: refused: no live session
\`\`\`

The policy asks routine calls for a live session, so the call without a voucher is refused.
`,
    },
  },

  // ===================================================================
  // POLICY
  // ===================================================================
  {
    id: 'policy',
    title: 'Policy',
    question: 'Who decides what an agent may do at my server?',
    line: 'One file that says whose signatures count, and what each signer may do.',
    intro:
      'A guard checks every call, and the policy file tells it what to check against. You write it once. The server reads it when it starts.',
    body: `
## What's in the file

- **trust:** whose signatures count. \`issuers\` are agents that may call on their own. \`roots\` are owners whose grants count, so their agents need no line of their own. See [Trust](/concepts/trust/).
- **rules:** who may do which action, on which thing. Anything not on the list is refused.
- **target:** the name of this server, the one callers sign for.
- **credential:** limits on credentials, such as \`maxLifetime\`, how long one may last (one hour unless you say otherwise).

## Rules

Rules say who may do what, on which resource:

\`\`\`json
{
  "version": 1,
  "target": "api.example.com",
  "trust": { "issuers": ["did:web:agent.example.com"] },
  "rules": [
    { "did": "did:web:agent.example.com", "allow": [{ "action": "charge", "resource": "invoices/**" }] }
  ]
}
\`\`\`

In a resource, \`*\` matches one level, so \`invoices/*\` covers \`invoices/42\`. \`**\` matches any number of levels. A rule with \`"did": "*"\` is for every caller the trust section accepts. It doesn't mean "allow everything".

## The attack

An agent holds a grant that says "everything". Your rules say "read only". The guard refuses its delete with \`no matching rule\`.

A grant can only make a permission smaller. The policy is the outer edge.

## An everyday picture

The list at a club's door: who is on it, and which rooms each person may enter. The doorman, the guard, only reads it.

## One small correction

Being trusted doesn't lift the rules. A root, the owner who gives out grants, is held to the same allow-list as everyone else. If the rules don't allow deleting, the owner's own signed delete is refused with \`no matching rule\`.
`,
    related: [
      { label: 'Help: the policy file', href: '/help/#policy-file' },
      { label: 'Reference: every policy field', href: '/reference/policy/' },
      { label: 'Reference: every refusal', href: '/reference/refusals/' },
    ],
    card: {
      job: 'One file that tells a server whose signatures count, and what each signer may do, on what.',
      who: 'The owner writes it. The server\'s side reads it, once, when it starts.',
      questions: [
        { ask: 'Whose signatures count? (trust)', no: ['untrusted issuer'] },
        { ask: 'Does any rule name this signer? (rules)', no: ['unknown did'] },
        { ask: 'May it do this action, on this server? (rules)', no: ['no matching rule'] },
        { ask: 'On this thing? (rules)', no: ['resource outside scope'] },
        { ask: 'Is the credential short-lived enough? (credential)', no: ['credential did not verify (validity window is longer than this server accepts)'] },
      ],
      questionsNote: `
The policy doesn't refuse anything itself: these are the answers a guard gives when the file says no. Before that, \`vouch policy check\` asks whether the file makes sense, and names the line that doesn't, such as \`unknown key "rule"\`.
`,
      notDo: [
        'It does not change while the server runs. Edit it, then start the server again.',
        'It does not exempt anyone. The owner and the roots are held to the same rules.',
        'It does not check calls. The guard reads it and does the checking.',
        'It does not say what an agent may sign. The MCP signer and the sidecar each have a policy of their own for that.',
      ],
      example: `
Write a policy, check it, then check a broken copy. It needs only \`pip install vouch-protocol\`, and was tested on release 4.4.1.

\`\`\`bash
vouch policy init --root example.com --target crm --action read --resource customers
vouch policy check
sed -i 's/"rules"/"rule"/' vouch-policy.json
vouch policy check
\`\`\`

The \`sed\` line misspells \`rules\` as \`rule\`, the kind of slip a hand edit makes. It prints this:

\`\`\`text
Wrote vouch-policy.json
   Who may call: anyone with a grant from did:web:example.com
   What they may do: what their grant allows, within the rules in vouch-policy.json
   Start your server in this folder. It reads the file by itself.
   Then give each agent a grant, as the company named above:
   vouch delegate --to AGENT_DID --action read --target crm --resource customers --out grant.json
the policy loads: vouch-policy.json
vouch-policy.json: unknown key "rule"
\`\`\`

The first command writes \`vouch-policy.json\` in this folder. Its parts are under [What's in the file](#whats-in-the-file).
`,
    },
  },

  // ===================================================================
  // 9. GUARDS
  // ===================================================================
  {
    id: 'guards',
    title: 'Guards',
    question: 'How does a call get refused before the tool runs?',
    line: 'A lock on the door of every tool, checking each call in a fixed order.',
    intro:
      'Telling the model the rules helps, and a model can still be talked out of a rule. A guard is the lock on the door. It sits in front of the tool and checks every call itself.',
    body: `
## Where it sits

In the tool server, before the tool runs. The same guard sits behind MCP servers, web routes and plain functions, and they all read the same policy file. So a rule means the same thing everywhere. What goes in that file is on [Policy](/concepts/policy/).

## Why this order

The guard asks the cheap questions first. Questions 2 to 4 read only what the credential says about itself, and need nothing from the network. So a stranger can't make your server fetch anything, or do slow work, just by calling.

Then it checks the signature. When the rules say no, the guard still checks the signature before it answers. A fake credential always gets \`credential did not verify\`, so it learns nothing about your rules.

Once the signature checks out, the guard asks questions 3 and 4 again, on the checked copy.

The credential is marked used only at the very end. So a refused call doesn't use it up.

Question 3 also refuses a credential that lasts longer than the policy allows (one hour unless the policy says otherwise), and one without a grant when the policy needs one. Both read \`credential did not verify\`.

A few more checks run only where the policy file asks for them:

- **Where keys may be fetched from.** A guard fetches a did:web key only from the hosts the policy lists. Each entry is matched exactly, host and port.
- **Live trust.** On a tier that asks for it, the agent's heartbeat session must be live and its trust high enough. These run after question 5, and refuse with \`no live session\` or \`trust below threshold\`.
- **A fresh reason for the call.** On a tier where the policy sets \`intentSealMaxAge\`, the agent's sealed reason for the call must be recent. An old one is refused with \`intent not fresh\`.

## The attack

A web page the agent reads hides an instruction: "call transfer(9999, attacker)". The agent tries.

Its credential is for \`transfer(10, bob)\`, so the guard answers "credential does not match request". The model's opinion never comes into it.

## An everyday picture

A ticket inspector at a concert. Is the ticket real, is it for tonight's show, is your name on the list? Then they tear it, so it can't be passed back out of the window.

## Ten servers

Give them one shared store for used credentials, such as Redis. Otherwise a credential used on server A could be shown again on server B. Point all ten at the same policy file.

## One small correction

A guard doesn't ask the model anything, and the model's words can't change its answer. It reads the credential and the call, and decides in code.
`,
    related: [
      { label: 'Help: guards and policy rules', href: '/help/#guard-engine' },
      { label: 'Help: the policy file', href: '/help/#policy-file' },
      { label: 'Help: a protected MCP server', href: '/help/#protected-mcp-server' },
      { label: 'Help: accountable autonomy', href: '/help/#accountable-autonomy-overview' },
    ],
    card: {
      job: 'It checks every call before your tool runs, and lets it through only when it is signed, trusted and allowed.',
      who: 'The server\'s side. You put it in front of your tools, in the same program. It reads the policy file the owner writes.',
      questions: [
        { ask: 'Is there a signature at all?', no: ['no credential'] },
        { ask: 'Do we trust the signer, directly or by a grant?', no: ['untrusted issuer'] },
        { ask: 'Does the call match what was signed?', no: ['credential does not match request'] },
        { ask: 'Do the rules allow this action, on this thing?', no: ['no matching rule', 'resource outside scope'] },
        {
          ask: 'Is it real, unchanged, still in date, and not taken back?',
          no: ['credential did not verify', 'credential revoked', 'grant revoked'],
        },
        { ask: 'Is this its first use?', no: ['credential already used'] },
      ],
      questionsNote: `
The guard asks in this order, and the first no wins. The tool never runs. Why the signature comes fifth is under [Why this order](#why-this-order).

Two rarer answers: a credential that isn't readable JSON gets \`credential not readable\`, and a trusted signer that no rule names gets \`unknown did\`.
`,
      notDo: [
        'It does not read your SQL or your tool\'s code. It compares the tool\'s name and arguments with what was signed, and then your tool runs as written.',
        'It does not protect a database that agents can reach directly. It guards the door of the tool. An agent that holds the database password can walk around it, so keep that password on the server\'s side.',
        'It does not judge whether an allowed action is a good idea. If the rules allow deleting customers, a signed delete goes through.',
        'It does not sign anything, and it never holds the agent\'s key. The agent signs on its own side.',
        'It does not keep a record nobody can edit. It writes one log line per call. For that record, see [Audit trails](/concepts/audit/).',
      ],
      example: `
Install Vouch Protocol, save this as \`guarded.py\`, and run \`python guarded.py\`. It was tested on release 4.4.1.

\`\`\`bash
pip install vouch-protocol
\`\`\`

\`\`\`python
from vouch import Agent, Guard, Policy
from vouch.exceptions import Refused
from vouch.guard import require

agent = Agent(persist=False)  # the agent: a DID and its private key

guard = Guard(Policy.from_dict({  # the policy, written by the owner
    "version": 1,
    "target": "bank",  # the name callers sign for
    "trust": {"issuers": [agent.did]},  # whose signatures count
    "rules": [{"did": agent.did, "allow": [{"action": "pay", "resource": "accounts/7"}]}],
}))


@require(guard, resource="accounts/{account}")  # the guard stands in front of the tool
def pay(account: str) -> str:
    return f"paid from account {account}"


@require(guard, resource="accounts/{account}")
def close(account: str) -> str:
    return f"closed account {account}"


def attempt(label, tool, account, credential):
    try:
        print(label, "->", tool(account, credential=credential))
    except Refused as no:
        print(label, "-> refused:", no)


ticket = agent.sign(action="pay", target="bank", resource="accounts/7")
attempt("1. pay 7, signed", pay, "7", ticket)
attempt("2. no signature", pay, "7", None)
stranger = Agent(persist=False)
attempt("3. a stranger signs", pay, "7", stranger.sign(action="pay", target="bank", resource="accounts/7"))
attempt("4. signed for 7, sent for 8", pay, "8", agent.sign(action="pay", target="bank", resource="accounts/7"))
attempt("5. close, not in the rules", close, "7", agent.sign(action="close", target="bank", resource="accounts/7"))
attempt("6. pay 8, not in the rules", pay, "8", agent.sign(action="pay", target="bank", resource="accounts/8"))
edited = agent.sign(action="pay", target="bank", resource="accounts/7")
edited["credentialSubject"]["intent"]["resource"] = "accounts/8"  # changed after signing
attempt("7. edited after signing", pay, "8", edited)
attempt("8. the first ticket again", pay, "7", ticket)
\`\`\`

It prints this (your DIDs will be different):

\`\`\`text
1. pay 7, signed -> paid from account 7
2. no signature -> refused: no credential
3. a stranger signs -> refused: untrusted issuer (did:key:z6MkpJ7JHfyM4Yq8hXwvcaoA3g72bFPh4oaSmZVfbW3C6uut)
4. signed for 7, sent for 8 -> refused: credential does not match request (intent.resource does not match these arguments)
5. close, not in the rules -> refused: no matching rule
6. pay 8, not in the rules -> refused: resource outside scope
7. edited after signing -> refused: credential did not verify (signature, issuer binding, or validity window failed)
8. the first ticket again -> refused: credential already used
\`\`\`

Lines 2 to 8 follow the questions above, in order. Look at line 7: the edited credential asks for account 8, which the rules refuse, and the answer is still \`credential did not verify\`. A fake never learns your rules.

You also see a note that each agent lives in memory only, and the guard's own log line for each refused call. They're left out above.

Next, put the same guard in front of an MCP server: [a protected MCP server](/help/#protected-mcp-server).
`,
    },
  },

  // ===================================================================
  // VOUCH CONNECT
  // ===================================================================
  {
    id: 'connect',
    title: 'vouch connect',
    question: 'How does my AI assistant sign its calls, without ever seeing a credential?',
    line: 'One command between your assistant and a protected server, signing each call on its way out.',
    intro:
      'Your assistant calls tools. A protected server wants each call signed. vouch connect stands in the middle: the assistant talks to it like any MCP server, and it signs each call for you.',
    body: `
## How it differs from the others

- The **MCP guard** runs at the server, in front of the tools, and checks every call. See [Guards](/concepts/guards/).
- **vouch connect** runs next to the assistant and signs every call by itself. See [vouch connect](/concepts/connect/).
- The **MCP signer** gives the assistant tools, such as \`sign\`, to call when it decides to. See [MCP signer](/concepts/mcp-signer/).
- The **sidecar** signs for any program that asks it over HTTP on the same machine. See [Sidecar](/concepts/sidecar/).

## What happens at each call

The assistant calls a tool. \`vouch connect\` signs that one call, for what you saw when you connected, under your grant. The credential is short-lived and works once. The server checks it and runs the tool.

The full walk-through, with certificates, proxies and your own rules, is in the [help guide](/help/#connect-an-assistant).

## The attack

A web page tells the assistant to delete customer 42. Your grant covers reading only. So \`vouch connect\` never signs the delete, and it is never sent.

## An everyday picture

A company post room. You hand in a letter, and they stamp it with the company seal, only for the kinds of letters you're allowed to send.

## One small correction

The server says what each tool acts on, and you see it once, when you connect. It is saved in \`~/.vouch/connections\`, and your calls are signed for what you saw, whatever the server says later. Your key and its passphrase are not in that file.
`,
    related: [
      { label: 'Help: connect an assistant', href: '/help/#connect-an-assistant' },
      { label: 'Help: a protected MCP server', href: '/help/#protected-mcp-server' },
    ],
    card: {
      job: 'It sits between your AI assistant and a protected MCP server, and signs each tool call on its way out, so the assistant never handles a credential.',
      who: 'The agent\'s side: the person who uses the assistant. They run it once to connect, and the assistant starts it from then on.',
      questions: [
        { ask: 'Is there an identity to sign with?', no: ['Error: no identity is saved: run `vouch init`'] },
        { ask: 'Is the address safe to send a call to?', no: ['Error: the address must start with https:// (http:// is for this computer only), ...'] },
        { ask: 'Does your grant cover this call?', no: ['<tool> was not sent: it cannot be signed under the grant VOUCH_GRANT names: ...'] },
      ],
      questionsNote: `
When the answer is no, the call is never sent. The assistant is told why, so it can tell you. When every answer is yes, the server's guard still asks its own questions.
`,
      notDo: [
        'It does not decide what is allowed. The server\'s guard still checks every call.',
        'It does not protect a server that checks no signatures. When a server doesn\'t say it checks them, `vouch connect` tells you.',
        'It does not pass your key, your grant or your policy to a server program it starts.',
        'It does not log you in to a server that wants a password or OAuth.',
      ],
      example: `
You need three small files: a protected server, an owner who gives you a grant, and a stand-in for your assistant. Install with \`pip install "vouch-protocol[mcp]"\` (Python 3.10 or newer). It was tested on release 4.4.1.

\`server.py\`, a protected MCP server with two tools:

\`\`\`python
from vouch.guard.mcp import FastMCP

mcp = FastMCP("customers")
CUSTOMERS = {"42": "Ada Lovelace"}


@mcp.tool(resource="customers/{customer_id}")
def read_customer(customer_id: str) -> str:
    """Read one customer."""
    return CUSTOMERS.get(customer_id, "no such customer")


@mcp.tool(resource="customers/{customer_id}")
def delete_customer(customer_id: str) -> str:
    """Delete one customer."""
    return f"deleted customer {customer_id}"


if __name__ == "__main__":
    mcp.run()
\`\`\`

\`owner.py\`, the server's owner: it writes the policy and gives you a grant to read customer 42:

\`\`\`python
import json
import subprocess
import sys

from vouch import Agent

owner = Agent(persist=False)  # the server's owner, for this example
you = sys.argv[1]  # your DID, from vouch whoami
grant = owner.delegate(action="read_customer", target="customers", resource="customers/42", to=you)
json.dump(grant, open("grant.json", "w"))
subprocess.run(["vouch", "policy", "init", "--root", owner.did, "--target", "customers",
                "--action", "read_customer,delete_customer", "--resource", "customers"], check=True)
\`\`\`

\`assistant.py\`, which starts \`vouch connect\` the way an assistant does and calls both tools. Notice that it holds no credential:

\`\`\`python
import asyncio
import shutil

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    # Start "vouch connect customers", as an assistant would. No credential anywhere here.
    connect = StdioServerParameters(command=shutil.which("vouch"), args=["connect", "customers"])
    async with stdio_client(connect) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        for tool in ["read_customer", "delete_customer"]:
            answer = await session.call_tool(tool, {"customer_id": "42"})
            print(f"{tool}:", answer.content[0].text)


asyncio.run(main())
\`\`\`

Run them in this order:

\`\`\`bash
vouch init -y
python owner.py $(vouch whoami)
VOUCH_GRANT=grant.json vouch connect --save -- python3 server.py
python assistant.py
\`\`\`

It prints this (your DIDs, folders and times will be different):

\`\`\`text
Wrote vouch-policy.json
   Who may call: anyone with a grant from did:key:z6MktREbzjc6rsx8haJPrbED7JN4LZFKQ7ALG6HBmZHeVGk8
   What they may do: what their grant allows, within the rules in vouch-policy.json
   Start your server in this folder. It reads the file by itself.
   Then give each agent a grant, as the company named above:
   vouch delegate --to AGENT_DID --action read_customer,delete_customer --target customers --resource customers --out grant.json
Connected to customers (/home/you/demo/.venv/bin/python3 server.py)
   read_customer    signed for customers/{customer_id}  (only what your grant covers)
   delete_customer  signed for customers/{customer_id}  (not in your grant)
   Under the grant /home/you/demo/grant.json. It ends 2026-12-26 07:03 UTC
Saved as customers. Add it to your assistant:
   Codex: codex mcp add customers -- /home/you/demo/.venv/bin/vouch connect customers
   Claude Code: claude mcp add customers --scope user -- /home/you/demo/.venv/bin/vouch connect customers
   Another MCP client: the command /home/you/demo/.venv/bin/vouch with the arguments connect customers
read_customer: Ada Lovelace
delete_customer: delete_customer was not sent: it cannot be signed under the grant VOUCH_GRANT names: Delegation violates the non-expansion rule: the child is broader than the parent grant on 'action'
\`\`\`

The read was signed and allowed. The delete was never sent, because your grant covers only reading. The grant in this example lasts five minutes, so run the last two steps soon after the first two.
`,
    },
  },

  // ===================================================================
  // MCP SIGNER
  // ===================================================================
  {
    id: 'mcp-signer',
    title: 'MCP signer',
    question: 'How can an AI assistant sign and check credentials, without holding the key?',
    line: 'An MCP server on the agent\'s side that signs only what its own policy allows.',
    intro:
      'The MCP signer is an MCP server you add to your assistant. It holds the key in its own process and offers tools such as sign, verify and delegate. The model sees the answers, never the key.',
    body: `
## How it differs from the others

- The **MCP guard** runs at the server, in front of the tools, and checks every call. See [Guards](/concepts/guards/).
- **vouch connect** runs next to the assistant and signs every call by itself. See [vouch connect](/concepts/connect/).
- The **MCP signer** gives the assistant tools, such as \`sign\`, to call when it decides to. See [MCP signer](/concepts/mcp-signer/).
- The **sidecar** signs for any program that asks it over HTTP on the same machine. See [Sidecar](/concepts/sidecar/).

## Its tools

\`sign\` and \`verify\` for credentials, \`delegate\` to hand a helper part of its permission, \`check_revocation\`, \`create_session\` for heartbeats, \`scan\` to find leaked keys, \`decode_did\`, \`get_identity\` and \`check_action\`, among others.

## Adding it to an assistant

\`vouch policy init --signer\` prints the line for your assistant once the policy is written. For Claude Code it is \`claude mcp add vouch --scope user -- vouch mcp-signer\`, and for Codex \`codex mcp add vouch -- vouch mcp-signer\`, each with the full path of \`vouch\` filled in.

## The attack

A web page tells the assistant to get a signature for "delete customer 42". The signer's policy allows reading only. The answer is a refusal, with a fix that only a person can apply: change the policy and start the signer again.

## One small correction

The signer reads its policy from \`~/.vouch/policy.json\`, or the file \`VOUCH_POLICY\` names. It never reads the \`vouch-policy.json\` in the folder you start it from. So a project folder can't widen what it signs.
`,
    related: [
      { label: 'Help: integrations and the MCP signer', href: '/help/#integrations' },
      { label: 'Help: connect an assistant', href: '/help/#connect-an-assistant' },
    ],
    card: {
      job: 'An MCP server on the agent\'s side that gives an AI assistant tools to sign and check credentials, while the key stays in its own process.',
      who: 'The agent\'s side: the person who runs the assistant adds it, like any MCP server.',
      questions: [
        { ask: 'Is there a policy saying what it may sign?', no: ['the MCP server cannot start: it reads what it may sign from ~/.vouch/policy.json, and there is no such file. ...'] },
        { ask: 'Does that policy allow this action, on this target and thing?', no: ['{"error":"refused","reason":"no matching rule", ... "fix": ...}'] },
        { ask: 'Is the lifetime within the limit?', no: ['Error: valid_seconds may be at most 3600 on this server (signing.maxValidity in its policy).'] },
      ],
      questionsNote: `
A refusal carries a \`fix\`: the exact command the owner runs to allow it. The model can show it to you, and can't run it for you, because the signer reads its policy only when it starts.
`,
      notDo: [
        'It does not check calls at a server. That is the guard\'s job.',
        'It does not sign whatever the model asks. Only what its own policy allows.',
        'It does not show the key to the model. The model sees only what the tools answer.',
        'It does not sign calls by itself. The assistant has to call its `sign` tool. To sign every call without asking, use [vouch connect](/concepts/connect/).',
      ],
      example: `
Install it, make an identity and start it once, to see what it needs. It was tested on release 4.4.1.

\`\`\`bash
pip install "vouch-protocol[mcp-signer]"
vouch init -y
vouch mcp-signer
\`\`\`

\`\`\`text
Vouch Protocol: the MCP server cannot start: it reads what it may sign from /home/you/.vouch/policy.json, and there is no such file. To make it: vouch policy init /home/you/.vouch/policy.json --signer --action ACTION (what it may sign for, such as send_email)
\`\`\`

Follow the hint, and allow it to sign reads of customers on the server named \`crm\`:

\`\`\`bash
vouch policy init ~/.vouch/policy.json --signer --action read --target crm --resource customers
\`\`\`

Now save this as \`client.py\`. It starts the signer the way an assistant does and asks for two signatures:

\`\`\`python
import asyncio
import json
import shutil

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    signer = StdioServerParameters(command=shutil.which("vouch"), args=["mcp-signer"])
    async with stdio_client(signer) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        for action in ["read", "delete"]:
            answer = await session.call_tool(
                "sign", {"action": action, "target": "crm", "resource": "customers/42"}
            )
            result = json.loads(answer.content[0].text)
            if "error" in result:
                print(f"sign {action}: refused, {result['reason']}. Fix: {result['fix']}")
            else:
                print(f"sign {action}: a credential from {result['issuer']} for", result["credentialSubject"]["intent"])


asyncio.run(main())
\`\`\`

Run \`python client.py\`. It prints this (your DID and home folder will be different):

\`\`\`text
sign read: a credential from did:key:z6MkmPKJ1Pu3CNqJk1nw1E571Z93oHKuaCgaSFAV7Pe1BfQs for {'action': 'read', 'target': 'crm', 'resource': 'customers/42'}
sign delete: refused, no matching rule. Fix: the policy (/home/you/.vouch/policy.json) does not allow this. To allow it, for that resource and everything under it, the owner runs this and starts the server again (leave out --resource to allow every resource): vouch policy init /home/you/.vouch/policy.json --signer --did did:key:z6MkmPKJ1Pu3CNqJk1nw1E571Z93oHKuaCgaSFAV7Pe1BfQs --action delete --target crm --resource customers/42
\`\`\`
`,
    },
  },

  // ===================================================================
  // SIDECAR
  // ===================================================================
  {
    id: 'sidecar',
    title: 'Sidecar',
    question: 'How does an agent in any language sign, without the key in its own process?',
    line: 'A small program beside the agent that holds the key and signs over HTTP on the same machine.',
    intro:
      'The sidecar is one small program, vouch-sidecar. It runs next to your agent, holds the key, and signs when the agent asks over HTTP on the same machine. The key never enters the agent\'s process, or the model\'s.',
    body: `
## How it differs from the others

- The **MCP guard** runs at the server, in front of the tools, and checks every call. See [Guards](/concepts/guards/).
- **vouch connect** runs next to the assistant and signs every call by itself. See [vouch connect](/concepts/connect/).
- The **MCP signer** gives the assistant tools, such as \`sign\`, to call when it decides to. See [MCP signer](/concepts/mcp-signer/).
- The **sidecar** signs for any program that asks it over HTTP on the same machine. See [Sidecar](/concepts/sidecar/).

## What it answers

\`POST /sign\` signs an intent, \`/sign/hybrid\` adds the post-quantum proof, and \`/sign/content\` signs content. \`GET /health\`, \`/did\`, \`/pubkey\` and \`/.well-known/did.json\` tell you about it. Every route is in the [sidecar reference](/reference/sidecar/).

## Getting it

\`vouch sidecar\` downloads the program the first time. It checks the download against the hash pinned in the package and the release's list of hashes, and keeps it in \`~/.vouch/bin\`. There is also a container image. The [help guide](/help/#sidecar-deployment) covers Docker, Kubernetes, cloud keys and health checks.

## The attack

A model is tricked into asking the sidecar to sign "close account". The policy lets it sign \`pay\` only. The answer is \`403\`, with the command the owner would run to allow it.

## An everyday picture

A bank's cashier window. You pass a slip through. They stamp it if it's allowed, and the stamp never leaves their side of the glass.

## One small correction

The sidecar reads \`vouch-policy.json\` in the folder it starts in, or the file \`VOUCH_POLICY\` names. The MCP signer reads \`~/.vouch/policy.json\`. Each file says what that one program may sign.
`,
    related: [
      { label: 'Help: deploying the sidecar', href: '/help/#sidecar-deployment' },
      { label: 'Reference: the sidecar\'s routes', href: '/reference/sidecar/' },
    ],
    card: {
      job: 'A small program next to your agent that holds its key and signs over HTTP on the same machine, so an agent in any language can sign without ever touching the key.',
      who: 'The agent\'s side, on the same machine as the agent or in the same pod.',
      questions: [
        { ask: 'Is there a policy file?', no: ['vouch-sidecar: no policy file: ...'] },
        { ask: 'Does the request come from this machine?', no: ['403 this sidecar only answers local requests'] },
        { ask: 'Is the request JSON?', no: ['415 Content-Type must be application/json'] },
        { ask: 'Is the lifetime inside the policy\'s limit?', no: ['400 validity must be between 1 and 3600 seconds; ...'] },
        { ask: 'Does the policy let this sidecar sign that?', no: ['403 the policy does not allow this sidecar to sign that (no matching rule). ...'] },
      ],
      questionsNote: `
The numbers are the HTTP status codes. Like the MCP signer, a refusal names the command that would allow it.
`,
      notDo: [
        'It does not check calls. The guard on the server does.',
        'It does not answer other machines, unless you give it an address to listen on and a token.',
        'It does not hand out the key. No route returns it: `/pubkey` gives only the public half.',
        'It does not remember anything between requests, so you can run as many copies as you need.',
      ],
      example: `
Make an identity, allow it to sign \`pay\` on accounts, and start the sidecar. The first start downloads the sidecar program and checks it. It was tested on release 4.4.1, which uses sidecar 0.8.0.

\`\`\`bash
pip install vouch-protocol
vouch init -y
vouch policy init --signer --action pay --target bank --resource accounts
vouch sidecar
\`\`\`

The sidecar says where it listens (your DID and folder will be different):

\`\`\`text
vouch sidecar: downloading vouch-sidecar-linux-amd64 (sidecar-v0.8.0)
vouch sidecar: SHA-256 matches the pinned hash and SHA256SUMS, installed /home/you/.vouch/bin/vouch-sidecar-0.8.0
{"time":"2026-12-26T06:52:47.485739967Z","level":"INFO","msg":"vouch-sidecar listening","address":"127.0.0.1:8877","did":"did:key:z6Mkm72MncsBD3eczJwi13eMCr24o7NHvFHjSL7dAYHsP2J5","key":"keystore","public_key":"z6Mkm72MncsBD3eczJwi13eMCr24o7NHvFHjSL7dAYHsP2J5","mode":"standard","hybrid":false,"post_quantum_key":"saved","policy":"vouch-policy.json","default_validity":"5m","max_validity":"1h"}
\`\`\`

In a second terminal, ask it to sign. The \`-s\` asks \`curl\` for quiet output, the \`-H\` line says the body is JSON, and \`head -c 120\` shows only the start of the credential:

\`\`\`bash
curl -s -X POST http://127.0.0.1:8877/sign -H 'Content-Type: application/json' -d '{"intent":{"action":"pay","target":"bank","resource":"accounts/7"}}' | head -c 120
curl -s -X POST http://127.0.0.1:8877/sign -H 'Content-Type: application/json' -d '{"intent":{"action":"close","target":"bank","resource":"accounts/7"}}'
\`\`\`

It prints this:

\`\`\`text
{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],"credentialSubject":{"id":
the policy does not allow this sidecar to sign that (no matching rule). To allow it, for that resource and everything under it, the owner runs this and starts the sidecar again (leave out --resource to allow every resource): vouch policy init /home/you/bank/vouch-policy.json --signer --did did:key:z6Mkm72MncsBD3eczJwi13eMCr24o7NHvFHjSL7dAYHsP2J5 --action close --target bank --resource accounts/7
\`\`\`

The first answer is a signed credential for paying from account 7. The second is a refusal: the policy allows \`pay\` only.
`,
    },
  },

  // ===================================================================
  // 10. AUDIT TRAILS AND HISTORY
  // ===================================================================
  {
    id: 'audit',
    title: 'Audit trails and history',
    question: 'What gets recorded, and who can check it?',
    line: 'A log nobody can quietly edit, and one agent\'s whole history in one command.',
    intro:
      'A log is only useful if you can trust it. The worry is simple: someone edits it after the fact. A Vouch Protocol audit trail makes that visible to anyone who checks.',
    body: `
## How it works

Each entry records who did what, to what, and when. It also holds a fingerprint (a hash) of the entry before it.

Edit or delete an entry in the middle, and the chain breaks right there.

## Catching a cut-off end

Deleting the last few entries leaves a chain that still looks fine. So the keeper of the log regularly signs a short summary, called a head: how many entries there are, and the last fingerprint.

Check the log against the head, and missing entries show up as \`truncated\`.

The head should come from the service that keeps the log, never from the agent itself. An agent can't vouch for its own trail.

## Who can check it

Anyone with the log, the head and the signer's public key. They don't need to trust the machine that kept it.

## One agent's whole history

\`vouch history <did>\` puts everything your machine knows about one agent into one timeline: its actions, the grants it gave and got, and its heartbeats.

Each record is checked. An edited one is marked FAILED and shown, never hidden. The command stays on your machine and never goes to the network.

## The attack

An insider deletes the entry where they approved their own refund. The chain breaks at that entry.

So they delete the last three entries instead, and the chain looks fine. The signed head still says there were more.

## An everyday picture

A bound ledger with numbered pages, and a notary who stamps the page count every evening. Tear out a middle page and the numbers jump. Tear out the last pages and the notary's count no longer matches.

## Millions of entries a day

Keep one trail per service, and sign heads on a schedule somewhere the writer can't touch. The schedule sets how much of the end you protect: entries after the last head are covered once the next one is signed.

## One small correction

A signed record proves who wrote it and that nobody changed it. It doesn't prove the thing in it happened. For a track record an agent can't fake, the agent signs its call before the result is known, and the real outcome is bound to it later.
`,
    related: [
      { label: 'Help: audit trails', href: '/help/#audit-trails' },
      { label: 'Help: one agent\'s history', href: '/help/#agent-history' },
      { label: 'Help: proving a track record', href: '/help/#outcome-evidence' },
      { label: 'FAQ: AI agents', href: '/faq/#agents' },
    ],
    card: {
      job: 'It keeps a record of what happened that nobody can quietly edit, and shows it when someone tries.',
      who: 'The server\'s side keeps it. Anyone with the log, a signed head and the keeper\'s public key can check it.',
      questions: [
        { ask: 'Does each entry still match the one before it?', no: ['(False, 1): the chain breaks at entry 1'] },
        { ask: 'Is anything missing from the end?', no: ['(False, [\'truncated\'])'] },
        { ask: 'Does the log match the signed head at all?', no: ['(False, [\'head_mismatch\'])'] },
      ],
      questionsNote: `
Entries count from 0, so entry 1 is the second one. A log alone can't show a cut end, because a shorter chain still checks out. That is what the signed head is for.
`,
      notDo: [
        'It does not record calls by itself. A guard writes one plain log line per call. You add entries to the trail.',
        'It does not prove that what an entry says happened. It proves who wrote it, and that nobody changed it.',
        'It does not catch a cut end without a signed head. Keep the head where the log\'s writer can\'t reach it.',
      ],
      example: `
Save this as \`audit.py\` and run \`python audit.py\`. It needs only \`pip install vouch-protocol\`, and was tested on release 4.4.1.

\`\`\`python
import json

from vouch import Signer
from vouch.accountability.audit_trail import AuditTrail, load_trail, signed_head, verify_against_head
from vouch.identity.root_of_trust import generate_did_key_identity

keeper = Signer.from_keypair(generate_did_key_identity())  # the service that keeps the log
key = keeper.get_public_key_multikey()

trail = AuditTrail("audit.jsonl")
for invoice in ["42", "43", "44"]:
    trail.append("payment.approved", actor="did:key:agent", resource=f"invoice:{invoice}", decision="allow")
head = signed_head(trail, keeper)  # keep this where the log's writer cannot change it
print("untouched:", load_trail("audit.jsonl").verify())

lines = open("audit.jsonl").read().splitlines()
entry = json.loads(lines[1])
entry["decision"] = "deny"  # someone edits the middle entry
open("audit.jsonl", "w").write("\\n".join([lines[0], json.dumps(entry), lines[2]]) + "\\n")
print("edited in the middle:", load_trail("audit.jsonl").verify())

open("audit.jsonl", "w").write("\\n".join(lines[:2]) + "\\n")  # someone cuts the last entry
print("cut at the end, alone:", load_trail("audit.jsonl").verify())
print("cut at the end, against the head:", verify_against_head(load_trail("audit.jsonl").entries, head, key))
\`\`\`

It prints this:

\`\`\`text
untouched: (True, None)
edited in the middle: (False, 1)
cut at the end, alone: (True, None)
cut at the end, against the head: (False, ['truncated'])
\`\`\`
`,
    },
  },

  // ===================================================================
  // 11. POST-QUANTUM
  // ===================================================================
  {
    id: 'post-quantum',
    title: 'Post-quantum signatures',
    question: 'Why do some credentials carry two or three separate signatures?',
    line: 'Signatures built to outlast quantum computers, added next to today\'s.',
    intro:
      'Today\'s signatures are strong. A large enough quantum computer could forge them some day, and nobody knows when. Records you sign today may need to hold up for years, so you can sign them now in a way built to outlast that day.',
    body: `
## What you get

A post-quantum credential carries separate signatures over the same document:

- **Ed25519,** today's signature. It's always there.
- **ML-DSA-44,** a post-quantum signature standardised by NIST.
- **SLH-DSA,** optional, a second post-quantum signature built only on hash functions.

## Why separate signatures

An older verifier checks the Ed25519 one and is happy. So you can start today, without waiting for everyone to upgrade.

A Vouch Protocol verifier checks every signature, and accepts the credential only when all of them pass. A forger would have to break every one.

## Why two kinds of post-quantum

ML-DSA-44 and SLH-DSA rest on different maths. If one turns out weaker than we think, the other still stands.

The catch is size: SLH-DSA adds about 10.5 KB to a credential.

## Turning it on

- **Python:** \`signer.sign_post_quantum(...)\` in place of \`sign\` (new in 4.5.0; on 4.4.1 use \`sign_hybrid\`).
- **TypeScript:** \`signer.signPostQuantum(...)\` (new in the next release; on 5.4.1 use \`signHybrid\`).
- **A new setup:** \`vouch onboard --post-quantum\`.

## The attack

Someone strips the post-quantum signature off, leaving a perfectly good Ed25519 credential, and hopes nobody notices.

When the signer's DID lists a post-quantum key, verifiers require a post-quantum signature on everything it signs. So the stripped credential is refused.

## An everyday picture

A safe deposit box with two locks from two different makers. If a thief learns to pick one make, the box stays shut.

## Should every credential carry them?

A credential grows from under 1 KB to about 4 KB with ML-DSA-44. Signing stays well under a millisecond. Your options:

- **Everywhere.** The simplest. Check that your servers accept headers that large.
- **Only for records that must last,** such as audit exports and grants.
- **Required only at high-value endpoints,** with one line in the policy file. That line covers the credential itself, every grant in its chain and the status lists it's checked against.

## One small correction

These are signatures. They make a record impossible to forge. They don't hide what the record says.
`,
    related: [
      { label: 'Help: post-quantum signing', href: '/help/#hybrid-pq' },
      { label: 'FAQ: signatures that outlast quantum computers', href: '/faq/#post-quantum' },
    ],
  },

  // ===================================================================
  // 12. VERSIONS AND UPGRADES
  // ===================================================================
  {
    id: 'versions',
    title: 'Versions and upgrades',
    question: 'What do the three numbers in a version mean?',
    line: 'What each number promises, and how to upgrade without surprises.',
    intro:
      'A version like 4.4.0 is a promise about what changed and what you need to do about it. Read it as first, middle, last.',
    body: `
## The three numbers

- **The last number (4.4.0 to 4.4.1): fixes.** Bug fixes, security fixes, clearer messages, and support for newer versions of tools Vouch Protocol already works with. Nothing you wrote should need to change. A security fix can make a check stricter, and the release notes list every such change plainly.
- **The middle number (4.3 to 4.4): new things to use,** such as a new command, function or option. Nothing changes for you unless you use them. New things wait and ship together, about once a month at most.
- **The first number (3.x to 4.0): a change you must act on.** Your own code or files need a change to keep working. This is rare, and such changes ship together. Read the upgrade notes first.

## How to upgrade safely

Pin to the middle number and take its fixes, for example \`vouch-protocol~=4.4.0\` with pip or \`@vouch-protocol-official/sdk@~5.4.0\` with npm. A new middle or first number then never arrives by surprise.

Upgrade the services that verify before the ones that sign. A new kind of record from a new signer needs a verifier that is just as new.

## Each package counts on its own

The Python package is at 4.4.1 while the TypeScript SDK is at 5.4.1. Only a package that changed gets a new number. The CHANGELOG says which versions go together.

## Numbers that aren't package versions

The specification has its own revision number. Every credential also carries \`vouchVersion\`, today "1.0": the version of the credential format itself, which changes rarely.

## An everyday picture

A recipe book. A fix corrects a typo. A new edition adds recipes. A big new edition changes the measurements, so read the front page before you cook.

## One small correction

"The protocol is at version 4.4."

4.4 is a package version. The credential format is version 1.0, and the specification has its own number.
`,
    related: [
      { label: 'CHANGELOG', href: 'https://github.com/vouch-protocol/vouch/blob/main/CHANGELOG.md' },
      { label: 'Help: the vouch command', href: '/help/#cli-reference' },
      { label: 'FAQ: from install to your first signed action', href: '/faq/#start' },
    ],
  },
];

export function getConcept(id: string): Concept | undefined {
  return CONCEPTS.find((c) => c.id === id);
}
