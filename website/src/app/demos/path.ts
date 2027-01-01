/**
 * The order a first-time visitor should walk the demos in. The demos index
 * lists it, and each demo page links to the step before and after it.
 */

export interface Step {
  title: string;
  line: string;
  href: string;
}

export interface Part {
  label: string;
  title: string;
  steps: Step[];
}

export const PATH: Part[] = [
  {
    label: 'Part 1',
    title: 'Start here: the basics',
    steps: [
      {
        title: 'Sign your first agent action',
        line: 'Give an agent an identity, sign a payment, and watch a verifier refuse it until it trusts that agent. Then tamper with it and watch that get refused too.',
        href: '/demos/first-run/',
      },
      {
        title: 'Decide how long a credential lasts',
        line: 'Ask for a duration, see the default and the ceiling, and watch a credential stop working when its time is up.',
        href: '/demos/validity/',
      },
      {
        title: 'Pass on part of your permission',
        line: 'Alice grants an AI assistant a slice of what she may do. The AI assistant passes on a smaller slice, and every try to go further is refused.',
        href: '/demos/delegation/',
      },
      {
        title: 'Trust one company, check every helper',
        line: 'An agent’s grant writes down its helper’s keys. The server knows the company alone, takes the helper’s call with both signatures, and refuses a forged one.',
        href: '/demos/named-keys/',
      },
      {
        title: 'Stop at a spending limit',
        line: 'Pay 40, pay 50, and watch the next payment get refused at the daily limit.',
        href: '/demos/spending-limits/',
      },
      {
        title: 'Keep part of a folder closed',
        line: 'An agent may read your reports, but not the salary file, and not on a grant that lasts too long.',
        href: '/demos/except-rules/',
      },
      {
        title: 'Stop an agent with one command',
        line: 'An agent goes wrong. One command stops it at your server from the next call on, and every agent it passed its permission on to.',
        href: '/demos/stop-an-agent/',
      },
      {
        title: 'Show who stands behind an agent',
        line: 'An organisation vouches for an agent through a chain a verifier can check by pinning one name.',
        href: '/demos/root-of-trust/',
      },
      {
        title: 'Keep an identity safe across devices',
        line: 'Revoke a lost device, rebuild an identity from shares, and sign without the full key ever existing in one place.',
        href: '/demos/identity/',
      },
      {
        title: 'Check an identity’s history',
        line: 'A did:webvh name carries its signed history. Swap in another key and it is refused.',
        href: '/demos/identity-history/',
      },
      {
        title: 'Reach an agent by its name',
        line: 'An agent signs where it is. A fake address, an old one and a damaged envelope are refused.',
        href: '/demos/reach-by-did/',
      },
    ],
  },
  {
    label: 'Part 2',
    title: 'When agents act on their own',
    steps: [
      {
        title: 'Stop an agent the moment its authority changes',
        line: 'Suspend an agent, and a guard that requires a live pass and has the new authority counter refuses old passes for sensitive and critical actions.',
        href: '/demos/authority-freshness/',
      },
      {
        title: 'Run one agent as many copies',
        line: 'Give each copy an identity of its own, watch a copy refused when it reaches too far, and cut one off while the others keep working.',
        href: '/demos/replicas/',
      },
      {
        title: 'Approve the job once for a family of agents',
        line: 'You check one job card, drafted from your prompt. Your agent and its helpers share one limit of 20 customers, other work carries on, and a deploy waits for your yes.',
        href: '/demos/job-card/',
      },
      {
        title: 'One prompt, 20 helpers, one limit',
        line: 'Twenty helpers try 100 lookups at a limit of 20. One that keeps trying is paused alone, a second pauses the whole job until your signed go-on, and one stop reaches every agent.',
        href: '/demos/swarm/',
      },
      {
        title: 'Check the tools before you hand them out',
        line: 'Private data, text from strangers and a way out should not sit in one agent.',
        href: '/demos/trifecta/',
      },
      {
        title: 'Keep a web page from giving orders',
        line: 'The page says to email someone else. The tool governor keeps the address yours.',
        href: '/demos/tool-governor/',
      },
      {
        title: 'Hold a payment to the budget',
        line: 'Check AP2 and x402 style payment requests before any money moves.',
        href: '/demos/payment-checks/',
      },
      {
        title: 'Catch a copied key',
        line: 'Two copies of an agent check in, and their messages prove there are two.',
        href: '/demos/copied-key/',
      },
      {
        title: 'Make every action say why',
        line: 'The agent states its reason before it acts, and can’t change it afterwards.',
        href: '/demos/reasoned-action/',
      },
      {
        title: 'Make irreversible actions wait for a veto',
        line: 'A risky action waits for a short window, and you can stop it.',
        href: '/demos/deliberation/',
      },
      {
        title: 'Keep a rule binding two hops down',
        line: 'A limit set at the top still holds for an agent two steps down the chain.',
        href: '/demos/envelope/',
      },
      {
        title: 'Recheck intent at the moment of action',
        line: 'An agent can’t seal its intent early and use that seal much later.',
        href: '/demos/intent-recheck/',
      },
    ],
  },
  {
    label: 'Part 3',
    title: 'Proving what happened',
    steps: [
      {
        title: 'A log nobody can rewrite',
        line: 'Every action goes on a log that can’t be hidden or edited later.',
        href: '/demos/transparency-log/',
      },
      {
        title: 'Say it first, prove it later',
        line: 'Seal a forecast before the result is known, and settle it afterwards.',
        href: '/demos/outcome-evidence/',
      },
      {
        title: 'Earn a score from receipts',
        line: 'The score comes from receipts others signed. Forged and repeated ones do not count.',
        href: '/demos/reputation/',
      },
      {
        title: 'Sign a picture',
        line: 'Sign it, paint one dot, and watch the check fail.',
        href: '/demos/signed-media/',
      },
      {
        title: 'Prove where an output came from',
        line: 'Show that an output came from this model, on this input.',
        href: '/demos/provenance/',
      },
      {
        title: 'Mark AI-made content',
        line: 'Sign a disclosure that a piece of text was made by AI, and watch it fail when one character changes.',
        href: '/demos/transparency/',
      },
      {
        title: 'Sign for the quantum age',
        line: 'Sign one payment three ways, change one byte, strip a proof, and watch the check say no.',
        href: '/demos/post-quantum/',
      },
    ],
  },
  {
    label: 'Part 4',
    title: 'Robots',
    steps: [
      {
        title: 'Robots that check before they act',
        line: 'A door that checks a robot’s grant offline, a worn robot that slows itself down, consent from bystanders, and more.',
        href: '/demos/robotics/',
      },
      {
        title: 'Tie a robot to its body',
        line: 'Copy a robot’s identity to another chip and it is refused.',
        href: '/demos/robot-identity/',
      },
      {
        title: 'Two robots shake hands',
        line: 'Three signed messages, and only the tasks both offered.',
        href: '/demos/robot-handshake/',
      },
      {
        title: 'Stop a robot, if you may',
        line: 'The robot obeys a stop order only from someone on its list.',
        href: '/demos/stop-order/',
      },
      {
        title: 'Check where a robot says it is',
        line: 'Neighbours’ signed measurements confirm a position or refuse it.',
        href: '/demos/position-check/',
      },
      {
        title: 'A robot’s safety black box',
        line: 'Record a robot’s safety events, seal them, and watch a tampered record get refused.',
        href: '/demos/halos/',
      },
    ],
  },
];

/** Every step in order, numbered from 1. */
export const STEPS: (Step & { n: number })[] = PATH.flatMap((p) => p.steps).map((s, i) => ({ ...s, n: i + 1 }));

/** The full link for a step, so in-page anchors work from other pages. */
export function stepHref(step: Step): string {
  return step.href.startsWith('#') ? `/demos/${step.href}` : step.href;
}
