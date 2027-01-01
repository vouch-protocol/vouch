/**
 * Vouch <-> Amnesia bridge (TypeScript SDK).
 *
 * Optional: when an Amnesia EgressDecision is available, wrap it in a W3C
 * Verifiable Credential 2.0 with a Data Integrity proof, producing a
 * verifiable, replayable audit artifact in the Vouch ecosystem.
 *
 * This is the "pro mode" cryptographic attestation referenced in
 * PAD-050 section 5.3.
 *
 * Usage:
 *
 *  import { AgentIdentity } from '@vouch-protocol-official/sdk';
 *  import { attestDecision } from '@vouch-protocol-official/sdk/integrations/amnesia';
 *
 *  const { signer } = await AgentIdentity.create('agent.example.com');
 *  const vc = await attestDecision(decision, signer);
 *  // vc is a VC ready to POST, store, or pass to a verifier.
 */

import { signRecord } from '../record-proofs.js';
import type { Signer } from '../signer.js';

/**
 * Shape of the Amnesia EgressDecision (matches amnesia/src/shared/policy.ts).
 * Imported as a structural type so this module has no hard dependency on
 * the @vouch-protocol/amnesia package.
 */
export interface AmnesiaEgressDecision {
  workspace: string;
  decided_at: string;
  diff_hash: string;
  policy_hash: string;
  rule_decisions: Array<{
    rule_id: string;
    rule_body: string;
    severity: 'advisory' | 'block' | 'attest';
    matched: boolean;
    matched_patterns: string[];
    matched_lines: Array<{ file: string; line: number; content: string }>;
  }>;
  overall: 'allow' | 'block' | 'attest';
  block_reason?: string;
}

export interface AttestOptions {
  /** Override `vc.issuer`. Defaults to the signer's DID. */
  issuer?: string;
  /**
   * Sign with both keys, Ed25519 and ML-DSA (default true, since 5.1.0 of
   * Vouch Protocol). `false` signs with the Ed25519 key alone.
   */
  postQuantum?: boolean;
  /**
   * Names the proofs instead of `postQuantum`: 'mldsa44-jcs-2024' for both,
   * or 'eddsa-jcs-2022' for the Ed25519 proof alone. Any other name, the
   * earlier composite identifier included, is refused.
   */
  cryptosuite?: 'eddsa-jcs-2022' | 'mldsa44-jcs-2024';
  /** Extra `@context` entries appended to the VC. */
  extraContexts?: string[];
  /**
   * How long the attestation stays valid, in whole seconds (`validUntil`).
   * Left out, no end is set: an audit record stays checkable. The start
   * (`validFrom`) is the signing time.
   */
  validSeconds?: number;
}

export interface AmnesiaEgressAttestation {
  credential: Record<string, unknown>;
  decisionOverall: 'allow' | 'block' | 'attest';
  matchedRuleCount: number;
}

const DEFAULT_CONTEXTS = [
  'https://www.w3.org/ns/credentials/v2',
  'https://vouch-protocol.com/contexts/amnesia/v1',
];

/** What `cryptosuite` or `postQuantum` ask for; undefined when neither is given. */
function bothProofs({ cryptosuite, postQuantum }: AttestOptions): boolean | undefined {
  if (cryptosuite === undefined) return postQuantum;
  if (cryptosuite === 'eddsa-jcs-2022') return false;
  if (cryptosuite !== 'mldsa44-jcs-2024') throw new Error(`unsupported cryptosuite: ${String(cryptosuite)}`);
  if (postQuantum === false) throw new Error('mldsa44-jcs-2024 signs with both proofs: leave out postQuantum: false');
  return true;
}

/**
 * Wrap an Amnesia EgressDecision in a signed VC 2.0.
 */
export async function attestDecision(
  decision: AmnesiaEgressDecision,
  signer: Signer,
  options: AttestOptions = {},
): Promise<AmnesiaEgressAttestation> {
  validateDecision(decision);

  const postQuantum = bothProofs(options);
  const validSeconds = options.validSeconds;
  if (
    validSeconds !== undefined &&
    (typeof validSeconds !== 'number' || !Number.isSafeInteger(validSeconds) || validSeconds <= 0)
  ) {
    throw new Error('validSeconds must be a whole number of seconds above zero');
  }
  const now = new Date(Math.floor(Date.now() / 1000) * 1000);
  const issuer = options.issuer ?? signer.getDid();
  const matched = decision.rule_decisions.filter((r) => r.matched);

  const contexts = [...DEFAULT_CONTEXTS];
  if (options.extraContexts) contexts.push(...options.extraContexts);

  const vc: Record<string, unknown> = {
    '@context': contexts,
    type: ['VerifiableCredential', 'AmnesiaEgressAttestation'],
    issuer,
    validFrom: isoSeconds(now),
    credentialSubject: {
      type: 'AmnesiaEgressAttestation',
      policyVersion: decision.policy_hash,
      diffHash: decision.diff_hash,
      evaluatedAt: decision.decided_at,
      decision: decision.overall,
      blockReason: decision.block_reason,
      ruleDecisions: decision.rule_decisions,
      matchedRuleCount: matched.length,
      evaluator: 'amnesia-cortex/0.1',
    },
  };
  if (validSeconds !== undefined) {
    vc.validUntil = isoSeconds(new Date(now.getTime() + validSeconds * 1000));
  }

  const credential = await signRecord(signer, vc, { postQuantum });

  return {
    credential,
    decisionOverall: decision.overall,
    matchedRuleCount: matched.length,
  };
}

/**
 * Read all decisions from a `.vouch/blocks.log` file (one JSON object per line)
 * and sign each one. Returns one attestation per parseable line.
 */
export async function attestDecisionsFromLog(
  logPath: string,
  signer: Signer,
  options: AttestOptions = {},
): Promise<AmnesiaEgressAttestation[]> {
  const { readFile } = await import('node:fs/promises');
  let raw = '';
  try {
    raw = await readFile(logPath, 'utf8');
  } catch {
    return [];
  }
  const out: AmnesiaEgressAttestation[] = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const entry = JSON.parse(trimmed) as {
        ts?: string;
        decision?: AmnesiaEgressDecision;
      };
      if (!entry.decision) continue;
      const att = await attestDecision(entry.decision, signer, options);
      out.push(att);
    } catch {
      // skip malformed lines silently
    }
  }
  return out;
}

function validateDecision(d: AmnesiaEgressDecision): void {
  const required: Array<keyof AmnesiaEgressDecision> = [
    'workspace',
    'decided_at',
    'diff_hash',
    'policy_hash',
    'overall',
  ];
  for (const key of required) {
    if (d[key] === undefined || d[key] === null) {
      throw new Error(`decision is missing required field: ${key}`);
    }
  }
  if (!['allow', 'block', 'attest'].includes(d.overall)) {
    throw new Error(
      `unexpected overall value: ${String(d.overall)}; expected allow|block|attest`,
    );
  }
}

function isoSeconds(moment: Date): string {
  return moment.toISOString().replace(/\.\d+/, '');
}
