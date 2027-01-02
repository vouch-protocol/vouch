/**
 * The TypeScript leg of the cross-language checks (tests/xlang).
 *
 * Reads a cases file written by tests/xlang/__init__.py, runs each case
 * through the TypeScript SDK (its public API, and the core-wasm call the SDK
 * makes), and writes one outcome per implementation:
 *
 *   vite-node tests/xlang/ts_runner.ts <cases.json> <outcomes.json>
 *
 * Run it from packages/sdk-ts, where vite-node and the SDK's dependencies are
 * installed. Nothing goes to the network: every DID document and status list
 * comes from the case.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';

import { core } from '../../packages/sdk-ts/src/core';
import { didWebToUrl } from '../../packages/sdk-ts/src/did-resolve';
import { MISSING_MLDSA_KEY, Verifier, type VerifyOptions } from '../../packages/sdk-ts/src/verifier';
import { evaluateTrust, verifyLivePass } from '../../packages/sdk-ts/src/live-pass';
import { nonExpansion, validateChainJson } from '../../packages/sdk-ts/src/attenuation';
import { canonicalizeToString } from '../../packages/sdk-ts/src/jcs';
import { Signer } from '../../packages/sdk-ts/src/signer';
import { verifyDualProof, verifyProofSet } from '../../packages/sdk-ts/src/data-integrity-hybrid';
import { verifyProof } from '../../packages/sdk-ts/src/data-integrity';
import { MemoryReplayStore, type ReplayStore } from '../../packages/sdk-ts/src/replay';

type Obj = Record<string, any>;
type Outcome = Obj;

function errorOutcome(e: unknown): Outcome {
  const message = e instanceof Error ? e.message : String(e);
  return { error: message };
}

function call(fn: () => unknown): Outcome {
  try {
    const out = fn();
    return typeof out === 'string' ? JSON.parse(out) : (out as Outcome);
  } catch (e) {
    return errorOutcome(e);
  }
}

// ---------------------------------------------------------------------------
// decision
// ---------------------------------------------------------------------------

function decisionCore(r: Obj): Outcome {
  try {
    const got = JSON.parse(core().verifyDecision(JSON.stringify(r)));
    return { valid: got.valid, reason: got.reason ?? null };
  } catch (e) {
    const m = (e as Error).message;
    return { error: m.includes('missing_mldsa_key') ? 'missing_mldsa_key' : 'invalid_request' };
  }
}

/** The cases the public API can express (same rule as tests/core-vectors.test.ts). */
function apiCase(r: Obj): boolean {
  if (r.trustedKeys !== undefined || r.requireTrustedIssuer !== undefined) return false;
  if (r.didLogs !== undefined || r.didLogsB64 !== undefined || r.logNow !== undefined) return false;
  if (typeof r.credential === 'string') return false;
  const docs = (r.documents ?? {}) as Obj;
  return Object.keys(docs).every((did) => did.startsWith('did:web:'));
}

/** A store that cannot answer (a replay store whose backend is down). */
class FailingStore implements ReplayStore {
  checkAndMark(): boolean {
    throw new Error('replay store unavailable');
  }
}

async function decisionApi(r: Obj, store: ReplayStore | false = false): Promise<Outcome> {
  const docs = (r.documents ?? {}) as Record<string, Obj>;
  const byUrl = new Map(Object.entries(docs).map(([did, doc]) => [didWebToUrl(did), [did, doc] as const]));
  const lists = (r.statusLists ?? {}) as Record<string, Obj>;
  const resolved = (r.resolvedKeys ?? {}) as Record<string, string | null>;
  const mlKeys = (r.mldsaKeys ?? {}) as Record<string, string>;
  const fetched: string[] = [];
  const options: VerifyOptions = {
    now: r.now as string,
    allowDidResolution: true,
    fetchDidDocument: async (url: string) => {
      const hit = byUrl.get(url);
      fetched.push(hit ? hit[0] : url);
      if (!hit) throw new Error('not in the case');
      return hit[1];
    },
    fetchDidLog: async () => {
      throw new Error('not in the case');
    },
    fetchStatusList: async (url: string) => {
      if (!(url in lists)) throw new Error('not in the case');
      return lists[url];
    },
    replayStore: store,
    // The cases are the core's decision; the did:key pin rule is the host's
    // and has its own tests.
    requirePinnedDidKey: false,
  };
  if (r.resolvedKeys !== undefined)
    options.keyResolver = (did: string) => {
      fetched.push(did);
      return resolved[did] ?? null;
    };
  if (r.mldsaKeys !== undefined) options.mldsaKeyResolver = (did: string) => mlKeys[did] ?? null;
  if (r.trustedRoot !== undefined) options.trustedRoot = r.trustedRoot as string[];
  if (r.mldsaPublicKey !== undefined) options.mldsaPublicKey = r.mldsaPublicKey as string;
  if (r.requirePostQuantum !== undefined) options.requirePostQuantum = r.requirePostQuantum as boolean;
  if (r.expectedResource !== undefined) options.expectedResource = r.expectedResource as string;
  if (r.checkStatus !== undefined) options.checkStatus = r.checkStatus as boolean;
  if (r.maxDepth !== undefined) options.maxDepth = r.maxDepth as number;
  if (r.maxReplayWindowSeconds !== undefined) options.maxReplayWindowSeconds = r.maxReplayWindowSeconds as number;
  const skew = (r.clockSkewSeconds as number | undefined) ?? 30;
  let result;
  try {
    result = await Verifier.verify(r.credential as Obj, r.publicKey as string | undefined, skew, options);
  } catch {
    return { error: 'invalid_request', fetched };
  }
  if (result.reason === MISSING_MLDSA_KEY) return { error: 'missing_mldsa_key', fetched };
  return { valid: result.valid, reason: result.reason ?? null, fetched };
}

// ---------------------------------------------------------------------------
// the other operations
// ---------------------------------------------------------------------------

function jwkFromSeed(seedHex: string): string {
  const seed = Buffer.from(seedHex, 'hex');
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
  return JSON.stringify(priv.export({ format: 'jwk' }));
}

function nonFinite(v: unknown): unknown {
  if (v === 'NaN') return NaN;
  if (v === 'Infinity') return Infinity;
  if (v === '-Infinity') return -Infinity;
  return v;
}

async function sign(input: Obj): Promise<Outcome> {
  let signer: Signer;
  try {
    signer = new Signer({ privateKey: jwkFromSeed(input.seed), did: input.did, defaultExpirySeconds: 300 });
  } catch (e) {
    return { refused: true, ...errorOutcome(e) };
  }
  const intent: Obj = { ...input.intent };
  if (input.nanField) intent[input.nanField] = NaN;
  // As in the core's issuance request: one Ed25519 proof unless postQuantum.
  // The signer holds no ML-DSA key, so postQuantum true is refused.
  const opts: Obj = { intent, credentialId: input.credentialId, postQuantum: input.postQuantum === true };
  if (input.validSeconds !== undefined) opts.validSeconds = input.validSeconds;
  if (input.validFrom !== undefined) {
    // A JavaScript Date is always an instant: a time with no zone cannot be passed.
    if (!/(Z|[+-]\d\d:\d\d)$/.test(input.validFrom)) return { unexpressible: true };
    opts.validFrom = new Date(input.validFrom);
  }
  try {
    const credential = await signer.sign(opts);
    return { refused: false, credential };
  } catch (e) {
    return { refused: true, ...errorOutcome(e) };
  }
}

async function replaySequence(input: Obj): Promise<Outcome> {
  const store: ReplayStore = input.storeFails ? new FailingStore() : new MemoryReplayStore();
  const out: Outcome[] = [];
  for (const r of input.requests as Obj[]) {
    const got = await decisionApi(r, store);
    delete got.fetched;
    out.push(got);
  }
  return { results: out };
}

// The public proof helpers on a composite proof: accepted if any accepts.
function anyAccepts(checks: Array<() => boolean>): boolean {
  let accepted = false;
  for (const check of checks) {
    try {
      accepted = check() || accepted;
    } catch {
      // an error is a refusal here
    }
  }
  return accepted;
}

function compositeProof(input: Obj): Outcome {
  const edRaw = Buffer.from(input.ed25519PublicB64, 'base64');
  const ml = Buffer.from(input.mldsaPublicB64, 'base64');
  const key = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), edRaw]),
    format: 'der',
    type: 'spki',
  });
  const single = () => structuredClone(input.credential);
  const set = () => structuredClone(input.credentialSet);
  return {
    ts_api: {
      accepted: anyAccepts([
        () => verifyProof(single(), key),
        () => verifyDualProof(set(), key, ml),
        () => verifyProofSet(set(), key, { mldsaPublicKey: ml }),
      ]),
    },
    ts_core: {
      accepted: anyAccepts([
        () => core().verifyDual(JSON.stringify(input.credentialSet), input.ed25519PublicB64, input.mldsaPublicB64),
        () => core().verifyProofSet(JSON.stringify(input.credentialSet), input.ed25519PublicB64, input.mldsaPublicB64, undefined),
      ]),
    },
  };
}

async function runCase(op: string, input: Obj): Promise<Record<string, Outcome>> {
  const c = core();
  switch (op) {
    case 'decision': {
      const out: Record<string, Outcome> = { ts_core: decisionCore(input) };
      if (apiCase(input)) out.ts_api = await decisionApi(input);
      return out;
    }
    case 'inputs_needed':
      return { ts_core: call(() => c.verifyInputsNeeded(JSON.stringify(input))) };
    case 'structure_only':
      return { ts_core: call(() => c.checkStructureOnly(JSON.stringify(input))) };
    case 'live_pass': {
      const out: Record<string, Outcome> = {
        ts_core: call(() => c.verifyLivePass(JSON.stringify(input))),
      };
      out.ts_api = call(() =>
        verifyLivePass(input.livePass, input.vitals, {
          threshold: input.threshold,
          subjectKey: input.subjectKey ?? undefined,
          now: input.now,
          clockSkewSeconds: input.clockSkewSeconds,
          requirePostQuantum: input.requirePostQuantum,
        }),
      );
      return out;
    }
    case 'evaluate_trust': {
      const threshold = nonFinite(input.threshold) as number;
      const out: Record<string, Outcome> = {
        ts_api: call(() => evaluateTrust(input.livePass, threshold, input.now)),
      };
      if (typeof input.threshold === 'number')
        out.ts_core = call(() => c.evaluateTrust(JSON.stringify(input)));
      return out;
    }
    case 'attenuation': {
      const out: Record<string, Outcome> = { ts_core: call(() => c.attenuationRules(JSON.stringify(input))) };
      if (input.fn === 'nonExpansion') out.ts_api = call(() => ({ ok: nonExpansion(input.parent, input.child) }));
      return out;
    }
    case 'validate_chain':
      return {
        ts_core: call(() => c.validateDelegationChain(input.text)),
        ts_api: call(() => validateChainJson(input.text)),
      };
    case 'grant_chain':
      return { ts_core: call(() => c.grantChainRules(JSON.stringify(input))) };
    case 'jcs': {
      const out: Record<string, Outcome> = {
        ts_core: call(() => ({ canonical: c.canonicalize(input.text) })),
      };
      if (!input.coreOnly) out.ts_api = call(() => ({ canonical: canonicalizeToString(JSON.parse(input.text)) }));
      return out;
    }
    case 'normalize_root':
      return { ts_core: call(() => c.normalizeTrustedRoot(JSON.stringify(input))) };
    case 'guard_session_refusal':
      return { ts_core: call(() => c.guardSessionRefusal(JSON.stringify(input))) };
    case 'guard_authority_refusal':
      return { ts_core: call(() => c.guardAuthorityRefusal(JSON.stringify(input))) };
    case 'live_pass_authority':
      return { ts_core: call(() => ({ authority: JSON.parse(c.livePassAuthority(JSON.stringify(input.livePass))) })) };
    case 'attached_authority_state':
      return {
        ts_core: call(() =>
          c.checkAttachedAuthorityState(
            input.state ?? null,
            JSON.stringify(input.trustedAuthorities),
            input.livePass == null ? null : JSON.stringify(input.livePass),
            input.caller ?? null,
            input.nowIso,
            input.clockSkewSeconds ?? 30,
            input.requirePostQuantum,
          ),
        ),
      };
    case 'json_no_duplicates':
      return {
        ts_core: call(() => {
          c.checkJsonNoDuplicates(input.text);
          return { ok: true };
        }),
      };
    case 'equivocation_proof':
      // The shared cases hold heartbeats with one signature.
      return {
        ts_core: call(() => c.verifyEquivocationProof(JSON.stringify(input.proof), input.publicKey, undefined, false)),
      };
    case 'sign':
      return { ts_api: await sign(input) };
    case 'replay_sequence':
      return { ts_api: await replaySequence(input) };
    case 'composite_proof':
      return compositeProof(input);
    default:
      return {};
  }
}

async function main(): Promise<void> {
  const [inPath, outPath] = process.argv.slice(2).filter((a) => a !== '--');
  const cases = JSON.parse(fs.readFileSync(inPath, 'utf-8')) as { cases: Array<{ id: string; op: string; input: Obj }> };
  const out: Record<string, Record<string, Outcome>> = {};
  for (const c of cases.cases) {
    try {
      out[c.id] = await runCase(c.op, c.input);
    } catch (e) {
      out[c.id] = { ts_runner: errorOutcome(e) };
    }
  }
  fs.writeFileSync(outPath, JSON.stringify(out));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
