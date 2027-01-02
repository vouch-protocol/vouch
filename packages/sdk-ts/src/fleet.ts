/**
 * Cross-device identity by per-device keys and delegation (the OSS path).
 *
 * The private key never travels. Each device mints its OWN key locally, and the
 * user's root identity delegates scoped, time-bound, revocable authority to that
 * device's DID. A device signs its actions with its own key, chained under the
 * root grant. Losing a device means revoking one delegation, not rotating the
 * whole identity, and no key is ever copied between devices.
 *
 * Mirrors the Python vouch.fleet module. Built on the existing Signer/Verifier;
 * the credential wire format is unchanged.
 */

import { capabilityView, inherit, nonExpansion } from './attenuation';
import { ed25519KeyFromDidKey } from './did-resolve';
import type { ReplayStore } from './replay';
import { resolveNowNs, tryParseProtocolTimeNs } from './timefmt';

import { delegateeMembers, noteNamedKeys, presentedChainProblem, type DelegateeKeys, type NamedKeys } from './grant-chain';
import { codeFor, grantCodeFor, type RefusalCode } from './help';
import { TrustedRootError } from './trusted-roots';
import { Signer } from './signer';
import type { CredentialPassport, VerifyOutcome } from './types';
import type { VouchCredential } from './vc';
import {
  MISSING_MLDSA_KEY,
  REASON_EXPIRED,
  chooseReplayStore,
  hasEnded,
  rememberOnce,
  resolveRoots,
  rootMapEntries,
  statusRefusal,
  verifyOnClock,
  type PublicKeyInput,
  type TrustedRoot,
  type VerifyOptions,
} from './verifier';
import { refuseRenamed, TRUSTED_ROOT_RENAMED } from './renamed';
import { requiresPostQuantum } from './pq-defaults';
import { pinnedMldsaKeys, type MldsaKeyMap } from './mldsa-pins';

type RootLike = Signer | { signer: Signer };

function rootSigner(root: RootLike): Signer {
  if (root instanceof Signer) return root;
  if (root && typeof (root as { signer?: unknown }).signer === 'object') {
    return (root as { signer: Signer }).signer;
  }
  throw new TypeError('enrollDevice requires a Signer or an AgentIdentity as the root');
}

export interface EnrollDeviceOptions {
  /**
   * The device's DID. Give the line `vouch whoami --keys` prints on the device
   * instead (`agentLine`), and the grant names its post-quantum key too.
   */
  deviceDid: string;
  action: string;
  target: string;
  resource: string;
  validSeconds?: number;
  reputationScore?: number;
}

/**
 * Issue a delegation grant from the root identity to a device's DID. Hand the
 * grant to the device; it signs actions with `parentCredential` set to it. A
 * device that passes on part of its scope signs a sub-grant with
 * `parentCredential` set to the grant and hands on `grantChain(grant, sub)`.
 */
export async function enrollDevice(
  root: RootLike,
  opts: EnrollDeviceOptions
): Promise<VouchCredential> {
  const signer = rootSigner(root);
  return signer.sign({
    intent: {
      action: opts.action,
      target: opts.target,
      resource: opts.resource,
      ...delegateeMembers(opts.deviceDid),
    },
    validSeconds: opts.validSeconds ?? 86400,
    reputationScore: opts.reputationScore,
  });
}

export interface FleetResult {
  ok: boolean;
  leaf?: CredentialPassport;
  rootDid?: string;
  reason?: string;
  /**
   * One fixed word for the refusal, the same in every language (see `REFUSAL_CODES`). It can say more than `reason`
   * does, so it is for your own code and your log. Left out when `ok`, or when the refusal has no code.
   */
  code?: RefusalCode;
}

/**
 * A refusal. Its code is the one given by the check that refused, else the one its reason has in the table. Each
 * check gives its code here, so a long value inside the reason never hides it.
 */
function refused(reason: string, more: { leaf?: CredentialPassport; code?: RefusalCode } = {}): FleetResult {
  const out: FleetResult = { ok: false, ...(more.leaf && { leaf: more.leaf }), reason };
  const code = more.code ?? codeFor(reason);
  if (code !== undefined) out.code = code;
  return out;
}

/**
 * The refusal for a trusted root named by DID alone that is not an Ed25519
 * did:key whose key reads back. The same text in every Vouch Protocol SDK.
 */
export const TRUSTED_ROOT_NEEDS_KEY =
  'a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold';

/**
 * The roots named by DID alone (one DID, or a list, a Set too), as a map from each DID to
 * the key read from it. Null when one is not an Ed25519 did:key whose key
 * reads back, or is text that is not a DID at all.
 *
 * @throws TypeError an entry of the list is not text.
 */
function rootsByDid(dids: string | Iterable<unknown>): Record<string, PublicKeyInput> | null {
  let named: string[];
  try {
    named = resolveRoots(dids as TrustedRoot)[1] ?? [];
  } catch (error) {
    if (error instanceof TrustedRootError) return null;
    throw error;
  }
  const roots: Record<string, PublicKeyInput> = {};
  for (const did of named) {
    try {
      roots[did] = ed25519KeyFromDidKey(did);
    } catch {
      return null;
    }
  }
  return roots;
}

export interface VerifyDelegatedChainOptions {
  /**
   * Who may issue the first credential of the chain. A `{did: key}` map names
   * them with their keys, and its keys are also used for later issuers. One
   * did:key DID or a list of them names them alone, because a did:key carries
   * its own key. Any other DID given without its key (a bare domain means its
   * did:web), a did:key whose key does not read back, or text that is not a
   * DID at all, is refused with {@link TRUSTED_ROOT_NEEDS_KEY}: give its key
   * in the map. Left out, or an empty list or map: nobody, so nothing passes.
   * The same name in every Vouch Protocol SDK.
   */
  trustedRoot?: TrustedRoot;
  allowDidResolution?: boolean;
  revoked?: Iterable<string> | ((id: string) => boolean);
  requireAction?: string;
  requireTarget?: string;
  requireResource?: string;
  clockSkewSeconds?: number;
  /**
   * Replay store for the leaf action (default: the store `verify()` shares;
   * `false` turns it off). The grants above the leaf are authorities, not
   * presentations, so they are never marked as used.
   */
  replayStore?: ReplayStore | false;
  /**
   * Every credential must carry its post-quantum proof (default true).
   * `false` takes credentials signed with the Ed25519 proof alone. A known
   * ML-DSA key still asks for its proof.
   */
  requirePostQuantum?: boolean;
  /**
   * The ML-DSA public keys you pinned, by DID (raw bytes or a "u" Multikey).
   * A did:key names only its Ed25519 key, so the ML-DSA proof of each
   * credential in the chain is checked with its issuer's key from here. A
   * pinned key always asks for its proof, even with
   * `requirePostQuantum: false`.
   */
  mldsaKeys?: MldsaKeyMap;
}

/**
 * Verify a delegation chain from a trusted root down to a leaf action. The
 * `credentials` are ordered root-first: [rootGrant, ...grants, leafAction].
 *
 * Before any credential is verified or any key is looked up, the credentials
 * are read into a list (any iterable works, a one-pass iterator included) and
 * checked from their fields alone:
 *
 * - every credential is a JSON object, else `"credential {i} is not a JSON object"`;
 * - every credential is bound to the credential before it
 *   (`presentedChainProblem`), first failure wins: credential 0 carries no
 *   `parentGrantDigest` and no non-empty `delegationChain`; a later credential
 *   with a digest carries the digest of the credential before it; a later
 *   credential with a non-empty `delegationChain` (an older nested sub-grant,
 *   or an action that embeds its chain) ends it with a link whose grant is
 *   JCS-equal to the credential before it. The refusal is
 *   `"credential {i}: delegation_parent_mismatch"`, or
 *   `"credential {i}: malformed_delegation"` for a digest that is not a
 *   string, a `delegationChain` that is not a list, a digest together with a
 *   non-empty `delegationChain`, or a credential with no JCS form.
 *
 * A credential with neither binding is read as before.
 *
 * Each credential's issuer is read as the `issuer` string, the first entry of
 * an issuer list, or an issuer object's string `id`; anything else is
 * `"credential {i} has no issuer"`. A credential with a proof set whose issuer
 * is in the `trustedRoot` map (so its key is pinned) and has no ML-DSA key to
 * check the post-quantum proof with is `"credential {i} needs an ML-DSA key"`.
 *
 * Each credential's proofs are checked as `verify` checks them: the Ed25519
 * proof always, and the ML-DSA and SLH-DSA proofs too when the credential
 * carries them. Post-quantum by default: a credential with the Ed25519 proof
 * alone is refused unless `requirePostQuantum: false`. Each ML-DSA proof is
 * checked with the key pinned for its issuer in `mldsaKeys`. A grant may name
 * its delegatee's key (`delegateeKeys`), and then the root's is the only one to
 * pin: `leaf.keyNamedBy` says whose grant named the leaf's key.
 *
 * @throws TypeError `trustedRoot` is not text, a list of text or a map (a
 *   number, true or false, or a list with an entry that is not text).
 */
export async function verifyDelegatedChain(
  presented: Iterable<VouchCredential | Record<string, unknown>>,
  opts: VerifyDelegatedChainOptions = {}
): Promise<FleetResult> {
  // Checked first, before any credential is read.
  // One DID or a list: a did:key carries its own key, which is read from it
  // and pinned, as in a map. Any other DID named this way is refused: a fleet
  // root is always a key the caller holds. A Map is a map and a Set is a list,
  // as in Python, and a value that is neither (a number, true or false) is a
  // TypeError.
  refuseRenamed(opts, TRUSTED_ROOT_RENAMED);
  const requirePostQuantum = requiresPostQuantum(opts.requirePostQuantum);
  const mldsaKeys = pinnedMldsaKeys(opts.mldsaKeys);
  const mldsaKeyResolver =
    mldsaKeys === undefined
      ? undefined
      : (did: string) => (Object.prototype.hasOwnProperty.call(mldsaKeys, did) ? mldsaKeys[did] : null);
  let rootKeys: Record<string, PublicKeyInput>;
  const named: unknown = opts.trustedRoot;
  const pairs = named !== undefined && named !== null ? rootMapEntries(named) : undefined;
  if (pairs === null) {
    const byDid = rootsByDid(named as string | Iterable<unknown>);
    if (byDid === null) return refused(TRUSTED_ROOT_NEEDS_KEY);
    rootKeys = byDid;
  } else if (named instanceof Map) {
    rootKeys = Object.fromEntries(pairs ?? []);
  } else {
    rootKeys = (named as Record<string, PublicKeyInput> | null | undefined) ?? {};
  }
  // Read once: a generator or other one-pass iterable is walked several
  // times below.
  const read: unknown[] = presented === null || presented === undefined ? [] : Array.from(presented);
  if (read.length === 0) {
    return refused('empty chain', { code: 'malformed_delegation' });
  }
  for (let index = 0; index < read.length; index++) {
    const cred = read[index];
    if (cred === null || typeof cred !== 'object' || Array.isArray(cred)) {
      return refused(`credential ${index} is not a JSON object`, { code: 'malformed_delegation' });
    }
  }
  const credentials = read as Array<VouchCredential | Record<string, unknown>>;
  // Every credential is bound to the one above it: checked from the
  // credentials alone, before any key is looked up.
  const unbound = presentedChainProblem(credentials);
  if (unbound !== null) {
    const [index, code] = unbound;
    return refused(`credential ${index}: ${code}`);
  }
  const isRevoked = revocationOracle(opts.revoked);
  const skew = opts.clockSkewSeconds ?? 30;
  // The leaf is marked as used only after every chain check passes, so a
  // refused chain does not use up a genuine action.
  const store = chooseReplayStore(opts.replayStore);

  const passports: CredentialPassport[] = [];
  // For each credential, the last moment each status list its check used
  // still counts: judged again before the mark and after the store answers.
  const listEnds: Array<Map<string, bigint>> = [];
  // The post-quantum keys each verified grant names for the next signer. A key
  // the caller gives for that signer stands first.
  let namedKeys: Record<string, NamedKeys> = {};
  const givenKeys = (did: string): DelegateeKeys => {
    const mldsa = mldsaKeyResolver?.(did);
    return typeof mldsa === 'string' ? { mldsa } : {};
  };
  for (let index = 0; index < credentials.length; index++) {
    const cred = credentials[index];
    const issuer = issuerOf(cred);
    if (!issuer) return refused(`credential ${index} has no issuer`, { code: 'malformed_delegation' });

    const key = rootKey(rootKeys, issuer);
    if (index === 0 && key === undefined) {
      return refused(`root issuer ${issuer} is not in trustedRoot`, { code: 'untrusted_principal' });
    }
    if (index > 0) {
      // The grant above, already verified, must name this issuer as its
      // delegatee before anything is resolved or fetched for it.
      const problem = linkProblem(index - 1, passports[index - 1], issuer, isRevoked);
      if (problem !== null) return problem;
    }

    // Every credential above the leaf is a grant: checked in the grant role,
    // where intent.target may be left out, and refused with a grant's code.
    const isGrant = index + 1 < credentials.length;
    const ends = new Map<string, bigint>();
    const options: VerifyOptions = {
      // Grants embedded in a credential's own chain resolve from the trusted
      // roots first (did:key issuers resolve offline), and a chain must start
      // at one of them.
      keyResolver: (did: string) => rootKey(rootKeys, did),
      // A presented link carries no chain of its own: the fleet walk below
      // binds it to its parent. Only an embedded chain is checked against
      // the trusted roots here.
      trustedRoot: embedsChain(cred) ? rootKeys : undefined,
      allowDidResolution: opts.allowDidResolution,
      replayStore: false,
      // The fleet walk itself binds each issuer: the first to a trusted root,
      // every later one to the delegatee the credential before it names.
      requirePinnedDidKey: false,
      asGrant: isGrant,
      requirePostQuantum,
      mldsaKeyResolver: (did: string) => givenKeys(did).mldsa ?? rootKey(namedKeys, did)?.mldsa ?? null,
      slhdsa128KeyResolver: (did: string) => rootKey(namedKeys, did)?.slhdsa128 ?? null,
    };
    const result: VerifyOutcome = await verifyOnClock(cred, key, skew, options, [], undefined, ends);
    if (!result.valid || !result.passport) {
      const code = isGrant ? grantCodeFor(result.reason) : codeFor(result.reason);
      // The key was pinned from trustedRoot, so nothing can supply the
      // post-quantum half of a proof set.
      if (result.reason === MISSING_MLDSA_KEY) {
        return refused(`credential ${index} needs an ML-DSA key`, { code });
      }
      return refused(`credential ${index} failed verification`, { code });
    }

    if (isRevoked(result.passport.issuer)) {
      return refused(`credential ${index} issuer ${result.passport.issuer} is revoked`, { code: 'delegation_revoked' });
    }
    if (result.passport.credentialId && isRevoked(result.passport.credentialId)) {
      return refused(`credential ${index} (${result.passport.credentialId}) is revoked`, {
        code: 'delegation_revoked',
      });
    }
    passports.push(result.passport);
    listEnds.push(ends);
    if (isGrant) {
      const to = String((result.passport.intent as Record<string, unknown> | undefined)?.delegatee);
      const noted = noteNamedKeys(namedKeys, cred as Record<string, unknown>, {
        requirePostQuantum,
        given: { [result.passport.issuer]: givenKeys(result.passport.issuer), [to]: givenKeys(to) },
        // An agent the caller gives a root key for, further down than the
        // root's own grant, needs its post-quantum key given too.
        byName: index > 0 && requirePostQuantum && rootKey(rootKeys, to) !== undefined,
      });
      if (typeof noted === 'string') {
        return refused(`credential ${index}: ${noted}`, { code: grantCodeFor(noted) });
      }
      namedKeys = noted;
    }
  }

  // Each child is compared against its parent's effective capability
  // (dimensions a grant omits are inherited).
  let effective = capabilityView(passports[0].rawCredential as unknown as Record<string, unknown>, false);
  for (let i = 0; i < passports.length - 1; i++) {
    const parent = passports[i];
    const child = passports[i + 1];

    const problem = linkProblem(i, parent, child.issuer, isRevoked);
    if (problem !== null) return problem;

    // No step may be broader than the one before it on action, target,
    // resource, rate, or policy (the same rule as embedded chains).
    const childView = capabilityView(child.rawCredential as unknown as Record<string, unknown>, false);
    const dimension = nonExpansion(effective, childView);
    effective = inherit(effective, childView);
    if (dimension !== null) {
      const granted = (parent.intent as Record<string, unknown>)?.[dimension];
      const asked = (child.intent as Record<string, unknown>)?.[dimension];
      return refused(
        `link ${i}: ${dimension} ${JSON.stringify(asked)} is not within the granted ${JSON.stringify(granted)}`,
        { code: 'scope_exceeds_parent' }
      );
    }

    if (!windowWithin(child, parent)) {
      return refused(`link ${i}: child validity is outside the grant window`, { code: 'scope_exceeds_parent' });
    }
  }

  const leaf = passports[passports.length - 1];
  const checks: Array<[string, string | undefined, unknown]> = [
    ['action', opts.requireAction, leaf.action],
    ['target', opts.requireTarget, leaf.target],
    ['resource', opts.requireResource, leaf.resource],
  ];
  for (const [field, expected, actual] of checks) {
    if (expected !== undefined && actual !== expected) {
      return refused(`leaf intent.${field} != ${expected}`, { leaf });
    }
  }

  // Replay: only the leaf, only after every chain check passed. A leaf, or a
  // grant above it, that ended meanwhile is refused, before the mark and after
  // the store answers, and so is a chain with a status list that stopped
  // counting meanwhile (what checking it now would say).
  const ended = (): string | null => {
    const nowNs = resolveNowNs();
    const raw = passports.map((p) => p.rawCredential as unknown as Record<string, unknown>);
    if (raw.some((credential) => hasEnded(credential, nowNs, skew))) return REASON_EXPIRED;
    const index = raw.findIndex((credential, i) => statusRefusal(credential, listEnds[i], nowNs) !== null);
    return index < 0 ? null : `credential ${index} failed verification`;
  };
  const marked =
    ended() ??
    (await rememberOnce(store, leaf.rawCredential as unknown as Record<string, unknown>, leaf.issuer, skew)) ??
    ended();
  if (marked !== null) return refused(marked, { leaf });

  const byGrant = rootKey(namedKeys, leaf.issuer);
  const twoProofs = Array.isArray((leaf.rawCredential as unknown as Record<string, unknown>).proof);
  if (byGrant !== undefined && twoProofs && givenKeys(leaf.issuer).mldsa === undefined) {
    // As a guard's passport says it: who named the key, when the caller has it
    // from a grant alone.
    leaf.keyNamedBy = byGrant.by;
  }

  return { ok: true, leaf, rootDid: passports[0].issuer };
}

/**
 * The refusal when the verified grant `parent` (link `i`) does not hand
 * authority to `childIssuer`, or null when it does.
 */
function linkProblem(
  i: number,
  parent: CredentialPassport,
  childIssuer: string,
  isRevoked: (id: string) => boolean
): FleetResult | null {
  const delegatee = (parent.intent as Record<string, unknown>)?.delegatee as string | undefined;
  if (!delegatee) {
    return refused(`link ${i} (grant by ${parent.issuer}) names no delegatee`, { code: 'malformed_delegation' });
  }
  if (isRevoked(delegatee)) return refused(`link ${i}: delegatee ${delegatee} is revoked`, { code: 'delegation_revoked' });
  if (childIssuer !== delegatee) {
    return refused(`link ${i}: child issuer ${childIssuer} is not the delegatee ${delegatee}`, {
      code: 'subject_issuer_mismatch',
    });
  }
  return null;
}

/**
 * A small in-memory record of a root's enrolled and revoked devices. Pass
 * `isRevoked` straight to verifyDelegatedChain, or back it with your own store.
 */
export class DeviceRegistry {
  private enrolled = new Map<string, VouchCredential | undefined>();
  private revokedSet = new Set<string>();

  enroll(deviceDid: string, grant?: VouchCredential): void {
    this.enrolled.set(deviceDid, grant);
    this.revokedSet.delete(deviceDid);
  }

  revoke(deviceDid: string): void {
    this.revokedSet.add(deviceDid);
  }

  isRevoked = (identifier: string): boolean => this.revokedSet.has(identifier);

  activeDevices(): string[] {
    return [...this.enrolled.keys()].filter((d) => !this.revokedSet.has(d));
  }
}

function revocationOracle(
  revoked: Iterable<string> | ((id: string) => boolean) | undefined
): (id: string) => boolean {
  if (revoked === undefined) return () => false;
  if (typeof revoked === 'function') return revoked;
  const set = new Set(revoked);
  return (id) => set.has(id);
}

/**
 * The issuer the fleet reads, the same in every language: the `issuer`
 * string, the first entry of an issuer list, or the `id` of an issuer object.
 * Anything else (a number, an empty string, an object without a string `id`,
 * a list whose first entry is not a string) is no issuer.
 */
function issuerOf(cred: VouchCredential | Record<string, unknown>): string | null {
  let issuer: unknown = (cred as Record<string, unknown>).issuer;
  if (Array.isArray(issuer)) {
    issuer = issuer.length > 0 ? issuer[0] : null;
  } else if (issuer !== null && typeof issuer === 'object') {
    issuer = (issuer as Record<string, unknown>).id;
  }
  return typeof issuer === 'string' && issuer.length > 0 ? issuer : null;
}

/** The trusted root's key for `did`: an own entry of the map only, never an inherited property. */
/** True when the credential carries a delegation chain of its own. */
function embedsChain(cred: unknown): boolean {
  const subject = (cred as Record<string, unknown> | null)?.credentialSubject as Record<string, unknown> | undefined;
  const chain = subject && typeof subject === 'object' ? subject.delegationChain : undefined;
  return Array.isArray(chain) && chain.length > 0;
}

function rootKey<V>(rootKeys: Record<string, V>, did: string): V | undefined {
  return Object.prototype.hasOwnProperty.call(rootKeys, did) ? rootKeys[did] : undefined;
}


function windowWithin(child: CredentialPassport, parent: CredentialPassport): boolean {
  const t = [child.validFrom, child.validUntil, parent.validFrom, parent.validUntil].map(tryParseProtocolTimeNs);
  if (t.some((n) => n === null)) return false;
  const [cFrom, cUntil, pFrom, pUntil] = t as bigint[];
  return cFrom >= pFrom && cUntil <= pUntil;
}
