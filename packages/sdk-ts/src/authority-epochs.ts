/**
 * A reference epoch source, kept in memory (vouch/status/authority.py
 * `AuthorityEpochs` is the reference).
 *
 * It keeps the highest epoch verified for each DID, from the AuthorityStates
 * its trusted authorities publish. Give a guard its `authoritySource`
 * (`new Guard(policy, { authoritySource: epochs.authoritySource })`): the
 * guard's tiers then compare a live pass's epoch with the highest one
 * here, and, because that source also answers `epoch(did)`, its grant-epoch
 * check compares each grant's `intent.delegateeEpoch` with it (strict
 * equality). To end a delegate's grants, the authority signs the delegate's
 * next state and publishes it to every guard before it issues any grant under
 * the new epoch. What an authority on the guard's revoked list published does
 * not count there, also inside a source of your own that asks these epochs and
 * adds to the answer.
 */

import { authorityStateDigest, trustedJson, verifyAuthorityStateBound, type TrustedAuthorities } from './authority-state';
import type { AuthorityFacts, AuthoritySource } from './guard/engine';
import { epochsLeftOut, type EpochSource } from './guard/epochs';
import { requiresPostQuantum } from './pq-defaults';

/**
 * In-memory reference authority epoch store for `Guard` grant-epoch and
 * live-pass checks.
 *
 * @example
 * ```ts
 * import { AgentIdentity, AuthorityEpochs, Guard, policyFromObject } from '@vouch-protocol-official/sdk';
 *
 * const authority = await AgentIdentity.create(undefined, { persist: false });
 * const keys = { ed25519: await authority.signer.getPublicKeyMultikey(), mldsa: authority.signer.publicKeyMLDSA() };
 * const epochs = new AuthorityEpochs({ [authority.did]: keys });
 * const guard = new Guard(
 *   policyFromObject({
 *     version: 1,
 *     target: 'ledger',
 *     trust: { issuers: [authority.did] },
 *     rules: [{ did: authority.did, allow: [{ action: 'pay', resource: '**' }] }],
 *   }),
 *   { authoritySource: epochs.authoritySource },
 * );
 * console.log(typeof guard.check, epochs.epoch(authority.did)); // function undefined
 * ```
 */
export class AuthorityEpochs implements EpochSource {
  private readonly trusted: TrustedAuthorities;
  /** Subject DID, then authority DID: the highest epoch it said. */
  private readonly highest = new Map<string, Map<string, number>>();
  private readonly states = new Map<string, unknown>();
  private readonly now: () => Date;
  private readonly requirePostQuantum: boolean;
  /** The guard's authority source: it also answers `epoch(did)`, so grant epochs are checked. */
  readonly authoritySource: AuthoritySource & EpochSource;

  /**
   * @param trustedAuthorities `{authority DID: {ed25519, mldsa}}`: the
   *   authorities whose states count, with both their keys. A key alone, or a
   *   list of did:key DIDs, names the Ed25519 key only, for authorities
   *   that sign with one.
   * @param options `requirePostQuantum: false` takes states with one
   *   signature, from an authority on 5.0.0 or older (new in 5.1.0 of Vouch
   *   Protocol).
   * @throws AuthorityStateError the map is empty or holds an unusable key.
   */
  constructor(trustedAuthorities: TrustedAuthorities, options: { now?: () => Date; requirePostQuantum?: boolean } = {}) {
    trustedJson(trustedAuthorities); // refuses an empty or unusable map
    this.trusted = trustedAuthorities;
    this.now = options.now ?? (() => new Date());
    this.requirePostQuantum = requiresPostQuantum(options.requirePostQuantum);
    this.authoritySource = Object.assign(
      (issuer: string, livePass: unknown): AuthorityFacts => this.facts(livePass, this.epoch(issuer)),
      { epoch: (did: string) => this.epoch(did) },
    );
  }

  /**
   * Verify `state` under a trusted authority and keep it. Returns its
   * subject's highest epoch, which never goes down. (Nothing only while a
   * guard asks, when no authority that counts there said one.)
   * @throws Error the state does not verify under a trusted authority.
   */
  publish(state: unknown): number {
    const nowIso = this.now().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const { requirePostQuantum } = this;
    const passport = verifyAuthorityStateBound(state as never, { trustedAuthorities: this.trusted, requirePostQuantum }, nowIso);
    if (!passport) throw new Error('the authority state does not verify under a trusted authority');
    this.states.set(authorityStateDigest(state as never), state);
    const said = this.highest.get(passport.subjectDid) ?? new Map<string, number>();
    said.set(passport.issuerDid, Math.max(said.get(passport.issuerDid) ?? 0, passport.authorityEpoch));
    this.highest.set(passport.subjectDid, said);
    return this.thatCounts(passport.subjectDid) as number;
  }

  /** The highest epoch verified for `did`, or undefined when none was. */
  epoch(did: string): number | undefined {
    return this.thatCounts(did);
  }

  private thatCounts(did: string): number | undefined {
    const leftOut = epochsLeftOut().getStore();
    const counts = [...(this.highest.get(did) ?? [])].filter(([by]) => !leftOut?.(by)).map(([, said]) => said);
    return counts.length ? Math.max(...counts) : undefined;
  }

  private facts(livePass: unknown, lastSeenEpoch: number | undefined): AuthorityFacts {
    const subject =
      livePass !== null && typeof livePass === 'object' ? (livePass as Record<string, unknown>).credentialSubject : undefined;
    const digest =
      subject !== null && typeof subject === 'object' ? (subject as Record<string, unknown>).authorityStateDigest : undefined;
    return {
      lastSeenEpoch: lastSeenEpoch ?? null,
      state: typeof digest === 'string' ? this.states.get(digest) : undefined,
      trustedAuthorities: JSON.parse(trustedJson(this.trusted)),
      requirePostQuantum: this.requirePostQuantum,
    };
  }
}
