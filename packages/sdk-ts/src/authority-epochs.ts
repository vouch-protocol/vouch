/**
 * A reference epoch source, kept in memory (vouch/status/authority.py
 * `AuthorityEpochs` is the reference).
 *
 * It keeps the highest epoch verified for each DID, from the AuthorityStates
 * its trusted authorities publish. Give a guard its `authoritySource`
 * (`new Guard(policy, { authoritySource: epochs.authoritySource })`): the
 * guard's tiers then compare a session voucher's epoch with the highest one
 * here, and, because that source also answers `epoch(did)`, its grant-epoch
 * check compares each grant's `intent.delegateeEpoch` with it (strict
 * equality). To end a delegate's grants, the authority signs the delegate's
 * next state and publishes it to every guard before it issues any grant under
 * the new epoch. What an authority on the guard's revoked list published does
 * not count there.
 */

import * as crypto from 'crypto';

import { authorityStateDigest, trustedAuthorityKeys, trustedJson, verifyAuthorityStateBound } from './authority-state';
import type { AuthorityFacts, AuthoritySource } from './guard/engine';
import type { EpochSource } from './guard/epochs';

type TrustedAuthorities = Record<string, crypto.KeyObject | Uint8Array | string | Record<string, unknown> | null> | readonly string[];

/**
 * In-memory reference authority epoch store for `Guard` grant-epoch and
 * session-voucher checks.
 *
 * @example
 * ```ts
 * import { Agent, AuthorityEpochs, Guard, policyFromObject } from '@vouch-protocol-official/sdk';
 *
 * const authority = await Agent.create(undefined, { persist: false });
 * const epochs = new AuthorityEpochs([authority.did]);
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
  /** The guard's authority source: it also answers `epoch(did)`, so grant epochs are checked. */
  readonly authoritySource: AuthoritySource & EpochSource;

  /**
   * @param trustedAuthorities `{authority DID: key}`, or a list of did:key
   *   DIDs: the authorities whose states count.
   * @throws AuthorityStateError the map is empty or holds an unusable key.
   */
  constructor(trustedAuthorities: TrustedAuthorities, options: { now?: () => Date } = {}) {
    trustedAuthorityKeys(trustedAuthorities as never); // refuses an empty or unusable map
    this.trusted = trustedAuthorities;
    this.now = options.now ?? (() => new Date());
    this.authoritySource = Object.assign(this.withoutRevoked(() => false), {
      withoutRevoked: (isRevoked: (did: string) => boolean) => this.withoutRevoked(isRevoked),
    });
  }

  /**
   * The same source without what an authority said for which
   * `isRevoked(did)` is true. A guard with a revoked list asks this. A
   * subclass with an `epoch` of its own is asked as it is.
   */
  withoutRevoked(isRevoked: (did: string) => boolean): AuthoritySource & EpochSource {
    const epoch = (did: string): number | undefined =>
      this.epoch === AuthorityEpochs.prototype.epoch ? this.highestOf(did, isRevoked) : this.epoch(did);
    const facts = (issuer: string, voucher: unknown): AuthorityFacts => this.facts(voucher, epoch(issuer));
    return Object.assign(facts, { epoch });
  }

  /**
   * Verify `state` under a trusted authority and keep it. Returns its
   * subject's highest epoch, which never goes down.
   * @throws Error the state does not verify under a trusted authority.
   */
  publish(state: unknown): number {
    const nowIso = this.now().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const passport = verifyAuthorityStateBound(state as never, { trustedAuthorities: this.trusted as never }, nowIso);
    if (!passport) throw new Error('the authority state does not verify under a trusted authority');
    this.states.set(authorityStateDigest(state as never), state);
    const said = this.highest.get(passport.subjectDid) ?? new Map<string, number>();
    said.set(passport.issuerDid, Math.max(said.get(passport.issuerDid) ?? 0, passport.authorityEpoch));
    this.highest.set(passport.subjectDid, said);
    return Math.max(...said.values());
  }

  /** The highest epoch verified for `did`, or undefined when none was. */
  epoch(did: string): number | undefined {
    return this.highestOf(did, () => false);
  }

  private highestOf(did: string, isRevoked: (did: string) => boolean): number | undefined {
    const counts = [...(this.highest.get(did) ?? [])].filter(([by]) => !isRevoked(by)).map(([, said]) => said);
    return counts.length ? Math.max(...counts) : undefined;
  }

  private facts(voucher: unknown, lastSeenEpoch: number | undefined): AuthorityFacts {
    const subject =
      voucher !== null && typeof voucher === 'object' ? (voucher as Record<string, unknown>).credentialSubject : undefined;
    const digest =
      subject !== null && typeof subject === 'object' ? (subject as Record<string, unknown>).authorityStateDigest : undefined;
    return {
      lastSeenEpoch: lastSeenEpoch ?? null,
      state: typeof digest === 'string' ? this.states.get(digest) : undefined,
      trustedAuthorities: JSON.parse(trustedJson(this.trusted as never)),
    };
  }
}
