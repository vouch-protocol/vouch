/**
 * Graduated pace control and weight-bound load authorization (new in the next
 * release), as `vouch.profiles.pacing.pace`, `load_auth`, `census` and
 * `_pedersen` do them in Python.
 * The rules, and every reason, are the Rust core's. Records are JSON objects.
 * An error is a refusal.
 */

import { b64, ruleCallText, toJsonText } from '../core';
import type { Signer } from '../signer';
import { BudgetPublicKey, publicKeyMember } from './budgets';
import { LimitStore, limitStoreOrDefault, limitsCall, protocolNow, runLimit } from './store';

type Json = Record<string, unknown>;

/** A time, or a protocol time already written. */
export type PacingTime = Date | string;

function ask<T>(name: string, request: Json, member: string): T {
  return limitsCall<Record<string, T>>({ ...request, fn: `pacing.${name}` })[member];
}

/** Sign, with `signer`, the unsigned credential a rule makes. */
async function signed(signer: Signer, name: string, issuerMember: string, request: Json): Promise<Json> {
  const now = new Date();
  const credential = ask<Json>(
    name,
    { ...request, [issuerMember]: signer.getDid(), validFrom: protocolNow(now) },
    'credential'
  );
  return signer.attachProof(credential, { created: now });
}

function holderKeys(keys: Record<string, BudgetPublicKey>): Json {
  return Object.fromEntries(Object.entries(keys).map(([did, key]) => [did, publicKeyMember(key)]));
}

export interface PaceEpochOptions {
  epoch: number;
  /** The decay rate, per second. Larger contracts authority faster. */
  paceLambda: number;
  /** When it takes effect (default now). */
  effectiveFrom?: PacingTime;
  /** The activity classes it governs. Empty means all activity. */
  scope?: string[];
  classOverrides?: Record<string, number>;
  statement?: string;
}

/**
 * The unsigned pace epoch record.
 *
 * @example
 * ```ts
 * import { paceEpoch } from '@vouch-protocol-official/sdk';
 *
 * const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
 * console.log(record.epoch); // 1
 * ```
 */
export function paceEpoch(options: PaceEpochOptions): Json {
  return ask('pace.paceEpoch', { ...options, effectiveFrom: protocolNow(options.effectiveFrom) }, 'record');
}

/**
 * What endorsements of a pace epoch record bind to.
 *
 * @example
 * ```ts
 * import { epochDigest, paceEpoch } from '@vouch-protocol-official/sdk';
 *
 * const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
 * console.log(epochDigest(record));
 * ```
 */
export function epochDigest(record: Json): string {
  return ask('pace.epochDigest', { record }, 'digest');
}

/**
 * One quorum holder's signed endorsement of a pace epoch.
 *
 * @example
 * ```ts
 * import { endorseEpoch, paceEpoch, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const holderId = await generateDidKeyIdentity();
 * const holder = new Signer({ privateKey: holderId.privateKeyJwk, did: holderId.did! });
 * const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
 * const endorsement = await endorseEpoch(holder, record);
 * console.log(endorsement.proof);
 * ```
 */
export function endorseEpoch(holder: Signer, record: Json): Promise<Json> {
  return signed(holder, 'pace.endorseEpoch', 'holder', { record });
}

/**
 * Who holds shares of the pace control, and how many must agree.
 *
 * @example
 * ```ts
 * import { QuorumPolicy } from '@vouch-protocol-official/sdk';
 *
 * const policy = new QuorumPolicy(['did:example:alice', 'did:example:bob', 'did:example:carol'], 2);
 * console.log(policy.minimum); // 2
 * ```
 */
export class QuorumPolicy {
  readonly holders: readonly string[];
  readonly minimum: number;

  constructor(holders: readonly string[], minimum: number) {
    const checked = limitsCall<{ holders: string[]; minimum: number }>({
      fn: 'pacing.pace.quorumPolicy',
      holders,
      minimum,
    });
    this.holders = Object.freeze(checked.holders);
    this.minimum = checked.minimum;
  }
}

/**
 * The reasons a pace epoch is not in force. None means a quorum of distinct
 * named holders signed this exact record.
 *
 * @example
 * ```ts
 * import { QuorumPolicy, endorseEpoch, paceEpoch, verifyEpoch, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const aliceId = await generateDidKeyIdentity();
 * const alice = new Signer({ privateKey: aliceId.privateKeyJwk, did: aliceId.did! });
 * const policy = new QuorumPolicy([alice.getDid()], 1);
 * const keys = { [alice.getDid()]: await alice.getPublicKeyMultikey() };
 * const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
 * const reasons = verifyEpoch(record, [await endorseEpoch(alice, record)], policy, keys);
 * console.log(reasons); // [] means the epoch is in force
 * ```
 */
export function verifyEpoch(
  record: Json,
  endorsements: readonly Json[],
  policy: QuorumPolicy,
  holderPublicKeys: Record<string, BudgetPublicKey>
): string[] {
  return ask(
    'pace.verifyEpoch',
    { record, endorsements, policy, holderPublicKeys: holderKeys(holderPublicKeys) },
    'reasons'
  );
}

/**
 * The epoch in force, or null. It never goes back.
 *
 * @example
 * ```ts
 * import { paceEpoch, selectEpoch } from '@vouch-protocol-official/sdk';
 *
 * const records = [paceEpoch({ epoch: 1, paceLambda: 0.001 }), paceEpoch({ epoch: 2, paceLambda: 0.01 })];
 * console.log(selectEpoch(records)?.epoch); // 2
 * ```
 */
export function selectEpoch(
  records: readonly Json[],
  options: { at?: PacingTime; floorEpoch?: number; lastAccepted?: Json | null } = {}
): Json | null {
  return ask(
    'pace.selectEpoch',
    { records, at: protocolNow(options.at), floorEpoch: options.floorEpoch, lastAccepted: options.lastAccepted },
    'record'
  );
}

export interface EffectiveLambdaOptions {
  /** `"routine"` when left out. */
  consequenceClass?: string;
  defaultLambda?: number;
  /** When a current epoch was last seen. */
  lastObserved?: PacingTime;
  maxAgeSeconds?: number;
  staleLambda?: number;
  at?: PacingTime;
}

/**
 * The decay rate to apply now. `record` may be null.
 *
 * @example
 * ```ts
 * import { effectiveLambda, paceEpoch } from '@vouch-protocol-official/sdk';
 *
 * const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
 * console.log(effectiveLambda(record)); // 0.001
 * ```
 */
export function effectiveLambda(record: Json | null, options: EffectiveLambdaOptions = {}): number {
  const { lastObserved, at, ...rest } = options;
  return ask(
    'pace.effectiveLambda',
    {
      ...rest,
      record,
      lastObserved: lastObserved === undefined ? undefined : protocolNow(lastObserved),
      at: protocolNow(at),
    },
    'lambda'
  );
}

/**
 * A grant's standing at a time, 0 before `anchoredAt`.
 *
 * @example
 * ```ts
 * import { effectiveStanding } from '@vouch-protocol-official/sdk';
 *
 * const anchoredAt = new Date(Date.now() - 60_000);
 * console.log(effectiveStanding({ anchoredAt, initialStanding: 1, paceLambda: 0.001 })); // a little under 1
 * ```
 */
export function effectiveStanding(options: {
  anchoredAt: PacingTime;
  initialStanding: number;
  paceLambda: number;
  at?: PacingTime;
}): number {
  return ask(
    'pace.effectiveStanding',
    { ...options, anchoredAt: protocolNow(options.anchoredAt), at: protocolNow(options.at) },
    'standing'
  );
}

/**
 * The consequence classes still open at this standing.
 *
 * @example
 * ```ts
 * import { permittedClasses } from '@vouch-protocol-official/sdk';
 *
 * console.log(permittedClasses(1)); // every class that full standing keeps open
 * ```
 */
export function permittedClasses(standing: number, thresholds?: Record<string, number>): string[] {
  return ask('pace.permittedClasses', { standing, thresholds }, 'classes');
}

/**
 * Whether an operation of this class may proceed.
 *
 * @example
 * ```ts
 * import { permits } from '@vouch-protocol-official/sdk';
 *
 * console.log(permits('routine', 1)); // true
 * ```
 */
export function permits(consequenceClass: string, standing: number, thresholds?: Record<string, number>): boolean {
  return ask<unknown>('pace.permits', { consequenceClass, standing, thresholds }, 'permits') === true;
}

/**
 * How long a grant takes to lose half its standing; Infinity when never.
 *
 * @example
 * ```ts
 * import { halfLifeSeconds } from '@vouch-protocol-official/sdk';
 *
 * console.log(halfLifeSeconds(0.001)); // about 693 seconds
 * console.log(halfLifeSeconds(0)); // Infinity: it never fades
 * ```
 */
export function halfLifeSeconds(paceLambda: number): number {
  return ask<number | null>('pace.halfLifeSeconds', { paceLambda }, 'seconds') ?? Infinity;
}

/** What {@link PaceKeeper.accept} found. */
export interface PaceAnswer {
  allowed: boolean;
  reasons: string[];
  /** The pace in force, when allowed. */
  pace: Json | null;
  /** The pace the store holds, as far as this answer knows. */
  storedPace: Json | null;
  changed: boolean;
  /** The reasons of each candidate, in order. */
  candidates: string[][];
}

export interface PaceKeeperOptions {
  store?: LimitStore | null;
  /** The epoch your earlier keeper last accepted, 1 or more. */
  floorEpoch?: number;
  /** This keeper never had a pace. */
  newKeeper?: boolean;
}

/**
 * Keeps the pace in force, so it survives restarts and never goes back. On
 * first use a keeper needs `floorEpoch` or `newKeeper`. A refusal never means
 * "use your default rate": keep the last pace you had, or the stricter of that
 * and your rate for a stale pace.
 *
 * @example
 * ```ts
 * import { MemoryLimitStore, PaceKeeper, QuorumPolicy, endorseEpoch, paceEpoch, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const aliceId = await generateDidKeyIdentity();
 * const alice = new Signer({ privateKey: aliceId.privateKeyJwk, did: aliceId.did! });
 * const policy = new QuorumPolicy([alice.getDid()], 1);
 * const keys = { [alice.getDid()]: await alice.getPublicKeyMultikey() };
 * const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
 * const candidate = JSON.stringify({ record, endorsements: [await endorseEpoch(alice, record)] });
 * const keeper = new PaceKeeper(policy, keys, { store: new MemoryLimitStore(), newKeeper: true });
 * const answer = await keeper.accept([candidate]);
 * console.log(answer.pace?.epoch); // 1
 * ```
 */
export class PaceKeeper {
  private readonly keys: Json;
  private readonly store: LimitStore;
  private readonly floorEpoch?: number;
  private readonly newKeeper: boolean;

  constructor(
    private readonly policy: QuorumPolicy,
    holderPublicKeys: Record<string, BudgetPublicKey>,
    options: PaceKeeperOptions = {}
  ) {
    this.keys = holderKeys(holderPublicKeys);
    this.store = limitStoreOrDefault(options.store);
    this.floorEpoch = options.floorEpoch;
    this.newKeeper = options.newKeeper === true;
  }

  /**
   * Check each candidate, choose the pace in force and keep it. Each candidate
   * is the JSON text of `{"record", "endorsements"}`, as you received it.
   */
  async accept(candidates: readonly string[], at?: PacingTime, scope?: readonly string[]): Promise<PaceAnswer> {
    const answer = await runLimit(this.store, {
      fn: 'pacing.pace.accept',
      policy: this.policy,
      holderPublicKeys: this.keys,
      candidates,
      at: protocolNow(at),
      scope,
      floorEpoch: this.floorEpoch,
      newKeeper: this.newKeeper ? true : undefined,
    });
    return {
      allowed: answer.allowed === true,
      reasons: answer.reasons,
      pace: (answer.pace ?? null) as Json | null,
      storedPace: (answer.storedPace ?? null) as Json | null,
      changed: answer.changed === true,
      candidates: (answer.candidates ?? []) as string[][],
    };
  }
}

/** One named parameter tensor. */
export interface Tensor {
  name: string;
  bytes: Uint8Array;
}

function tensorList(tensors: readonly Tensor[]): Json[] {
  return tensors.map(({ name, bytes }) => {
    if (!(bytes instanceof Uint8Array)) throw new TypeError('each tensor must be {name, bytes}');
    return { name, bytes: b64(bytes) };
  });
}

/**
 * The digest of a parameter set in its canonical order.
 *
 * @example
 * ```ts
 * import { canonicalTensorDigest } from '@vouch-protocol-official/sdk';
 *
 * const tensors = [{ name: 'layer.weight', bytes: new Uint8Array([1, 2, 3]) }];
 * console.log(canonicalTensorDigest(tensors));
 * ```
 */
export function canonicalTensorDigest(tensors: readonly Tensor[]): string {
  return ask('loadAuth.canonicalTensorDigest', { tensors: tensorList(tensors) }, 'digest');
}

/**
 * The identifier the parameters name themselves by.
 *
 * @example
 * ```ts
 * import { canonicalTensorDigest, deriveWeightIdentifier } from '@vouch-protocol-official/sdk';
 *
 * const tensors = [{ name: 'layer.weight', bytes: new Uint8Array([1, 2, 3]) }];
 * console.log(deriveWeightIdentifier(canonicalTensorDigest(tensors)));
 * ```
 */
export function deriveWeightIdentifier(tensorDigest: string): string {
  return ask('loadAuth.deriveWeightIdentifier', { tensorDigest }, 'identifier');
}

/**
 * Digest a parameter set and derive its identifier.
 *
 * @example
 * ```ts
 * import { identifierFor } from '@vouch-protocol-official/sdk';
 *
 * const tensors = [{ name: 'layer.weight', bytes: new Uint8Array([1, 2, 3]) }];
 * console.log(identifierFor(tensors));
 * ```
 */
export function identifierFor(tensors: readonly Tensor[]): string {
  return ask('loadAuth.identifierFor', { tensors: tensorList(tensors) }, 'identifier');
}

export interface LoadAuthorizationOptions {
  weightIdentifier: string;
  envelope: Json;
  decayLambda: number;
  /** When standing is measured from (default now). */
  anchoredAt?: PacingTime;
  initialStanding?: number;
  conditions?: Record<string, string>;
  parentIdentifier?: string;
  runtimeClasses?: string[];
}

/**
 * The unsigned load authorization record.
 *
 * @example
 * ```ts
 * import { identifierFor, loadAuthorization } from '@vouch-protocol-official/sdk';
 *
 * const tensors = [{ name: 'layer.weight', bytes: new Uint8Array([1, 2, 3]) }];
 * const record = loadAuthorization({
 *   weightIdentifier: identifierFor(tensors),
 *   envelope: { maxConsequenceClass: 'routine', maxCalls: 10 },
 *   decayLambda: 0,
 * });
 * console.log(record);
 * ```
 */
export function loadAuthorization(options: LoadAuthorizationOptions): Json {
  return ask(
    'loadAuth.loadAuthorization',
    { ...options, anchoredAt: protocolNow(options.anchoredAt) },
    'record'
  );
}

/**
 * What endorsements of a load authorization bind to.
 *
 * @example
 * ```ts
 * import { authorizationDigest, identifierFor, loadAuthorization } from '@vouch-protocol-official/sdk';
 *
 * const tensors = [{ name: 'layer.weight', bytes: new Uint8Array([1, 2, 3]) }];
 * const record = loadAuthorization({
 *   weightIdentifier: identifierFor(tensors),
 *   envelope: { maxConsequenceClass: 'routine', maxCalls: 10 },
 *   decayLambda: 0,
 * });
 * console.log(authorizationDigest(record));
 * ```
 */
export function authorizationDigest(record: Json): string {
  return ask('loadAuth.authorizationDigest', { record }, 'digest');
}

/**
 * One quorum holder's signed endorsement of a load authorization.
 *
 * @example
 * ```ts
 * import { endorseAuthorization, identifierFor, loadAuthorization, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const holderId = await generateDidKeyIdentity();
 * const holder = new Signer({ privateKey: holderId.privateKeyJwk, did: holderId.did! });
 * const tensors = [{ name: 'layer.weight', bytes: new Uint8Array([1, 2, 3]) }];
 * const record = loadAuthorization({
 *   weightIdentifier: identifierFor(tensors),
 *   envelope: { maxConsequenceClass: 'routine', maxCalls: 10 },
 *   decayLambda: 0,
 * });
 * const endorsement = await endorseAuthorization(holder, record);
 * console.log(endorsement.proof);
 * ```
 */
export function endorseAuthorization(holder: Signer, record: Json): Promise<Json> {
  return signed(holder, 'loadAuth.endorseAuthorization', 'holder', { record });
}

/**
 * A runtime's signed statement of its class and configuration.
 *
 * @example
 * ```ts
 * import { runtimeAttestation, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const runtimeId = await generateDidKeyIdentity();
 * const runtime = new Signer({ privateKey: runtimeId.privateKeyJwk, did: runtimeId.did! });
 * const statement = await runtimeAttestation(runtime, {
 *   runtimeClass: 'sandboxed',
 *   configuration: { network: 'off' },
 * });
 * console.log(statement.proof);
 * ```
 */
export function runtimeAttestation(
  runtime: Signer,
  options: { runtimeClass: string; configuration: Json }
): Promise<Json> {
  return signed(runtime, 'loadAuth.runtimeAttestation', 'runtime', { ...options });
}

/**
 * The envelope in force at a standing.
 *
 * @example
 * ```ts
 * import { attenuateEnvelope } from '@vouch-protocol-official/sdk';
 *
 * const envelope = { maxConsequenceClass: 'routine', maxCalls: 10 };
 * console.log(attenuateEnvelope(envelope, 0.5)); // never more than the envelope grants
 * ```
 */
export function attenuateEnvelope(envelope: Json, standing: number, thresholds?: Record<string, number>): Json {
  return ask('loadAuth.attenuateEnvelope', { envelope, standing, thresholds }, 'envelope');
}

/**
 * Whether `derived` grants nothing that `authorized` does not.
 *
 * @example
 * ```ts
 * import { isAttenuation } from '@vouch-protocol-official/sdk';
 *
 * const envelope = { maxConsequenceClass: 'routine', maxCalls: 10 };
 * console.log(isAttenuation({ ...envelope, maxCalls: 5 }, envelope)); // true
 * console.log(isAttenuation({ ...envelope, maxCalls: 50 }, envelope)); // false
 * ```
 */
export function isAttenuation(derived: Json, authorized: Json): boolean {
  return ask<unknown>('loadAuth.isAttenuation', { derived, authorized }, 'attenuation') === true;
}

export interface CheckLoadOptions {
  record: Json;
  endorsements: readonly Json[];
  policy: QuorumPolicy;
  holderPublicKeys: Record<string, BudgetPublicKey>;
  tensors: readonly Tensor[];
  deploymentClass: string;
  at?: PacingTime;
  paceLambda?: number;
  thresholds?: Record<string, number>;
  runtimeClass?: string;
}

export interface LoadDecision {
  admitted: boolean;
  standing: number;
  envelope: Json;
  reasons: string[];
}

/**
 * Whether these exact parameters may be loaded now, and under what envelope.
 *
 * @example
 * ```ts
 * import { QuorumPolicy, checkLoad, endorseAuthorization, identifierFor, loadAuthorization, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const aliceId = await generateDidKeyIdentity();
 * const alice = new Signer({ privateKey: aliceId.privateKeyJwk, did: aliceId.did! });
 * const policy = new QuorumPolicy([alice.getDid()], 1);
 * const keys = { [alice.getDid()]: await alice.getPublicKeyMultikey() };
 * const tensors = [{ name: 'layer.weight', bytes: new Uint8Array([1, 2, 3]) }];
 * const record = loadAuthorization({
 *   weightIdentifier: identifierFor(tensors),
 *   envelope: { maxConsequenceClass: 'routine', maxCalls: 10 },
 *   decayLambda: 0,
 * });
 * const decision = checkLoad({
 *   record,
 *   endorsements: [await endorseAuthorization(alice, record)],
 *   policy,
 *   holderPublicKeys: keys,
 *   tensors,
 *   deploymentClass: 'routine',
 * });
 * console.log(decision.admitted); // true
 * ```
 */
export function checkLoad(options: CheckLoadOptions): LoadDecision {
  const decision = limitsCall<LoadDecision>({
    ...options,
    fn: 'pacing.loadAuth.checkLoad',
    holderPublicKeys: holderKeys(options.holderPublicKeys),
    tensors: tensorList(options.tensors),
    at: protocolNow(options.at),
  });
  return { ...decision, admitted: decision.admitted === true };
}

// The device census.

/**
 * An operator's enrolled devices for one period (new in the next release).
 *
 * @example
 * ```ts
 * import { Census } from '@vouch-protocol-official/sdk';
 *
 * const census = new Census({
 *   operator: 'did:web:operator.example',
 *   root: 'uAAAA',
 *   cardinality: 1,
 *   deviceDids: ['did:web:gpu.example'],
 *   commitmentDigest: 'uAAAA',
 * });
 * console.log(census.contains('did:web:gpu.example')); // true
 * ```
 */
export class Census {
  readonly operator: string;
  readonly root: string;
  readonly cardinality: number;
  readonly deviceDids: readonly string[];
  readonly commitmentDigest: string;

  constructor(fields: {
    operator: string;
    root: string;
    cardinality: number;
    deviceDids: readonly string[];
    commitmentDigest: string;
  }) {
    this.operator = fields.operator;
    this.root = fields.root;
    this.cardinality = fields.cardinality;
    this.deviceDids = Object.freeze([...fields.deviceDids]);
    this.commitmentDigest = fields.commitmentDigest;
  }

  /** What is published: the operator, the root and the number of devices. */
  get commitment(): { operator: string; root: string; cardinality: number } {
    return { operator: this.operator, root: this.root, cardinality: this.cardinality };
  }

  /** True when the device is in this census. */
  contains(deviceDid: string): boolean {
    return this.deviceDids.includes(deviceDid);
  }
}

/** A census, or why there is none. With any reason there is no census. */
export interface CensusAnswer {
  census: Census | null;
  reasons: string[];
}

function censusAnswer(name: string, request: Json): CensusAnswer {
  const answer = limitsCall<{ census: (Census & Json) | null; reasons: string[] }>({
    ...request,
    fn: `pacing.${name}`,
  });
  return {
    census: answer.census === null ? null : new Census(answer.census),
    reasons: answer.reasons,
  };
}

/** The members of the census that the core reads back. */
function censusMembers(census: Census): Json {
  const { operator, root, cardinality, deviceDids, commitmentDigest } = census;
  return { operator, root, cardinality, deviceDids, commitmentDigest };
}

/**
 * The operator's signed record that a device joins its census. The hardware
 * attestation is carried as you give it. `deviceClass` is `"accelerator"` when
 * left out.
 *
 * @example
 * ```ts
 * import { enrollCensusDevice, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const record = await enrollCensusDevice(operator, {
 *   deviceDid: 'did:web:gpu.example',
 *   deviceId: 'serial-1',
 *   hardwareAttestation: { quote: 'evidence from the device' },
 * });
 * console.log(record.proof);
 * ```
 */
export function enrollCensusDevice(
  operator: Signer,
  options: {
    deviceDid: string;
    deviceId: string;
    hardwareAttestation: Json;
    deviceClass?: string;
  }
): Promise<Json> {
  return signed(operator, 'census.enrollDevice', 'operator', { ...options });
}

/**
 * The operator's signed record of why a device does no work in a period.
 *
 * @example
 * ```ts
 * import { decommissionCensusDevice, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const record = await decommissionCensusDevice(operator, {
 *   deviceDid: 'did:web:gpu.example',
 *   period: '2027-01',
 *   reason: 'retired',
 * });
 * console.log(record.proof);
 * ```
 */
export function decommissionCensusDevice(
  operator: Signer,
  options: { deviceDid: string; period: string; reason: string; censusCommitment?: string }
): Promise<Json> {
  return signed(operator, 'census.decommissionDevice', 'operator', { ...options });
}

/**
 * The census over enrollments the operator signed. `publicKeys` maps the
 * operator's DID to its key.
 *
 * @example
 * ```ts
 * import { buildCensus, enrollCensusDevice, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const record = await enrollCensusDevice(operator, {
 *   deviceDid: 'did:web:gpu.example',
 *   deviceId: 'serial-1',
 *   hardwareAttestation: { quote: 'q' },
 * });
 * const keys = { [operator.getDid()]: await operator.getPublicKeyMultikey() };
 * const { census, reasons } = buildCensus(operator.getDid(), [record], keys);
 * console.log(census?.cardinality, reasons); // 1 []
 * ```
 */
export function buildCensus(
  operator: string,
  enrollments: readonly Json[],
  publicKeys: Record<string, BudgetPublicKey>
): CensusAnswer {
  return censusAnswer('census.buildCensus', { operator, enrollments, publicKeys: holderKeys(publicKeys) });
}

/**
 * The next period's census, from the last one and the signed changes.
 * `priorEnrollments` are the records behind `prior`.
 *
 * @example
 * ```ts
 * import { buildCensus, chainCensus, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const keys = { [operator.getDid()]: await operator.getPublicKeyMultikey() };
 * const empty = buildCensus(operator.getDid(), [], keys).census!;
 * const next = chainCensus(empty, {
 *   period: '2027-01',
 *   enrollments: [],
 *   decommissions: [],
 *   priorEnrollments: [],
 *   publicKeys: keys,
 * });
 * console.log(next.census?.cardinality); // 0
 * ```
 */
export function chainCensus(
  prior: Census,
  options: {
    period: string;
    enrollments: readonly Json[];
    decommissions: readonly Json[];
    priorEnrollments: readonly Json[];
    publicKeys: Record<string, BudgetPublicKey>;
  }
): CensusAnswer {
  return censusAnswer('census.chainCensus', {
    ...options,
    prior: censusMembers(prior),
    publicKeys: holderKeys(options.publicKeys),
  });
}

/**
 * The devices a set of enrollments names, in order.
 *
 * @example
 * ```ts
 * import { censusDeviceDids } from '@vouch-protocol-official/sdk';
 *
 * console.log(censusDeviceDids([{ credentialSubject: { id: 'did:web:gpu.example' } }]));
 * ```
 */
export function censusDeviceDids(enrollments: readonly Json[]): string[] {
  return ask('census.censusDeviceDids', { enrollments }, 'deviceDids');
}

// Sealed amounts.

/**
 * A rule that takes a sealed number, written digit for digit so a `bigint`
 * total past 2^53 stays exact. A `number` that is not a safe integer may
 * already be rounded, so it is refused.
 */
function sealedCall<T = MagnitudeCommitment>(request: Json, magnitude: number | bigint): T {
  if (typeof magnitude !== 'bigint' && !Number.isSafeInteger(magnitude)) {
    throw new RangeError('magnitude must be a whole number, given as a bigint above 2^53');
  }
  return ruleCallText<T>('limitsRules', `{"magnitude":${magnitude.toString()},${toJsonText(request).slice(1)}`);
}

/** A sealed amount (a Pedersen commitment) and the secret that opens it. */
export interface MagnitudeCommitment {
  commitment: string;
  blinding: string;
}

/**
 * Seal a number of units, below 2^53. With no `blinding`, a fresh one is
 * drawn. Keep the blinding secret: it opens the commitment.
 *
 * @example
 * ```ts
 * import { commitMagnitude, verifyOpening } from '@vouch-protocol-official/sdk';
 *
 * const { commitment, blinding } = commitMagnitude(1000);
 * console.log(verifyOpening(commitment, 1000, blinding)); // true
 * ```
 */
export function commitMagnitude(magnitude: number | bigint, blinding?: string): MagnitudeCommitment {
  return sealedCall({ fn: 'pacing.commit.commit', blinding }, magnitude);
}

/**
 * One commitment to the sum of the sealed amounts.
 *
 * @example
 * ```ts
 * import { aggregateCommitments, commitMagnitude } from '@vouch-protocol-official/sdk';
 *
 * console.log(aggregateCommitments([commitMagnitude(1).commitment, commitMagnitude(2).commitment]));
 * ```
 */
export function aggregateCommitments(commitments: readonly string[]): string {
  return ask('commit.aggregate', { commitments }, 'commitment');
}

/**
 * The blinding that opens `aggregateCommitments` of the same records.
 *
 * @example
 * ```ts
 * import { aggregateBlindings, commitMagnitude } from '@vouch-protocol-official/sdk';
 *
 * console.log(aggregateBlindings([commitMagnitude(1).blinding, commitMagnitude(2).blinding]));
 * ```
 */
export function aggregateBlindings(blindings: readonly string[]): string {
  return ask('commit.aggregateBlindings', { blindings }, 'blinding');
}

/**
 * Whether `magnitude` and `blinding` open `commitment`. `recordCount` is how
 * many records were added up to make it, 1 for a single record.
 *
 * @example
 * ```ts
 * import { commitMagnitude, verifyOpening } from '@vouch-protocol-official/sdk';
 *
 * const sealed = commitMagnitude(5);
 * console.log(verifyOpening(sealed.commitment, 6, sealed.blinding)); // false
 * ```
 */
export function verifyOpening(
  commitment: string,
  magnitude: number | bigint,
  blinding: string,
  recordCount = 1
): boolean {
  const request = { fn: 'pacing.commit.verifyOpening', commitment, blinding, recordCount };
  return sealedCall<{ valid: unknown }>(request, magnitude).valid === true;
}
