/**
 * Sealed envelopes and signed routes.
 *
 * Nothing here connects to anything. You give `TransportManager` the
 * transports that do, and it picks the first one that reaches the peer. Every
 * function takes the request's members as an object, with the same names in
 * every Vouch Protocol SDK. `now` is the current time unless you give it.
 */

import { ruleCall } from '../core';
import { rulesRequest, type Members } from '../rules-request';

export type TransportAnswer = Record<string, any>;

function run(fn: string, members: Members, needsNow: boolean, defaults: Members = {}): TransportAnswer {
  return ruleCall('transportRules', rulesRequest(fn, members, needsNow, defaults));
}

/**
 * A failure of a transport. Any other failure of it is noted and the next one tried.
 *
 * @example
 * ```ts
 * import { openEnvelope, TransportError } from '@vouch-protocol-official/sdk';
 *
 * try {
 *   openEnvelope('not an envelope');
 * } catch (error) {
 *   console.log(error instanceof TransportError); // true
 * }
 * ```
 */
export class TransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}
/**
 * This transport cannot reach the peer: try the next one.
 *
 * @example
 * ```ts
 * import { TransportManager, TransportUnavailable } from '@vouch-protocol-official/sdk';
 *
 * const offline = { name: 'relay', canRoute: () => true, resolve: () => 'relay-1', send: () => {
 *   throw new TransportUnavailable('the relay is down'); // the next transport is tried
 * } };
 * const manager = new TransportManager([offline]);
 * ```
 */
export class TransportUnavailable extends TransportError {}
/**
 * The envelope no longer matches its seal: stop, send nothing.
 *
 * @example
 * ```ts
 * import { buildEnvelope, openEnvelope, PayloadIntegrityError } from '@vouch-protocol-official/sdk';
 *
 * const { wire } = buildEnvelope({ from: 'did:web:a.example.com', to: 'did:web:b.example.com', payload: '{"hello":1}' });
 * try {
 *   openEnvelope(wire.replace('hello', 'jello'));
 * } catch (error) {
 *   console.log(error instanceof PayloadIntegrityError); // true: send nothing
 * }
 * ```
 */
export class PayloadIntegrityError extends TransportError {}

/**
 * Seal a credential (`from`, `to`, `payload` as JSON text, and as you like
 * `attestations` and `provenance`). The answer has the `wire` text to send.
 *
 * @example
 * ```ts
 * import { buildEnvelope } from '@vouch-protocol-official/sdk';
 *
 * const { wire } = buildEnvelope({ from: 'did:web:a.example.com', to: 'did:web:b.example.com', payload: '{"hello":1}' });
 * console.log(wire); // the text to send
 * ```
 */
export const buildEnvelope = (members: Members) => run('envelopeSeal', members, true);

/**
 * Read an envelope's wire text and check its seal.
 *
 * @example
 * ```ts
 * import { buildEnvelope, openEnvelope } from '@vouch-protocol-official/sdk';
 *
 * const { wire } = buildEnvelope({ from: 'did:web:a.example.com', to: 'did:web:b.example.com', payload: '{"hello":1}' });
 * console.log(openEnvelope(wire).to); // did:web:b.example.com
 * ```
 */
export function openEnvelope(wire: string): TransportAnswer {
  const answer = run('envelopeOpen', { wire }, false);
  if (answer.refused !== undefined) {
    if (answer.altered === true) throw new PayloadIntegrityError(answer.refused);
    throw new TransportError(answer.refused);
  }
  return answer;
}

/**
 * Sign a record of where you can be reached (`seedB64`, `did`, `endpoint`).
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, buildRouteRecord } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const seedB64 = seed.toString('base64');
 * const built = buildRouteRecord({ seedB64, did: keys.did, endpoint: 'https://agent.example.com/inbox' });
 * console.log(built.record);
 * ```
 */
export const buildRouteRecord = (members: Members) => run('routeBuild', members, true, { lastSeq: 0 });
/**
 * Add a signature made elsewhere to an unsigned route record.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, buildRouteRecord, finishRouteRecord } from '@vouch-protocol-official/sdk';
 * import { createPrivateKey, sign } from 'node:crypto';
 *
 * const keys = await generateDidKeyIdentity();
 * const key = createPrivateKey({ key: JSON.parse(keys.privateKeyJwk), format: 'jwk' });
 * const publicKeyB64 = Buffer.from(JSON.parse(keys.publicKeyJwk).x, 'base64url').toString('base64');
 * const draft = buildRouteRecord({ publicKeyB64, did: keys.did, endpoint: 'https://agent.example.com/inbox' });
 * const signatureB64 = sign(null, Buffer.from(draft.signingInput, 'base64'), key).toString('base64');
 * console.log(finishRouteRecord({ unsigned: draft.unsigned, signatureB64 }).record);
 * ```
 */
export const finishRouteRecord = (members: Members) => run('routeFinish', members, true);
/**
 * Check a route record's signature and end time (`record`).
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, buildRouteRecord, verifyRouteRecord } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const seedB64 = seed.toString('base64');
 * const built = buildRouteRecord({ seedB64, did: keys.did, endpoint: 'https://agent.example.com/inbox' });
 * console.log(verifyRouteRecord({ record: built.record }).valid); // true
 * ```
 */
export const verifyRouteRecord = (members: Members) => run('routeVerify', members, true);
/**
 * Whether a record you were handed may be used for `did`.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, buildRouteRecord, acceptRouteRecord } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const seedB64 = seed.toString('base64');
 * const built = buildRouteRecord({ seedB64, did: keys.did, endpoint: 'https://agent.example.com/inbox' });
 * const accepted = acceptRouteRecord({ record: built.record, did: keys.did });
 * console.log(accepted.endpoint, accepted.highestSeq); // keep highestSeq for next time
 * ```
 */
export const acceptRouteRecord = (members: Members) => run('routeAccept', members, true, { highestSeq: null });
/**
 * Whether a lookup service may keep a record it was sent.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, buildRouteRecord, announceRoute } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const seedB64 = seed.toString('base64');
 * const built = buildRouteRecord({ seedB64, did: keys.did, endpoint: 'https://agent.example.com/inbox' });
 * console.log(announceRoute({ record: built.record }).key); // file the record under this
 * ```
 */
export const announceRoute = (members: Members) => run('routeAnnounce', members, true, { held: null, floor: null });
/**
 * The lowest record number to remember once a held record ends.
 *
 * @example
 * ```ts
 * import { routeFloor } from '@vouch-protocol-official/sdk';
 *
 * const answer = routeFloor({ seq: 5, expires: '2026-12-24T12:00:00Z', storedAt: '2026-12-24T11:00:00Z' });
 * console.log(answer.expired, answer.floor);
 * ```
 */
export const routeFloor = (members: Members) => run('routeFloor', members, true);
/**
 * The key a lookup service files a DID under.
 *
 * @example
 * ```ts
 * import { routeFingerprint } from '@vouch-protocol-official/sdk';
 *
 * console.log(routeFingerprint('did:web:peer.example.com')); // a hex key
 * ```
 */
export const routeFingerprint = (did: string): string => run('fingerprint', { did }, false).fingerprint;
/**
 * The `udna://` address of a DID's lane.
 *
 * @example
 * ```ts
 * import { udnaAddress } from '@vouch-protocol-official/sdk';
 *
 * console.log(udnaAddress('did:web:peer.example.com')); // udna://did:web:peer.example.com/vouch.message
 * ```
 */
export const udnaAddress = (did: string, facet?: string): string =>
  run('address', facet === undefined ? { did } : { did, facet }, false).address;
/**
 * The DID and lane of a `udna://` address.
 *
 * @example
 * ```ts
 * import { parseUdnaAddress } from '@vouch-protocol-official/sdk';
 *
 * console.log(parseUdnaAddress('udna://did:web:peer.example.com/vouch.message').did);
 * ```
 */
export const parseUdnaAddress = (address: string) => run('address', { address }, false);
/**
 * The inbox URL of a `did:web` on its own domain.
 *
 * @example
 * ```ts
 * import { inboxUrl } from '@vouch-protocol-official/sdk';
 *
 * console.log(inboxUrl('did:web:peer.example.com').inbox); // https://peer.example.com/.well-known/vouch/inbox
 * ```
 */
export const inboxUrl = (did: string) => run('inbox', { did }, false);

/**
 * One way to reach a peer. It is addressed by DID, never by place, and must
 * not change the wire text it is given.
 */
export interface Transport {
  /** A short lower-case name, such as `http`. */
  name: string;
  /** A cheap check of whether this transport could reach `did`. */
  canRoute(did: string): boolean | Promise<boolean>;
  /** Where to reach `did`, or null to try the next transport. */
  resolve(did: string): string | null | Promise<string | null>;
  /** Send the wire text to the place `resolve` gave, and give the reply. */
  send(wire: string, to: string): unknown;
  close?(): void | Promise<void>;
}

/** What a dispatch did. */
export interface DeliveryResult {
  transport: string;
  locator: string;
  envelopeId: string;
  response: unknown;
  /** Every transport tried, in order. */
  attempts: string[];
}

/**
 * Sends an envelope by the first transport that reaches the peer.
 *
 * @example
 * ```ts
 * import { buildEnvelope, TransportManager } from '@vouch-protocol-official/sdk';
 *
 * const { wire } = buildEnvelope({ from: 'did:web:a.example.com', to: 'did:web:b.example.com', payload: '{"hello":1}' });
 * const http = { name: 'http', canRoute: () => true, resolve: () => 'https://b.example.com/inbox', send: () => 'ok' };
 * const delivered = await new TransportManager([http]).dispatch(wire);
 * console.log(delivered.transport); // http
 * ```
 */
export class TransportManager {
  private readonly list: Transport[];

  /** Transports in the order you prefer them. At least one. */
  constructor(transports: Transport[]) {
    if (transports.length === 0) throw new Error('TransportManager requires at least one transport');
    this.list = [...transports];
  }

  get transports(): Transport[] {
    return [...this.list];
  }

  /**
   * Deliver the envelope `wire` to the peer it names. The seal is checked
   * first: an altered envelope is never routed.
   */
  async dispatch(wire: string): Promise<DeliveryResult> {
    let opened: TransportAnswer;
    try {
      opened = openEnvelope(wire);
    } catch (e) {
      if (e instanceof PayloadIntegrityError) {
        throw new PayloadIntegrityError('envelope cargo no longer matches the digest it was sealed with');
      }
      throw e;
    }
    const did: string = opened.to;
    const attempts: string[] = [];
    let last: string | undefined;
    for (const transport of this.list) {
      try {
        if (!(await transport.canRoute(did))) continue;
        attempts.push(transport.name);
        const to = await transport.resolve(did);
        if (to === null || to === undefined) continue;
        const response = await transport.send(wire, to);
        return {
          transport: transport.name,
          locator: to,
          envelopeId: opened.envelopeId,
          response,
          attempts,
        };
      } catch (e) {
        if (e instanceof PayloadIntegrityError) throw e;
        last =
          e instanceof TransportError ? e.message : `${transport.name}: ${e instanceof Error ? e.message : String(e)}`;
      }
    }
    const tried = attempts.length ? attempts.join(', ') : 'none';
    throw new TransportError(`no transport could deliver to ${did} (tried: ${tried})${last ? `: ${last}` : ''}`);
  }

  async close(): Promise<void> {
    for (const transport of this.list) {
      try {
        await transport.close?.();
      } catch {
        // Closing is best effort.
      }
    }
  }
}
