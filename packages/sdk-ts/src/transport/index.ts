/**
 * Sealed envelopes and signed routes.
 *
 * Nothing here connects to anything. You give `TransportManager` the
 * transports that do, and it picks the first one that reaches the peer. Every
 * function takes the request's members as an object, with the same names in
 * every Vouch Protocol SDK. `now` is the current time unless you give it.
 */

import { ruleCall } from "../core";
import { rulesRequest, type Members } from "../rules-request";

export type TransportAnswer = Record<string, any>;

function run(
  fn: string,
  members: Members,
  needsNow: boolean,
  defaults: Members = {},
): TransportAnswer {
  return ruleCall(
    "transportRules",
    rulesRequest(fn, members, needsNow, defaults),
  );
}

/** A failure of a transport. Any other failure of it is noted and the next one tried. */
export class TransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}
/** This transport cannot reach the peer: try the next one. */
export class TransportUnavailable extends TransportError {}
/** The envelope no longer matches its seal: stop, send nothing. */
export class PayloadIntegrityError extends TransportError {}

/**
 * Seal a credential (`from`, `to`, `payload` as JSON text, and as you like
 * `attestations` and `provenance`). The answer has the `wire` text to send.
 */
export const buildEnvelope = (members: Members) =>
  run("envelopeSeal", members, true);

/** Read an envelope's wire text and check its seal. */
export function openEnvelope(wire: string): TransportAnswer {
  const answer = run("envelopeOpen", { wire }, false);
  if (answer.refused !== undefined) {
    if (answer.altered === true)
      throw new PayloadIntegrityError(answer.refused);
    throw new TransportError(answer.refused);
  }
  return answer;
}

/** Sign a record of where you can be reached (`seedB64`, `did`, `endpoint`). */
export const buildRouteRecord = (members: Members) =>
  run("routeBuild", members, true, { lastSeq: 0 });
/** Add a signature made elsewhere to an unsigned route record. */
export const finishRouteRecord = (members: Members) =>
  run("routeFinish", members, true);
/** Check a route record's signature and end time (`record`). */
export const verifyRouteRecord = (members: Members) =>
  run("routeVerify", members, true);
/** Whether a record you were handed may be used for `did`. */
export const acceptRouteRecord = (members: Members) =>
  run("routeAccept", members, true, { highestSeq: null });
/** Whether a lookup service may keep a record it was sent. */
export const announceRoute = (members: Members) =>
  run("routeAnnounce", members, true, { held: null, floor: null });
/** The lowest record number to remember once a held record ends. */
export const routeFloor = (members: Members) =>
  run("routeFloor", members, true);
/** The key a lookup service files a DID under. */
export const routeFingerprint = (did: string): string =>
  run("fingerprint", { did }, false).fingerprint;
/** The `udna://` address of a DID's lane. */
export const udnaAddress = (did: string, facet?: string): string =>
  run("address", facet === undefined ? { did } : { did, facet }, false).address;
/** The DID and lane of a `udna://` address. */
export const parseUdnaAddress = (address: string) =>
  run("address", { address }, false);
/** The inbox URL of a `did:web` on its own domain. */
export const inboxUrl = (did: string) => run("inbox", { did }, false);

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

/** Sends an envelope by the first transport that reaches the peer. */
export class TransportManager {
  private readonly list: Transport[];

  /** Transports in the order you prefer them. At least one. */
  constructor(transports: Transport[]) {
    if (transports.length === 0)
      throw new Error("TransportManager requires at least one transport");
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
        throw new PayloadIntegrityError(
          "envelope cargo no longer matches the digest it was sealed with",
        );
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
          e instanceof TransportError
            ? e.message
            : `${transport.name}: ${e instanceof Error ? e.message : String(e)}`;
      }
    }
    const tried = attempts.length ? attempts.join(", ") : "none";
    throw new TransportError(
      `no transport could deliver to ${did} (tried: ${tried})${last ? `: ${last}` : ""}`,
    );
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
