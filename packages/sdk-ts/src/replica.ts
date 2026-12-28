/**
 * Replica identities: one DID per running copy of an agent.
 *
 * A port of `vouch/delegation/replica.py`. Session lineage keeps one live
 * heartbeat session per agent DID, so two running copies of one agent cannot
 * both hold a session under one DID. Each copy gets its own DID instead: the
 * parent agent issues it a replica grant, an ordinary delegation grant that
 * names the replica as its delegatee and carries `replicaOf` (the parent's
 * DID), which marks it as not to be delegated further. Every verifier refuses
 * a chain that goes on past a replica grant (`replica_chain_too_long`).
 */

import { REPLICA_OF } from './grant-chain';
import { Signer, generateIdentity } from './signer';
import { signsPostQuantum } from './pq-defaults';
import type { Intent, VouchCredential } from './types';

/** Anything that signs as a DID: a `Signer` or an `AgentIdentity`. */
export interface ReplicaParent {
  readonly did?: string;
  getDid?(): string;
  sign(opts: { intent: Intent; validSeconds?: number; postQuantum?: boolean }): Promise<VouchCredential>;
}

export interface ReplicaOptions {
  /** What the replica may do (no more than the parent may). */
  action: string;
  target: string;
  resource: string;
  /** The replica's Signer; a fresh did:key identity when left out. */
  replica?: Signer;
  /** How long the grant lasts, in seconds (default one day). */
  validSeconds?: number;
  /**
   * Sign the grant with both proofs, Ed25519 and ML-DSA (the default).
   * `false` signs it with the Ed25519 proof alone.
   */
  postQuantum?: boolean;
}

function didOf(signer: ReplicaParent | Signer): string {
  const s = signer as ReplicaParent;
  const did = typeof s.getDid === 'function' ? s.getDid() : s.did;
  if (typeof did !== 'string' || !did) throw new Error('the parent must be a Signer or an AgentIdentity with a DID');
  return did;
}

/**
 * Make a replica identity of `parent` and the grant it acts under. The replica
 * signs its credentials with the grant as `parentCredential`, so each carries
 * the one link parent -> replica.
 *
 * @throws Error the replica has the parent's own DID, or a field is missing.
 */
export async function issueReplicaIdentity(
  parent: ReplicaParent,
  options: ReplicaOptions,
): Promise<{ replica: Signer; grant: VouchCredential }> {
  for (const name of ['action', 'target', 'resource'] as const) {
    if (typeof options[name] !== 'string' || !options[name]) {
      throw new Error(`issueReplicaIdentity needs ${name}`);
    }
  }
  const parentDid = didOf(parent);
  let replica = options.replica;
  if (replica === undefined) {
    // A new replica holds an ML-DSA key too, so it signs with both proofs by default.
    const identity = await generateIdentity();
    replica = Signer.fromKeypair({ ...identity, did: `did:key:${identity.publicKeyMultikey}` });
  }
  const replicaDid = replica.getDid();
  if (replicaDid === parentDid) throw new Error('a replica needs a DID of its own');
  // The parent's own word, so an AgentIdentity signs it as its Signer does.
  const own = ((parent as { signer?: ReplicaParent }).signer ?? parent) as ReplicaParent;
  const grant = await own.sign({
    intent: {
      action: options.action,
      target: options.target,
      resource: options.resource,
      delegatee: replicaDid,
      [REPLICA_OF]: parentDid,
    },
    validSeconds: options.validSeconds ?? 86400,
    postQuantum: signsPostQuantum(options.postQuantum),
  });
  return { replica, grant };
}
