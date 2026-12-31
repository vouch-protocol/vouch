/**
 * Replica identities: one DID per running copy of an agent.
 *
 * A port of `vouch/delegation/replica.py`. Session lineage keeps one live
 * heartbeat session per agent DID, so two running copies of one agent cannot
 * both hold a session under one DID. Each copy gets its own DID instead: the
 * parent agent issues it a replica grant, an ordinary delegation grant that
 * names the replica as its delegatee and carries `replicaOf` (the parent's
 * DID). Without a job card, a replica cannot hand its authority on: every
 * verifier refuses a chain that goes on past a replica grant
 * (`replica_chain_too_long`). Under a job card, a replica may sign ordinary
 * helper grants (no wider than itself, counted against the card's limits and
 * stopped by its stop like any helper), but never another replica grant, and
 * nor may any helper below it. The rule is the Rust core's.
 */

import { AgentIdentity, heldChainOf, holdChain } from './agent';
import { REPLICA_OF, delegateeMembers, grantChain } from './grant-chain';
import { grantFor, grantedIntent, signChecked } from './operator-grant';
import { signsPostQuantum } from './pq-defaults';
import type { Signer } from './signer';
import type { Intent, SignOptions } from './types';
import type { VouchCredential } from './vc';

/** Anything that signs as a DID: a `Signer` or an `AgentIdentity`. */
export interface ReplicaParent {
  readonly did?: string;
  getDid?(): string;
  sign(opts: SignOptions): Promise<VouchCredential>;
}

export interface ReplicaOptions {
  /**
   * What the replica may do (no more than the parent may). Under a grant the
   * parent holds, each one left out is the grant's own.
   */
  action?: string | string[];
  target?: string;
  resource?: string;
  /** The replica's AgentIdentity; a new did:key identity, kept in memory, when left out. */
  replica?: AgentIdentity;
  /** How long the grant lasts, in seconds (default one day). */
  validSeconds?: number;
  /**
   * Sign the grant with both proofs, Ed25519 and ML-DSA (the default).
   * `false` signs it with the Ed25519 proof alone.
   */
  postQuantum?: boolean;
  /**
   * The grant or grant chain the parent holds. Left out, it is the chain the
   * parent was made with (by `helper`), else the grant `VOUCH_GRANT` names.
   */
  parentCredential?: VouchCredential | VouchCredential[];
}

function didOf(signer: ReplicaParent | Signer): string {
  const s = signer as ReplicaParent;
  const did = typeof s.getDid === 'function' ? s.getDid() : s.did;
  if (typeof did !== 'string' || !did) throw new Error('the parent must be a Signer or an AgentIdentity with a DID');
  return did;
}

/** `value`, else the same field of the grant held. */
function inherited(value: string | undefined, name: 'target' | 'resource', held: unknown): string {
  if (value !== undefined) return value;
  const own = grantedIntent(held)[name];
  if (typeof own === 'string' && own) return own;
  throw new Error(`give ${name}, or pass the grant the parent holds, whose ${name} is used`);
}

/** The replica's action: the one given (a list is sorted and each name kept once), else the grant's own. */
function replicaAction(action: string | string[] | undefined, held: unknown): string | string[] {
  if (typeof action === 'string') return action;
  if (Array.isArray(action)) return [...new Set(action)].sort();
  const own = grantedIntent(held).action;
  if (typeof own === 'string' && own) return own;
  if (Array.isArray(own) && own.length > 0 && own.every((a) => typeof a === 'string')) return [...own] as string[];
  throw new Error('give action: the grant the parent holds names none');
}

/**
 * Make a replica identity of `parent` and the grant it acts under.
 *
 * The replica works under its grant from then on: `replica.sign(...)`,
 * `replica.signCall(...)` and, under a job card, `replica.helper(...)` need
 * no `parentCredential`. Under a grant the parent holds (`parentCredential`,
 * the chain it was made with, or the one `VOUCH_GRANT` names), the replica
 * grant is signed under it, so a replica of an agent with a job card works
 * under that card: its calls count against the same lines as the parent's.
 * Then `grant` is the whole chain, root first; else it is the one signed grant.
 *
 * @throws TypeError `replica` is not an AgentIdentity.
 * @throws Error the replica has the parent's own DID, a field is missing, or
 *   the parent may not hand this on (`replica_chain_too_long`).
 *
 * @example
 * ```ts
 * import { AgentIdentity, issueReplicaIdentity } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const { replica } = await issueReplicaIdentity(agent, { action: 'read', target: 'crm', resource: 'customers' });
 * // The copy signs under its grant, with no parentCredential.
 * const call = await replica.sign({ action: 'read', target: 'crm', resource: 'customers/7' });
 * console.log(call.issuer === replica.did); // true
 * ```
 */
export async function issueReplicaIdentity(
  parent: ReplicaParent,
  options: ReplicaOptions = {},
): Promise<{ replica: AgentIdentity; grant: VouchCredential | VouchCredential[] }> {
  const parentDid = didOf(parent);
  let replica = options.replica;
  if (replica === undefined) {
    replica = await AgentIdentity.create(undefined, { persist: false });
  } else if (!(replica instanceof AgentIdentity)) {
    throw new TypeError('replica takes an AgentIdentity (or leave it out for a new one)');
  }
  if (replica.did === parentDid) throw new Error('a replica needs a DID of its own');
  // The parent's own word, so an AgentIdentity signs it as its Signer does.
  const own = ((parent as { signer?: ReplicaParent }).signer ?? parent) as ReplicaParent;
  const given = options.parentCredential ?? (parent instanceof AgentIdentity ? heldChainOf(parent) : undefined);
  const under = await grantFor(own, given);
  if (under.parent === undefined) {
    for (const name of ['action', 'target', 'resource'] as const) {
      const value = options[name];
      if (value === undefined || value === '' || (Array.isArray(value) && value.length === 0)) {
        throw new Error(`issueReplicaIdentity needs ${name}, or the grant the parent holds`);
      }
    }
  }
  const postQuantum = signsPostQuantum(options.postQuantum);
  // The grant names the replica's post-quantum keys, so no server has to be
  // told of a copy made a moment ago. With one signature it names none: a
  // named key would ask for its proof.
  const intent: Record<string, unknown> = {
    action: under.parent === undefined ? options.action : replicaAction(options.action, under.parent),
    target: inherited(options.target, 'target', under.parent),
    resource: inherited(options.resource, 'resource', under.parent),
    ...delegateeMembers(postQuantum ? replica : replica.did),
    [REPLICA_OF]: parentDid,
  };
  const validSeconds = options.validSeconds ?? 86400;
  if (under.parent === undefined) {
    const grant = await signChecked(own, { intent: intent as unknown as Intent, validSeconds, postQuantum });
    holdChain(replica, [grant]);
    return { replica, grant };
  }
  let made: VouchCredential;
  try {
    made = await signChecked(
      own,
      { intent: intent as unknown as Intent, validSeconds, parentCredential: under.parent, postQuantum },
      under.parent,
    );
  } catch (error) {
    throw under.refusal(error);
  }
  const chain = grantChain(under.parent, made);
  holdChain(replica, chain);
  return { replica, grant: chain };
}
