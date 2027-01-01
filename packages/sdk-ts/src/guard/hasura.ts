/**
 * Hasura adapter: the decision behind the auth webhook Hasura GraphQL Engine
 * calls per request. Mirrors vouch/guard/hasura.py. Serve it with any HTTP
 * framework: 200 and the session variables on success, else 401 and the body.
 *
 * The credential comes in the `Vouch-Credential` header, sent once. It must
 * name the action `hasura.request` and the configured resource.
 */

import { createHash } from 'node:crypto';

import { PolicyError } from '../policy';
import { parsePyJson, pyJsonDumps } from '../pycompat';
import { normalizeRoot } from '../trusted-roots';
import { Guard } from './engine';

/** The action every credential for the webhook names. */
export const HASURA_ACTION = 'hasura.request';

/** Request headers: an object, a `Headers`, or (name, value) pairs, one pair per line. */
export type HasuraHeaders =
  | Record<string, unknown>
  | Array<[string, unknown]>
  | { entries(): Iterable<[string, unknown]> };

/** How a verified issuer maps to a Hasura role. In each map the first entry that fits counts. */
export interface RoleMapping {
  /** An exact DID to a role. */
  didRoles?: Record<string, string>;
  /** An organisation DID (a bare domain means its did:web) to a role. Exact DIDs only. */
  orgRoles?: Record<string, string>;
  /** A DID prefix you write (whole labels: a missing trailing ":" is added) to a role. */
  orgPrefixRoles?: Record<string, string>;
  /** The role otherwise (default `agent_minimal`). */
  defaultRole?: string;
  /** The role of any issuer acting through a delegation chain (default `agent_delegated`). */
  delegatedRole?: string;
}

export interface HasuraWebhookOptions {
  /** The GraphQL endpoint URL the agents sign for. */
  resource: string;
  roles?: RoleMapping;
  /** The request header that carries the credential (default `Vouch-Credential`). */
  header?: string;
}

type Obj = Record<string, unknown>;

function orgDid(org: string): string | undefined {
  try {
    return normalizeRoot(org);
  } catch {
    return undefined;
  }
}

function roleOf(config: RoleMapping, issuer: string, delegated: boolean): string {
  const byDid = config.didRoles ?? {};
  if (Object.prototype.hasOwnProperty.call(byDid, issuer)) return byDid[issuer];
  if (delegated) return config.delegatedRole ?? 'agent_delegated';
  for (const [org, role] of Object.entries(config.orgRoles ?? {})) if (orgDid(org) === issuer) return role;
  for (const [written, role] of Object.entries(config.orgPrefixRoles ?? {})) {
    const prefix = written.endsWith(':') ? written : `${written}:`;
    if (prefix.startsWith('did:') && issuer.startsWith(prefix)) return role;
  }
  return config.defaultRole ?? 'agent_minimal';
}

/**
 * The session variables for a verified credential. The issuer's own
 * reputationScore is not passed on: nothing checks it.
 *
 * @internal
 */
export function sessionVars(roles: RoleMapping, passport: Obj): Record<string, string> {
  const chain = (passport.delegationChain ?? []) as Array<{ issuer: string }>;
  const issuer = passport.issuer as string;
  const session: Record<string, string> = {
    'X-Hasura-Role': roleOf(roles, issuer, chain.length > 0),
    'X-Hasura-User-Id': issuer,
  };
  if (chain.length > 0) {
    session['X-Hasura-Vouch-Delegation-Depth'] = String(chain.length);
    session['X-Hasura-Vouch-Root-Issuer'] = chain[0].issuer;
  }
  // A row rule on X-Hasura-User-Id can ask for a caller whose keys this server
  // knows itself: this variable is then absent.
  if (typeof passport.keyNamedBy === 'string') session['X-Hasura-Vouch-Key-Named-By'] = passport.keyNamedBy;
  const intent = passport.intent;
  if (intent && Object.keys(intent as Obj).length > 0) {
    const text = pyJsonDumps(intent, { sortKeys: true });
    session['X-Hasura-Vouch-Intent'] = createHash('sha256').update(text).digest('hex').slice(0, 16);
  }
  return session;
}

/** Every line of the header, joined with ", " as web servers join them. */
function headerValue(headers: HasuraHeaders, name: string): unknown {
  const entries = (headers as { entries?: unknown }).entries;
  const lines: Array<[string, unknown]> = Array.isArray(headers)
    ? headers
    : typeof entries === 'function'
      ? [...(headers as { entries(): Iterable<[string, unknown]> }).entries()]
      : Object.entries(headers).flatMap(([key, value]) =>
          value === undefined ? [] : (Array.isArray(value) ? value : [value]).map((v): [string, unknown] => [key, v]),
        );
  const given = lines.filter(([key]) => typeof key === 'string' && key.toLowerCase() === name).map(([, v]) => v);
  return given.length > 1 ? given.map(String).join(', ') : given[0];
}

/** The intent as it was written, so that 5 and 5.0 give the digests the Python webhook gives. */
function writtenIntent(credential: unknown): unknown {
  if (typeof credential !== 'string') return undefined;
  try {
    const subject = (parsePyJson(credential) as Obj).credentialSubject as Obj;
    return subject.intent;
  } catch {
    return undefined;
  }
}

/**
 * The Hasura auth webhook over one Guard.
 *
 * @example
 * ```ts
 * import { AgentIdentity, Guard, HasuraWebhook, policyFromObject } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const resource = 'https://api.acme.com/v1/graphql';
 * const guard = new Guard(policyFromObject({
 *   version: 1,
 *   target: 'graphql',
 *   trust: { issuers: [agent.did] },
 *   rules: [{ did: agent.did, allow: [{ action: 'hasura.request', resource }] }],
 * }));
 * const webhook = new HasuraWebhook(guard, { resource });
 * const credential = await agent.sign({ intent: { action: 'hasura.request', target: 'graphql', resource } });
 * const [ok, body] = await webhook.authenticate({ 'vouch-credential': JSON.stringify(credential) });
 * console.log(ok, body['X-Hasura-Role']); // true agent_minimal
 * ```
 */
export class HasuraWebhook {
  private readonly resource: string;
  private readonly roles: RoleMapping;
  private readonly header: string;

  /** @param guard the guard that decides; undefined reads the policy file. */
  constructor(
    private readonly guard: Guard = new Guard(),
    options: HasuraWebhookOptions,
  ) {
    if (!(guard instanceof Guard)) throw new TypeError('HasuraWebhook takes a Guard');
    if (guard.policy.target === undefined) {
      const { source } = guard.policy;
      throw new PolicyError(
        `the policy does not say what callers sign for: add "target": "billing-api" (the name of your service) to ${source.startsWith('<') ? 'it' : source}`,
      );
    }
    const resource = options?.resource;
    if (typeof resource !== 'string' || !resource) {
      throw new PolicyError('HasuraWebhook needs resource=: the GraphQL endpoint URL agents sign for');
    }
    this.resource = resource;
    this.roles = options.roles ?? {};
    this.header = (options.header ?? 'Vouch-Credential').toLowerCase();
  }

  /** Decide one request: `[true, session variables]` or `[false, { error: reason }]`. */
  async authenticate(headers: HasuraHeaders): Promise<[boolean, Record<string, string>]> {
    const credential = headerValue(headers, this.header);
    const decision = await this.guard.check(credential, {
      action: HASURA_ACTION,
      resource: this.resource,
      transport: 'hasura',
      logResource: this.resource,
      // A role for one DID is for that agent alone.
      callersByName: Object.keys(this.roles.didRoles ?? {}),
    });
    if (!decision.allowed) return [false, { error: decision.reason as string }];
    const passport = decision.passport!;
    const intent = writtenIntent(credential) ?? passport.intent;
    return [true, sessionVars(this.roles, { ...passport, intent })];
  }
}
