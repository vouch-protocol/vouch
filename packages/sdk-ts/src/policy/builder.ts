/**
 * Rules written in code, in place of a `vouch-policy.json`: {@link Rules}.
 *
 * `Rules` writes the document a policy file would hold, and reads it with the
 * loader the file goes through, so it is checked the same way and a mistake
 * gives the same message. Mirrors vouch/policy/_builder.py.
 */

import {
  type AuditPolicy,
  PolicyError,
  keepPolicyText,
  parsePolicyText,
  policyFromObject,
  type HeartbeatPolicy,
  type Policy,
  type RoboticsPolicy,
  type SigningPolicy,
  type TrustPolicy,
} from './index';
import { ANY, type RuleSet } from './rules';
import { MAX_DEPTH } from './strict-json';

/** Where an error in a `Rules` says it was found, as a file's name would. */
const SOURCE = '<rules>';

type Obj = Record<string, unknown>;

/** What `new Rules(...)` takes: the parts of a policy that are not rules. */
export interface RulesOptions {
  /** The name callers sign for. A rule takes it when it names none. An MCP server's is its name. */
  target?: string;
  /**
   * Who may start a chain of grants (the policy's `trust.roots`): one DID, or a
   * list. A bare domain is short for its did:web. An empty list trusts nobody.
   */
  trustedRoot?: string | readonly string[];
  /** Another name for `trustedRoot`. Use one of the two. */
  trustedRoots?: string | readonly string[];
  /** Who may call on their own, with no grant (the policy's `trust.issuers`). */
  issuers?: readonly string[];
  /** Any other part of a policy, as the file writes it. */
  trust?: object;
  credential?: object;
  checks?: object;
  freshness?: object;
  network?: object;
  heartbeat?: object;
  signing?: object;
  robotics?: object;
  /** Where a guard records each decision: `false`, or `{ file?, required? }` (see the policy file's `audit`). */
  audit?: boolean | { file?: string; required?: boolean };
  description?: string;
}

/** What one rule says beside its action. */
export interface RuleOptions {
  /** What the action may act on: a pattern such as `reports/**` (any depth) or `reports/*` (one level). */
  resource: string;
  // `except?: string[]`, for what the rule leaves out, goes here once the loader
  // reads it. `allow` passes it on as it is, so until then it is refused as in
  // a file.
  /** The target, when it is not the one the rules were given. */
  target?: string;
  /** Whose calls the rule is for. Default `'*'`: every caller the policy trusts. */
  did?: string;
  tier?: 'routine' | 'sensitive' | 'critical';
  /** A name for the rule, shown in each decision it makes. */
  id?: string;
}

/**
 * Allow rules written in code. Use them wherever a policy is taken:
 * `new Guard(rules)`, and `policy: rules` on a guarded MCP server.
 *
 * Nothing is allowed by default. Each {@link Rules.allow} adds one rule and
 * gives new `Rules`; the ones it was called on do not change.
 *
 * @example
 * ```ts
 * import { AgentIdentity, Guard, Rules } from '@vouch-protocol-official/sdk';
 *
 * const boss = await AgentIdentity.create(undefined, { persist: false });
 * const guard = new Guard(
 *   new Rules({ target: 'crm', trustedRoot: boss.did })
 *     .allow('read_customer', { resource: 'customers/**' })
 *     .allow('send_email', { resource: 'mail/**', tier: 'sensitive' }),
 * );
 * const credential = await boss.sign({ action: 'read_customer', target: 'crm', resource: 'customers/7' });
 * const decision = await guard.check(credential, { action: 'read_customer', resource: 'customers/7' });
 * console.log(decision.allowed); // true
 * ```
 */
export class Rules implements Policy {
  readonly version!: 1;
  readonly target?: string;
  readonly trust!: TrustPolicy;
  readonly credential!: Policy['credential'];
  readonly checks!: Policy['checks'];
  readonly rules!: RuleSet;
  readonly freshness!: Policy['freshness'];
  readonly network!: Policy['network'];
  readonly heartbeat!: HeartbeatPolicy;
  readonly signing!: SigningPolicy;
  readonly robotics!: RoboticsPolicy;
  readonly audit!: AuditPolicy;
  readonly source!: string;

  /** The document, as JSON text, so that nothing can change it. */
  readonly #text: string;

  /**
   * @throws PolicyError what is given is not part of a usable policy.
   * @throws TypeError the trusted root is given under both names, something in
   *   `trust` is given twice, or `rules` is given here (use `allow`).
   */
  constructor(options: RulesOptions = {}) {
    // `allow` hands over a finished document; nobody else can make one.
    const document = options instanceof Finished ? options.document : start(options);
    this.#text = plainText(document);
    const { document: read, problems } = parsePolicyText(new TextEncoder().encode(this.#text), SOURCE);
    Object.assign(this, policyFromObject(read, { source: SOURCE, problems }));
    keepPolicyText(this, this.#text);
    Object.freeze(this);
  }

  /**
   * New `Rules` that also allow `action` (or any, with `'*'`) on `resource`.
   *
   * @throws PolicyError the rule is not one the policy file would load, with
   *   the file's message.
   */
  allow(action: string, options: RuleOptions): Rules {
    const given = (options ?? {}) as unknown as Obj;
    if (Object.prototype.hasOwnProperty.call(given, 'action')) throw new TypeError('the action is given twice');
    // A did that is there with no value is refused below: it must not turn into every caller.
    const did = Object.prototype.hasOwnProperty.call(given, 'did') ? given.did : ANY;
    const entry: Obj = { action };
    for (const [key, value] of Object.entries(given)) if (key !== 'did') entry[key] = value;
    const document = this.toJSON() as { rules: { did: unknown; allow: Obj[] }[] };
    const last = document.rules[document.rules.length - 1];
    if (last !== undefined && last.did === did) last.allow.push(entry);
    else document.rules.push({ did, allow: [entry] });
    return new Rules(new Finished(document) as RulesOptions);
  }

  /**
   * The policy document these rules are. `JSON.stringify(rules)` writes the
   * file: save it as `vouch-policy.json` when the rules outgrow the code.
   */
  toJSON(): Record<string, unknown> {
    return JSON.parse(this.#text) as Record<string, unknown>;
  }
}

/** A whole document, on its way from `allow` to the constructor. */
class Finished {
  constructor(readonly document: Obj) {}
}

/** The document for the options `new Rules` was given, with no rule in it. */
function start(options: RulesOptions): Obj {
  const { trustedRoot, trustedRoots, issuers, ...sections } = (options ?? {}) as Obj;
  if (sections.rules !== undefined) throw new TypeError('add rules with .allow(...), one at a time');
  if (trustedRoot !== undefined && trustedRoots !== undefined) {
    throw new TypeError('name the trusted root once, as trustedRoot or trustedRoots, not both');
  }
  const root = trustedRoot === undefined ? trustedRoots : trustedRoot;
  const document: Obj = { version: 1, ...sections, rules: [] };
  const named: [string, unknown][] = [
    ['roots', typeof root === 'string' ? [root] : root],
    ['issuers', issuers],
  ];
  for (const [key, value] of named) {
    if (value === undefined) continue;
    const trust = document.trust ?? {};
    // A trust that is no object is refused by the loader.
    if (typeof trust !== 'object' || Array.isArray(trust)) continue;
    if ((trust as Obj)[key] !== undefined) throw new TypeError(`trust.${key} is given twice`);
    document.trust = { ...trust, [key]: value };
  }
  return document;
}

/**
 * `document` as the JSON text of a policy file. A value no file could hold
 * (NaN, a function, a Date, a Map, half of a Unicode character) is refused.
 * A member that is `undefined` was not given, so it is left out.
 */
function plainText(document: Obj): string {
  const refuse = (what: string): never => {
    throw new PolicyError(`${SOURCE}: holds a value a policy file cannot hold (${what})`);
  };
  const text = (value: string): string => {
    if (/\p{Surrogate}/u.test(value)) {
      throw new PolicyError(
        `${SOURCE}: holds half of a Unicode character (a lone surrogate), which a policy file cannot hold`,
      );
    }
    return JSON.stringify(value);
  };
  const write = (value: unknown, depth: number): string => {
    if (typeof value === 'string') return text(value);
    if (value === null || typeof value === 'boolean') return String(value);
    if (typeof value === 'number') return Number.isFinite(value) ? JSON.stringify(value) : refuse(String(value));
    if (typeof value !== 'object') return refuse(value === undefined ? 'undefined' : `a ${typeof value}`);
    // Deeper than any file is read, or an object inside itself.
    if (depth > MAX_DEPTH) throw new PolicyError(`${SOURCE}: nested more than ${MAX_DEPTH} levels`);
    if (Array.isArray(value)) return `[${Array.from(value, (item) => write(item, depth + 1)).join(',')}]`;
    const proto: unknown = Object.getPrototypeOf(value);
    if (proto !== null && Object.getPrototypeOf(proto) !== null) return refuse('an object that is not a plain one');
    const members = Object.entries(value).filter(([, item]) => item !== undefined);
    return `{${members.map(([key, item]) => `${text(key)}:${write(item, depth + 1)}`).join(',')}}`;
  };
  return write(document, 1);
}
