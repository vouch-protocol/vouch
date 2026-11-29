/**
 * The protection behind `McpServer` and `protect`.
 *
 * One place decides whether a tool call may run. Everything else in this
 * package is plumbing that routes calls through here.
 *
 * Faithful port of vouch/mcp/_guard.py. The five steps, in order, all before
 * the tool body:
 *
 * 1. Locate the credential.
 * 2. Verify it (proof, issuer binding, purpose, validity window).
 * 3. Confirm the issuer is trusted.
 * 4. Confirm the credential's intent is *this* call, not a similar one.
 * 5. Ask Shield.
 *
 * Any failure refuses. No exception reaches the tool body, and no partial
 * success lets it run.
 */

import { readFileSync } from 'node:fs';

import {
  RuleSet,
  Verifier,
  canonicalizeToString,
  parseRules,
} from '@vouch-protocol-official/sdk';
import { parse as parseYaml } from 'yaml';

/** The tool argument carrying the credential. */
export const CREDENTIAL_ARG = 'credential';

/** Raised when a protected server is not configured to protect anything. */
export class VouchMcpConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VouchMcpConfigError';
  }
}

/** A structured refusal. Carried on the error a refused call throws. */
export interface Refusal {
  reason: string;
  tool: string;
  detail?: string;
}

export function refusalPayload(refusal: Refusal): Record<string, unknown> {
  const out: Record<string, unknown> = {
    error: 'refused',
    reason: refusal.reason,
    tool: refusal.tool,
  };
  if (refusal.detail) out.detail = refusal.detail;
  return out;
}

/** Configuration for a protected server. Read from the environment. */
export interface GuardConfig {
  rulesPath: string;
  trustedIssuers: Set<string>;
  target: string;
}

export interface GuardOptions {
  rulesPath?: string;
  trustedIssuers?: string[] | string;
  target?: string;
  env?: Record<string, string | undefined>;
}

/** Build configuration from the environment. Throws rather than starting unprotected. */
export function guardConfigFrom(serverName: string, options: GuardOptions = {}): GuardConfig {
  const env = options.env ?? process.env;

  const rulesPath = options.rulesPath ?? env.VOUCH_RULES;
  if (!rulesPath) {
    throw new VouchMcpConfigError(
      'VOUCH_RULES is not set. A Vouch-protected MCP server needs a Shield rules ' +
        'file to know what it may do. Point VOUCH_RULES at one, or pass rulesPath. ' +
        'Refusing to start unprotected.',
    );
  }

  const rawIssuers = options.trustedIssuers ?? env.VOUCH_TRUSTED_ISSUERS ?? '';
  const list = Array.isArray(rawIssuers) ? rawIssuers : rawIssuers.split(',');
  const trustedIssuers = new Set(list.map((d) => d.trim()).filter((d) => d.length > 0));
  if (trustedIssuers.size === 0) {
    throw new VouchMcpConfigError(
      'VOUCH_TRUSTED_ISSUERS is not set. Without it no credential can be accepted, ' +
        'so every call would be refused. Set it to a comma-separated list of DIDs. ' +
        'Refusing to start unprotected.',
    );
  }

  return {
    rulesPath,
    trustedIssuers,
    target: options.target ?? env.VOUCH_TARGET ?? serverName,
  };
}

/**
 * The resource string this call binds to.
 *
 * Default is the JCS canonicalisation of the whole argument object, so a
 * credential authorises exactly one call with exactly these arguments. A tool
 * that opts into `resource` is deliberately loosening that.
 */
export function computeResource(
  args: Record<string, unknown>,
  resourceFn?: (args: Record<string, unknown>) => string,
): string {
  const payload: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(args)) {
    if (key !== CREDENTIAL_ARG) payload[key] = value;
  }
  if (resourceFn) {
    const value = resourceFn(payload);
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error('the resource callback must return a non-empty string');
    }
    return value;
  }
  return canonicalizeToString(payload);
}

/** Decides whether one tool call may run. */
export class ToolGuard {
  readonly config: GuardConfig;
  readonly rules: RuleSet;
  private readonly verifier: Verifier;

  constructor(config: GuardConfig, rules?: RuleSet) {
    this.config = config;
    this.rules = rules ?? loadRulesFromFile(config.rulesPath);
    this.verifier = new Verifier();

    if (!this.rules.ok) {
      // Loud, but still deny-all rather than a crash: a running server that
      // refuses everything is easier to diagnose than one that will not start,
      // and it cannot be mistaken for a permissive one.
      // eslint-disable-next-line no-console
      console.error(
        `Vouch: rules did not load (${this.rules.malformedReason}). Every call will be refused.`,
      );
    }
  }

  /**
   * Return undefined if the call may run, or a Refusal if it may not.
   *
   * Emits exactly one structured decision line, whichever way it goes, so an
   * operator can read the server's behaviour from stderr.
   */
  async check(
    toolName: string,
    args: Record<string, unknown>,
    resourceFn?: (args: Record<string, unknown>) => string,
  ): Promise<Refusal | undefined> {
    const { refusal, did, resource } = await this.decide(toolName, args, resourceFn);
    const verdict = refusal ? 'DENY ' : 'ALLOW';
    const detail = refusal ? `${refusal.reason}${refusal.detail ? ` (${refusal.detail})` : ''}` : '';
    // eslint-disable-next-line no-console
    console.error(`${verdict}  ${did}  ${toolName}  ${resource}  ${detail}`.trimEnd());
    return refusal;
  }

  private async decide(
    toolName: string,
    args: Record<string, unknown>,
    resourceFn?: (args: Record<string, unknown>) => string,
  ): Promise<{ refusal?: Refusal; did: string; resource: string }> {
    let did = '-';
    let resource = '-';
    try {
      resource = computeResource(args, resourceFn);
    } catch {
      resource = '-';
    }

    // 1. Locate and parse the credential.
    const raw = args[CREDENTIAL_ARG];
    if (raw === undefined || raw === null || raw === '') {
      return { refusal: { reason: 'no credential', tool: toolName }, did, resource };
    }
    let credential: Record<string, unknown>;
    if (typeof raw === 'string') {
      try {
        credential = JSON.parse(raw) as Record<string, unknown>;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return {
          refusal: { reason: 'no credential', tool: toolName, detail: `not valid JSON: ${message}` },
          did,
          resource,
        };
      }
    } else if (typeof raw === 'object') {
      credential = raw as Record<string, unknown>;
    } else {
      return {
        refusal: {
          reason: 'no credential',
          tool: toolName,
          detail: 'credential must be a JSON object',
        },
        did,
        resource,
      };
    }

    // 2. Trusted issuer, read from the credential before anything is fetched
    //    or marked as used. The claim only narrows: step 4 confirms the
    //    verified issuer is the same.
    const claimed = claimedIssuer(credential);
    if (claimed === undefined) {
      return { refusal: { reason: 'credential did not verify', tool: toolName, detail: 'no issuer' }, did, resource };
    }
    did = printable(claimed);
    if (!this.config.trustedIssuers.has(claimed)) {
      return { refusal: { reason: 'untrusted issuer', tool: toolName, detail: did }, did, resource };
    }

    // 3. The credential must be for *this* call. A credential for
    //    read_file reports/q3.txt must not authorise reports/q4.txt. The
    //    claimed intent and the rules are checked before verification, so a
    //    presentation to the wrong call is refused without the replay store
    //    remembering the credential (it stays usable for the call it was made
    //    for). Step 4 asks the same questions again on the verified values.
    let expectedResource: string;
    try {
      expectedResource = computeResource(args, resourceFn);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        refusal: { reason: 'credential does not match request', tool: toolName, detail: message },
        did,
        resource,
      };
    }
    const subject = credential.credentialSubject;
    const claimedIntent =
      subject && typeof subject === 'object' && !Array.isArray(subject)
        ? (subject as Record<string, unknown>).intent
        : undefined;
    let mismatch = this.intentMismatch(claimedIntent, toolName, expectedResource);
    if (mismatch) return { refusal: mismatch, did, resource };
    let decision = this.rules.check(claimed, toolName, this.config.target, expectedResource);
    if (!decision.allow) {
      return { refusal: { reason: decision.reason, tool: toolName }, did, resource };
    }

    // 4. Verify it: proof, issuer binding, proof purpose, validity window, and
    //    that this verifier has not accepted the same credential before.
    const result = await this.verifier.checkVouchCredential(credential);
    if (!result.isValid || !result.passport) {
      return {
        refusal: {
          reason: 'credential did not verify',
          tool: toolName,
          detail: result.error ?? 'signature, issuer binding, or validity window failed',
        },
        did,
        resource,
      };
    }
    const passport = result.passport as { issuer?: string; intent?: Record<string, unknown> };
    if (passport.issuer !== claimed) {
      return {
        refusal: { reason: 'credential did not verify', tool: toolName, detail: 'issuer binding failed' },
        did,
        resource,
      };
    }
    mismatch = this.intentMismatch(passport.intent, toolName, expectedResource);
    if (mismatch) return { refusal: mismatch, did, resource };

    // 5. Shield, on the verified values.
    decision = this.rules.check(passport.issuer, toolName, this.config.target, expectedResource);
    if (!decision.allow) {
      return { refusal: { reason: decision.reason, tool: toolName }, did, resource };
    }

    return { did, resource };
  }

  /** A refusal when `intent` is not exactly this call, else undefined. */
  private intentMismatch(intent: unknown, toolName: string, expectedResource: string): Refusal | undefined {
    const fields =
      intent && typeof intent === 'object' && !Array.isArray(intent) ? (intent as Record<string, unknown>) : {};
    if (fields.action !== toolName) {
      return {
        reason: 'credential does not match request',
        tool: toolName,
        detail: `intent.action is ${short(fields.action)}, called ${JSON.stringify(toolName)}`,
      };
    }
    if (fields.target !== this.config.target) {
      return {
        reason: 'credential does not match request',
        tool: toolName,
        detail: `intent.target is ${short(fields.target)}, this server is ${JSON.stringify(this.config.target)}`,
      };
    }
    if (fields.resource !== expectedResource) {
      return {
        reason: 'credential does not match request',
        tool: toolName,
        detail: 'intent.resource does not match these arguments',
      };
    }
    return undefined;
  }
}

/** The issuer a credential claims (a string, or an object's id), unverified. */
function claimedIssuer(credential: Record<string, unknown>): string | undefined {
  let issuer = credential.issuer;
  if (issuer && typeof issuer === 'object' && !Array.isArray(issuer)) {
    issuer = (issuer as Record<string, unknown>).id;
  }
  return typeof issuer === 'string' && issuer.length > 0 ? issuer : undefined;
}

/** `value` for a log line or refusal detail, or '-' if it is not a plain DID-like string. */
function printable(value: string): string {
  return /^[\x21-\x7e]{1,512}$/.test(value) ? value : '-';
}

/** A bounded rendering of an unverified value, for a refusal detail. */
function short(value: unknown): string {
  let text: string;
  try {
    text = JSON.stringify(value) ?? String(value);
  } catch {
    text = String(value);
  }
  return text.length <= 80 ? text : `${text.slice(0, 77)}...`;
}

/** Read a rules file from disk. Node only; a bad file denies everything. */
export function loadRulesFromFile(path: string): RuleSet {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return parseRules('', `rules file could not be read: ${path}: ${message}`);
  }
  return parseRules(text, path, parseYaml);
}
