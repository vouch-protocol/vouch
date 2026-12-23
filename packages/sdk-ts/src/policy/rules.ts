/**
 * Policy rules: action / target / resource, with globs on resource.
 *
 * Faithful port of vouch/policy/rules.py; the two MUST agree verdict for
 * verdict, and reason string for reason string, against
 * test-vectors/policy-rules/cases.json.
 *
 * A rule block's `did` may be `"*"` (any issuer the policy's trust section
 * accepted), and a rule's `action` or `target` may be `"*"` (any). Each rule
 * may carry a consequence `tier`.
 *
 * The rules match on the same three fields a Vouch Credential binds in
 * `credentialSubject.intent`. The policy asks the question the evidence
 * answers, so there is no translation step in between where authority can
 * quietly widen.
 *
 * Security posture: default-deny. A missing file, a malformed file, an unknown
 * key, an unparseable resource, or simply no matching rule all produce DENY.
 * There is no path through this module that turns a failure into an allow.
 *
 * Glob semantics on `resource` are segment based:
 *
 * - a **segment** is the text between `/` separators, so `reports/2026/q3.txt`
 *   has three;
 * - `*` matches exactly one segment and never crosses a `/`;
 * - `**` matches zero or more segments and does cross `/`;
 * - everything else is literal, including `.`;
 * - matching is case sensitive.
 *
 * A web address, an optional method word and a space, then a scheme and
 * `://` (`GET https://api.example/items?page=2`, as an HTTP guard writes a
 * request), is read as one:
 *
 * - its query or fragment, everything from the first `?` or `#`, is one piece.
 *   It stays on the segment before it (or is a segment of its own after a
 *   `/`), so `**` never reaches into it and its text never stands in for a
 *   segment. Inside it `*` still stops at a `/`;
 * - a `.` or `..` part in its path, or between slashes in its query or
 *   fragment, makes it unusable. Senders and servers clean a path before a
 *   request is made, so a real request has none.
 *
 * Anything else, such as `slack/#general`, is read as it always was: a `?` or
 * `#` is an ordinary character there. Such a name is unusable when it has a `.`
 * or `..` part after its first `?` or `#`, because read as a path or cut at that
 * `?` or `#` it leads to different places, or when it hides one anywhere behind
 * percent-encoding or a backslash.
 *
 * A resource with no `/` at all is one segment, which is what lets `public.*`
 * match a table name like `public.customers`.
 */

/** Stable, greppable reason strings. Callers branch on these, so they are API. */
export const ALLOWED = 'allowed';
export const REASON_UNKNOWN_DID = 'unknown did';
export const REASON_NO_MATCHING_RULE = 'no matching rule';
export const REASON_RESOURCE_OUTSIDE_SCOPE = 'resource outside scope';
export const REASON_INVALID_RESOURCE = 'invalid resource';
export const REASON_MALFORMED_RULES = 'malformed rules';

/** A pattern deeper than this is past legible. */
const MAX_PATTERN_SEGMENTS = 64;

const RULE_KEYS = new Set(['id', 'action', 'target', 'resource', 'tier']);

/** The wildcard a rule block's did, or a rule's action or target, may take. */
export const ANY = '*';

/** The consequence tiers a rule may name. */
export const TIERS = ['routine', 'sensitive', 'critical'] as const;

/** Raised when a rules document cannot be loaded. */
export class RuleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RuleError';
  }
}

/** The rules' answer for one call. `allow` is the whole answer. */
export interface RuleDecision {
  allow: boolean;
  reason: string;
  ruleId?: string;
  tier?: string;
}

/** One allow entry. `action` and `target` match exactly (or `*`); `resource` globs. */
export interface Rule {
  action: string;
  target: string;
  resource: string;
  id: string;
  tier?: string;
}

// ---------------------------------------------------------------------------
// Normalisation
// ---------------------------------------------------------------------------

function hasControlChars(value: string): boolean {
  for (const ch of value) {
    const code = ch.codePointAt(0) as number;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

/**
 * The start of a web address: an optional method word and a space, then a
 * scheme and `://`, as an HTTP guard writes the resource of a request.
 */
const URL_START = /^(?:[A-Za-z]+ )?[A-Za-z][A-Za-z0-9+.-]*:\/\//;

/** The patterns already warned about, so each warning shows once. */
const warned = new Set<string>();

/** How long the `METHOD scheme://` start of a web address is, or 0 for anything else. */
function urlStart(value: string): number {
  const match = URL_START.exec(value);
  return match ? match[0].length : 0;
}

/**
 * `[path part, tail]`: the tail is everything from the first `?` or `#`, the
 * query or fragment, and is empty when there is none.
 */
function splitTail(value: string): [string, string] {
  const at = value.search(/[?#]/);
  return at < 0 ? [value, ''] : [value.slice(0, at), value.slice(at)];
}

/** A web address as `[start, path, path segments, tail]`. */
function urlParts(value: string): [string, string, string[], string] {
  const start = urlStart(value);
  const [path, tail] = splitTail(value.slice(start));
  return [value.slice(0, start), path, path.split('/').filter((s) => s !== ''), tail];
}

/**
 * True when a query or fragment holds a `.` or `..` part between `/` or `\`.
 * `?v=1.2` holds none.
 */
function tailHasADotPart(tail: string): boolean {
  return tail.split(/[/\\]/).some((piece) => piece === '.' || piece === '..');
}

/**
 * The normalised form of a web address: its start, its path segments, then the
 * tail as it was written, after a `/` when one stood before it.
 */
function joinUrl(start: string, path: string, parts: string[], tail: string): string {
  const slash = tail !== '' && parts.length > 0 && path.endsWith('/') ? '/' : '';
  return start + parts.join('/') + slash + tail;
}

/**
 * The segments of a normalised resource or pattern. In a web address the tail
 * is never split: it stays on the segment before it, or is a segment of its
 * own after a `/`. Anything else splits at every `/`.
 */
function segmentsOf(value: string): string[] {
  if (urlStart(value) === 0) return value.split('/');
  const [path, tail] = splitTail(value);
  const segments = path.split('/').filter((s) => s !== '');
  if (tail !== '') {
    if (segments.length > 0 && !path.endsWith('/')) segments[segments.length - 1] += tail;
    else segments.push(tail);
  }
  return segments;
}

/**
 * True when a `.` or `..` segment only shows once a server decodes it, such as
 * `%2e%2e/`, `..%2f` or `..\`. In a web address only the path part counts: its
 * query is not a path. Any other name counts whole, split at every `/`, `?`
 * and `#`, so a hidden one is found wherever it sits.
 */
function hidesAClimb(value: string): boolean {
  const segments = urlStart(value) > 0 ? splitTail(value)[0].split('/') : value.split(/[/?#]/);
  return segments.some((segment) => {
    const shown = segment.replace(/\\|%2[ef]|%5c/gi, (m) => (m.toLowerCase() === '%2e' ? '.' : '/'));
    return shown !== segment && shown.split('/').some((piece) => piece === '.' || piece === '..');
  });
}

/**
 * Normalise a resource string for matching, or return null if unusable.
 *
 * Lexical only: no filesystem access and no symlink resolution, because this is
 * a policy string rather than a path on disk. A server that maps a resource
 * onto a real path MUST additionally confine that path to its own root;
 * symlinks are outside what this can see.
 *
 * A web address keeps its query or fragment, from the first `?` or `#`, as it
 * was written, and its path has no `.` or `..` part to resolve.
 *
 * Returns null (meaning "invalid, deny") for a non-string, an empty string,
 * control characters, a path that climbs above its root, a `.` or `..`
 * segment written so that only a server that decodes it would see it, a `.` or
 * `..` part between slashes after the first `?` or `#`, or a web address with a
 * `.` or `..` part in its path.
 */
export function normalizeResource(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  if (hasControlChars(value) || hidesAClimb(value)) return null;
  if (tailHasADotPart(splitTail(value)[1])) return null;
  if (urlStart(value) > 0) {
    const [start, path, parts, tail] = urlParts(value);
    if (parts.some((part) => part === '.' || part === '..')) return null;
    return joinUrl(start, path, parts, tail);
  }

  const parts: string[] = [];
  for (const segment of value.split('/')) {
    // Empty segments come from a leading '/', a trailing '/', or '//'.
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (parts.length > 0) {
        parts.pop();
      } else {
        // Climbed above the root. Refuse rather than clamping to it, so
        // 'reports/../..' can never be read as 'reports'.
        return null;
      }
      continue;
    }
    parts.push(segment);
  }

  if (parts.length === 0) return null;
  return parts.join('/');
}

/**
 * Normalise a rule's resource pattern. Throws RuleError if unusable.
 *
 * Deliberately stricter than normalizeResource: a pattern containing `.` or
 * `..` segments is a mistake in the rules file, not something to silently
 * resolve, because the author's intent is ambiguous. In a web address the
 * query or fragment is one piece, as in a resource, so `**` cannot stand in
 * one. One that ends in `/**`, as `vouch policy init` once wrote it, loads
 * without that `/**`, which allows less, and a warning says so once.
 */
export function normalizePattern(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new RuleError('resource pattern must be a non-empty string');
  }
  if (hasControlChars(value)) {
    throw new RuleError('resource pattern contains control characters');
  }

  let parts: string[];
  let tail = '';
  let normalised: string;
  let dropped = false;
  if (urlStart(value) > 0) {
    let start: string;
    let path: string;
    [start, path, parts, tail] = urlParts(value);
    if (tail.endsWith('/**') && !tail.slice(0, -3).includes('**')) {
      tail = tail.slice(0, -3);
      dropped = true;
    }
    normalised = joinUrl(start, path, parts, tail);
  } else {
    parts = value.split('/').filter((s) => s !== '');
    normalised = parts.join('/');
  }
  if (normalised === '') {
    throw new RuleError(`resource pattern is empty after normalisation: ${JSON.stringify(value)}`);
  }
  // Counted at every `/`, a query's too, as it always was.
  if (normalised.split('/').filter((s) => s !== '').length > MAX_PATTERN_SEGMENTS) {
    throw new RuleError(`resource pattern has too many segments: ${JSON.stringify(value)}`);
  }

  const dots = `resource pattern must not contain '.' or '..' segments: ${JSON.stringify(value)}`;
  const stars = `'**' must be a whole segment, not part of one: ${JSON.stringify(value)}`;
  for (const segment of parts) {
    if (segment === '.' || segment === '..') throw new RuleError(dots);
    if (segment.includes('**') && segment !== '**') throw new RuleError(stars);
  }
  if (tailHasADotPart(tail)) throw new RuleError(dots);
  // The query or fragment is joined to the segment before it, which can then
  // no longer be a whole `**`.
  const segments = segmentsOf(normalised);
  if (tail !== '' && segments[segments.length - 1].includes('**')) throw new RuleError(stars);
  if (dropped && !warned.has(value)) {
    warned.add(value);
    console.warn(
      `Vouch Protocol rules: ${JSON.stringify(value)} ends in /** after a ? or #. A query has nothing ` +
        `under it, so this rule now allows only ${JSON.stringify(normalised)}. Write it that way to ` +
        'stop this warning.',
    );
  }
  return normalised;
}

// ---------------------------------------------------------------------------
// Glob matching
// ---------------------------------------------------------------------------

/**
 * Whether a pattern, where `*` stands for any text up to a `/`, covers `text`.
 * Not a regular expression: some patterns would take one very long.
 *
 * Only a segment that holds the query or fragment of a web address has a `/`
 * in it. Its pieces between `/` are matched one by one, as path segments are,
 * so a `*` never reaches past a `/`.
 */
function segmentMatches(pattern: string, text: string): boolean {
  if (pattern.includes('/') || text.includes('/')) {
    const mine = pattern.split('/').filter((piece) => piece !== '');
    const theirs = text.split('/').filter((piece) => piece !== '');
    return mine.length === theirs.length && mine.every((piece, at) => pieceMatches(piece, theirs[at]));
  }
  return pieceMatches(pattern, text);
}

function pieceMatches(pattern: string, text: string): boolean {
  const [start, ...middle] = pattern.split('*');
  if (middle.length === 0) return text === pattern;
  const end = middle.pop() as string;
  const stop = text.length - end.length;
  let at = start.length;
  if (at > stop || !text.startsWith(start) || !text.endsWith(end)) return false;
  for (const piece of middle) {
    const found = text.indexOf(piece, at);
    if (found < 0 || found + piece.length > stop) return false;
    at = found + piece.length;
  }
  return true;
}

function matchSegments(pattern: string[], resource: string[]): boolean {
  // A `**` takes as few segments as it can. When what follows it does not fit,
  // only the last `**` takes one more: an earlier one would gain nothing.
  let at = 0;
  let place = 0;
  let last = -1; // the last `**`, and where what follows it was tried
  let took = -1;
  while (place < resource.length) {
    if (pattern[at] === '**') {
      last = at;
      took = place;
      at += 1;
    } else if (at < pattern.length && segmentMatches(pattern[at], resource[place])) {
      at += 1;
      place += 1;
    } else if (last >= 0) {
      took += 1;
      at = last + 1;
      place = took;
    } else {
      return false;
    }
  }
  return pattern.slice(at).every((segment) => segment === '**');
}

/**
 * Does a normalised resource match a normalised pattern?
 *
 * Both arguments are expected to have been through the relevant normaliser.
 */
export function resourceMatches(pattern: string, resource: string): boolean {
  return matchSegments(segmentsOf(pattern), segmentsOf(resource));
}

// ---------------------------------------------------------------------------
// Rule sets
// ---------------------------------------------------------------------------

/** Parsed rules. A RuleSet that failed to load denies everything. */
export class RuleSet {
  readonly byDid: Map<string, Rule[]>;
  readonly malformedReason?: string;

  constructor(byDid?: Map<string, Rule[]>, malformedReason?: string) {
    this.byDid = byDid ?? new Map();
    this.malformedReason = malformedReason;
  }

  get ok(): boolean {
    return this.malformedReason === undefined;
  }

  /** Decide one call. See the module comment for glob semantics. */
  check(did: string, action: string, target: string, resource: string): RuleDecision {
    if (this.malformedReason !== undefined) {
      return { allow: false, reason: REASON_MALFORMED_RULES };
    }

    const normalised = normalizeResource(resource);
    if (normalised === null) {
      return { allow: false, reason: REASON_INVALID_RESOURCE };
    }

    const rules = [...(did !== ANY ? this.byDid.get(did) ?? [] : []), ...(this.byDid.get(ANY) ?? [])];
    if (rules.length === 0) {
      return { allow: false, reason: REASON_UNKNOWN_DID };
    }

    // Track whether anything matched action+target, so the caller can be told
    // the difference between "you may not do this" and "you may do this, but
    // not there".
    let actMatched = false;
    for (const rule of rules) {
      if ((rule.action !== ANY && rule.action !== action) || (rule.target !== ANY && rule.target !== target)) continue;
      actMatched = true;
      if (resourceMatches(rule.resource, normalised)) {
        return { allow: true, reason: ALLOWED, ruleId: rule.id, tier: rule.tier };
      }
    }

    return {
      allow: false,
      reason: actMatched ? REASON_RESOURCE_OUTSIDE_SCOPE : REASON_NO_MATCHING_RULE,
    };
  }
}

function denyAll(reason: string): RuleSet {
  // eslint-disable-next-line no-console
  console.error(`Vouch Protocol rules: denying all calls - ${reason}`);
  return new RuleSet(new Map(), reason);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Build a RuleSet from an already-parsed document.
 *
 * Any structural problem yields a deny-all RuleSet rather than throwing, so a
 * bad rules file degrades to "nothing is permitted" instead of taking the
 * server down in a state where its posture is unclear.
 */
export function loadRules(document: unknown, source = '<memory>'): RuleSet {
  try {
    return loadRulesStrict(document, source);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return denyAll(`${source}: ${message}`);
  }
}

function loadRulesStrict(document: unknown, source: string): RuleSet {
  if (!isPlainObject(document)) {
    throw new RuleError('rules document must be a mapping');
  }

  if (document.version !== 2) {
    throw new RuleError(
      `unsupported rules version ${JSON.stringify(document.version)}; this loader reads version 2`,
    );
  }

  const denyDefault = document.deny_default === undefined ? true : document.deny_default;
  if (denyDefault !== true) {
    throw new RuleError('deny_default must be true; there is no allow-by-default mode');
  }

  const rawRules = document.rules === undefined || document.rules === null ? [] : document.rules;
  if (!Array.isArray(rawRules)) {
    throw new RuleError('rules must be a list');
  }

  return parseBlocks(rawRules, undefined, false);
}

/**
 * The `rules` section of a policy: a list of `{did, allow}` blocks. An entry
 * without `target` takes `defaultTarget`.
 *
 * @throws RuleError the section is malformed (a policy that does not load
 *   stops the component, so nothing degrades to deny-all silently).
 */
export function loadPolicyRules(blocks: unknown, defaultTarget?: string): RuleSet {
  if (!Array.isArray(blocks)) throw new RuleError('rules must be a list');
  return parseBlocks(blocks, defaultTarget, true);
}

function parseBlocks(rawRules: unknown[], defaultTarget: string | undefined, strictDid: boolean): RuleSet {
  const byDid = new Map<string, Rule[]>();
  rawRules.forEach((block, blockIndex) => {
    if (!isPlainObject(block)) {
      throw new RuleError(`rules[${blockIndex}] must be a mapping`);
    }
    const unknownBlockKeys = Object.keys(block).filter((k) => k !== 'did' && k !== 'allow');
    if (unknownBlockKeys.length > 0) {
      throw new RuleError(`rules[${blockIndex}] has unknown keys: ${unknownBlockKeys.sort()}`);
    }
    const did = block.did;
    if (typeof did !== 'string' || did.length === 0) {
      throw new RuleError(`rules[${blockIndex}].did must be a non-empty string`);
    }
    if (strictDid && did !== ANY && !did.startsWith('did:')) {
      throw new RuleError(`rules[${blockIndex}].did must be a DID or "*"`);
    }

    const allow = block.allow;
    if (!Array.isArray(allow)) {
      throw new RuleError(`rules[${blockIndex}].allow must be a list`);
    }

    const parsed: Rule[] = [];
    allow.forEach((raw, entryIndex) => {
      const where = `rules[${blockIndex}].allow[${entryIndex}]`;
      if (!isPlainObject(raw)) {
        throw new RuleError(`${where} must be a mapping`);
      }
      const unknown = Object.keys(raw).filter((k) => !RULE_KEYS.has(k));
      if (unknown.length > 0) {
        // A typo like 'resourse:' must not become an allow-anything rule by
        // having its constraint silently ignored.
        throw new RuleError(`${where} has unknown keys: ${unknown.sort()}`);
      }
      const entry: Record<string, unknown> = { ...raw };
      if (!Object.prototype.hasOwnProperty.call(entry, 'target')) {
        if (defaultTarget === undefined) {
          if (strictDid) throw new RuleError(`${where} has no target and the policy has no top-level target`);
        } else {
          entry.target = defaultTarget;
        }
      }
      for (const required of ['action', 'target', 'resource'] as const) {
        const value = entry[required];
        if (typeof value !== 'string' || value.length === 0) {
          throw new RuleError(`${where}.${required} must be a non-empty string`);
        }
      }
      const rawId = entry.id;
      if (rawId !== undefined && typeof rawId !== 'string') {
        throw new RuleError(`${where}.id must be a string`);
      }
      const tier = entry.tier;
      if (tier !== undefined && !(TIERS as readonly unknown[]).includes(tier)) {
        throw new RuleError(`${where}.tier must be one of ${TIERS.join(', ')}`);
      }
      parsed.push({
        action: entry.action as string,
        target: entry.target as string,
        resource: normalizePattern(entry.resource),
        id: (rawId as string) || `${did}#${entryIndex}`,
        tier: tier as string | undefined,
      });
    });

    const existing = byDid.get(did);
    if (existing) {
      existing.push(...parsed);
    } else {
      byDid.set(did, parsed);
    }
  });

  return new RuleSet(byDid);
}

/**
 * Parse a rules document from text, then load it.
 *
 * JSON is understood natively. YAML needs a parser passed in, because this
 * package stays dependency-free and browser-safe; a Node caller can pass
 * `require('yaml').parse`. Without one, a YAML document denies everything with
 * a message saying so rather than pretending to have loaded.
 *
 * File reading deliberately lives outside this module. The SDK runs in a
 * browser as well as Node, so the caller owns the I/O and hands the text here.
 */
export function parseRules(
  text: string,
  source = '<memory>',
  yamlParse?: (text: string) => unknown,
): RuleSet {
  const trimmed = text.trimStart();
  // The file's extension, when `source` is a path, is a declaration of intent:
  // .json is JSON and nothing else, .yaml and .yml are YAML. Anything else is
  // read as JSON when it looks like JSON, else as YAML.
  const lower = source.toLowerCase();
  const asJson = lower.endsWith('.json');
  const asYaml = lower.endsWith('.yaml') || lower.endsWith('.yml');
  const looksJson = asJson || (!asYaml && (trimmed.startsWith('{') || trimmed.startsWith('[')));

  if (!looksJson) {
    if (!yamlParse) {
      return denyAll(
        `${source}: this does not look like JSON, and no YAML parser was supplied. ` +
          "Pass require('yaml').parse, or write the rules as JSON.",
      );
    }
    try {
      return loadRules(yamlParse(text), source);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return denyAll(`${source}: invalid YAML: ${message}`);
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // A name that does not declare JSON may still hold YAML (a flow mapping
    // that is not valid JSON), as in the Python loader.
    if (!asJson && yamlParse) {
      try {
        return loadRules(yamlParse(text), source);
      } catch {
        return denyAll(`${source}: parsed as neither JSON (${message}) nor YAML`);
      }
    }
    return denyAll(`${source}: invalid JSON: ${message}`);
  }
  return loadRules(parsed, source);
}
