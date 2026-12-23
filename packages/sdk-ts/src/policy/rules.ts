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
 * A web address has one form: an optional method word (any HTTP method, such
 * as `GET` or `M-SEARCH`) and one space, then a scheme of two or more
 * characters, `://` and a host, then an optional path, query and fragment
 * (`GET https://api.example/items?page=2`, as an HTTP guard writes a request).
 * Its host is a name of ASCII letters and digits, `.`, `-`, `_`, `~` and letters
 * of other scripts, or an IPv6 address in brackets, then an optional `:` and
 * port number. A rule may also write `*` in the host and port. Only `file:` may
 * leave the host empty. Its path holds no `//`. It is read as one:
 *
 * - the host is a segment of its own, also when it is empty. A rule's `**` in
 *   the host spot is a `*` for the host, then a `**`, so a host is never read
 *   as a path segment;
 * - its query or fragment, everything from the first `?` or `#`, is one piece.
 *   It stays on the path segment before it, or is a segment of its own after a
 *   `/` or right after the host, so `**` never reaches into it and its text
 *   never stands in for a segment. Inside it `*` still stops at a `/`. A segment
 *   that is only a query or fragment matches `**`, or a rule segment that
 *   starts with the same `?` or `#`;
 * - a `.` or `..` part in its path, or between slashes in its query or
 *   fragment, also when written `%2e`, `%2f` or `%5c`, makes it unusable. So
 *   does a backslash anywhere, or `%2f`, `%5c`, `%3f` or `%23` in its path.
 *   Senders and servers clean a path before a request is made, so a real
 *   request has none of these.
 *
 * Text that starts like a web address but is not in that form, such as
 * `https:/host`, `https:///x`, `https:\\host`, or a scheme after two spaces or
 * a `/`, is unusable. A single letter before `:/` is a drive, as in
 * `C:/reports` or `C://reports`, and stays a name.
 *
 * Anything else, such as `slack/#general`, is read as it always was: a `?` or
 * `#` is an ordinary character there. Such a name is unusable when it has a `.`
 * or `..` part after its first `?` or `#` (plain or written `%3f` or `%23`),
 * when it hides one anywhere behind percent-encoding or a backslash, or when it
 * holds a `scheme:/` anywhere and a `.` or `..` part anywhere. It is unusable
 * too when a `scheme:/` in it is followed by a host that holds a `?`, `#` (plain
 * or encoded), `@` or backslash before the next `/`, as in `proxy/https://a?b/x`.
 *
 * Everywhere, a part counts as `.` or `..` when it is one up to its first `;`
 * (plain or written `%3b`), as in `..;`, because some servers drop what follows
 * a `;`.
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

/**
 * Raised when a rules document cannot be loaded. `reason`, set when a resource
 * pattern does not load, says why in a few plain words.
 */
export class RuleError extends Error {
  readonly reason?: string;

  constructor(message: string, reason?: string) {
    super(message);
    this.name = 'RuleError';
    this.reason = reason;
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
 * The start of a web address: an optional method word (any HTTP token, as in
 * `GET`, `M-SEARCH` or `*`) and one space, then a scheme of two or more
 * characters and `://`, as an HTTP guard writes the resource of a request. One
 * letter is a drive.
 */
const URL_START = /^(?:[!#$%&'*+.^_`|~0-9A-Za-z-]+ )?[A-Za-z][A-Za-z0-9+.-]+:\/\//;

/**
 * What a URL reader may take for the start of a web address: after any slashes
 * or spaces (the space and the Unicode spaces that look like one), an optional
 * method word and spaces, then a scheme of two or more characters, `:` and a
 * `/` or `\`. One letter is a drive.
 */
const URL_LIKE = /^[/\\ \u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff]*(?:[!#$%&'*+.^_`|~0-9A-Za-z-]+[ \u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff]+)?[A-Za-z][A-Za-z0-9+.-]+:[/\\]/;

/** One of those spaces. */
const A_SPACE = /^[ \u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff]$/;

/** A scheme anywhere in a name, as in `proxy/https://...`. */
const SCHEME_IN_NAME = /[A-Za-z][A-Za-z0-9+.-]+:[/\\]/;

/**
 * A scheme in a name followed by a host that holds a `?`, `#`, `@` or `\`
 * before the next `/`: a URL reader would read less of it as the host.
 */
const ODD_HOST_IN_NAME = /[A-Za-z][A-Za-z0-9+.-]+:[/\\]+[^/]*?(?:[?#@\\]|%3f|%23)/i;

/** What a web address's host name holds besides letters of other scripts. */
const HOST_CHARACTERS = new Set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_~');

/** A letter or mark of any script. */
const LETTER_OR_MARK = /^[\p{L}\p{M}]$/u;

/** What a web address's path may not hold: `/`, `\`, `?` and `#`, encoded. */
const ENCODED_IN_PATH = /%(?:2f|5c|3f|23)/i;

/** Where a name's query-like part starts: the first `?` or `#`, plain or encoded. */
const MARK = /[?#]|%3f|%23/i;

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

/** `text` as a server may read it once it decodes `%2e`, `%2f`, `%5c`, `%3b` and a backslash. */
function shown(text: string): string {
  return text.replace(/\\|%2[ef]|%5c|%3b/gi, (m) => {
    const lower = m.toLowerCase();
    return lower === '%2e' ? '.' : lower === '%3b' ? ';' : '/';
  });
}

/** Whether a part is `.` or `..` up to its first `;`, as some servers read `..;`. */
function isDot(piece: string): boolean {
  const cut = piece.split(';', 1)[0];
  return cut === '.' || cut === '..';
}

/**
 * True when a query or fragment holds a `.` or `..` part between `/` or `\`,
 * plain or encoded. `?v=1.2` holds none.
 */
function tailHasADotPart(tail: string): boolean {
  return shown(tail).split('/').some(isDot);
}

/**
 * A web address as `[start, host, path, path segments, tail]`. The path starts
 * at the first `/` after the host and ends before the tail.
 */
function urlParts(value: string): [string, string, string, string[], string] {
  const n = urlStart(value);
  const [rest, tail] = splitTail(value.slice(n));
  const cut = rest.indexOf('/');
  const host = cut < 0 ? rest : rest.slice(0, cut);
  const path = cut < 0 ? '' : rest.slice(cut);
  return [value.slice(0, n), host, path, path.split('/').filter((s) => s !== ''), tail];
}

/**
 * Whether a host name may hold `character`: an ASCII letter or digit, `.`, `-`,
 * `_` or `~`, a letter or mark of another script, and in a rule a `*`.
 */
function inHostName(character: string, pattern: boolean): boolean {
  if (HOST_CHARACTERS.has(character) || (pattern && character === '*')) return true;
  return (character.codePointAt(0) as number) >= 0x80 && LETTER_OR_MARK.test(character);
}

/**
 * What is wrong with a web address's host, in a few words, or null. A host is a
 * name or an IPv6 address in brackets, then an optional `:` and port number. A
 * rule may write `*` in the name and the port.
 */
function hostProblem(host: string, scheme: string, pattern: boolean): string | null {
  if (host === '') return scheme === 'file' ? null : 'it has no host';
  for (const character of host) {
    if (character === '@') return 'its host holds "@" and a user name; leave them out';
    if (character === '%') return 'its host holds "%"';
    if (A_SPACE.test(character)) return 'its host holds a space';
  }
  let port: string;
  if (host[0] === '[') {
    const end = host.indexOf(']');
    const inside = end > 1 ? host.slice(1, end) : '[';
    const bad = [...inside].find((c) => !'0123456789abcdefABCDEF:.'.includes(c));
    if (bad !== undefined) return `its host holds "${bad}"`;
    port = host.slice(end + 1);
  } else {
    const colon = host.indexOf(':');
    const name = colon < 0 ? host : host.slice(0, colon);
    if (name === '') return 'it has no host';
    const bad = [...name].find((c) => !inHostName(c, pattern));
    if (bad !== undefined) return `its host holds "${bad}"`;
    port = colon < 0 ? '' : host.slice(colon);
  }
  if (port !== '' && port[0] !== ':') return `its host holds "${[...port][0]}"`;
  const digits = port.slice(1);
  if (port !== '' && (digits === '' || [...digits].some((c) => !('0123456789'.includes(c) || (pattern && c === '*'))))) {
    return 'its port is not a number';
  }
  return null;
}

/**
 * What breaks a web address's one form, in a few words, or null: a backslash
 * anywhere, a host out of its form (see hostProblem), or a `//` or an encoded
 * `/`, `\`, `?` or `#` in its path.
 */
function urlProblem(value: string, pattern = false): string | null {
  const [start, host, path] = urlParts(value);
  if (value.includes('\\')) return 'it holds a backslash';
  const words = start.slice(0, -3).split(' ');
  const problem = hostProblem(host, words[words.length - 1].toLowerCase(), pattern);
  if (problem !== null) return problem;
  if (path.includes('//')) return 'its path holds "//"';
  if (ENCODED_IN_PATH.test(path)) return 'its path holds an encoded "/", "\\", "?" or "#"';
  return null;
}

/**
 * The normalised form of a web address: its start, its host, its path
 * segments, then the tail as it was written, after a `/` when one stood before
 * it.
 */
function joinUrl(start: string, host: string, path: string, parts: string[], tail: string): string {
  const slash = tail !== '' && path.endsWith('/') ? '/' : '';
  return start + host + parts.map((part) => '/' + part).join('') + slash + tail;
}

/**
 * The segments of a normalised resource or pattern. In a web address the host
 * is a segment, also when empty, and the tail is never split: it stays on the
 * path segment before it, or is a segment of its own after a `/` or right after
 * the host. A rule's `**` host is a `*` and a `**`, so it takes a host first.
 * Anything else splits at every `/`.
 */
function segmentsOf(value: string): string[] {
  if (urlStart(value) === 0) return value.split('/');
  const [start, host, path, parts, tail] = urlParts(value);
  const segments = [start.slice(0, -2), ...(host === '**' ? ['*', '**'] : [host]), ...parts];
  if (tail !== '') {
    if (parts.length > 0 && !path.endsWith('/')) segments[segments.length - 1] += tail;
    else segments.push(tail);
  }
  return segments;
}

/**
 * True when a name holds a `.` or `..` segment that only shows once a server
 * decodes it, such as `%2e%2e/`, `..%2f` or `..\`. The name counts whole, split
 * at every `/`, `?` and `#`, plain or encoded, so a hidden one is found wherever
 * it sits.
 */
function hidesAClimb(value: string): boolean {
  return value.split(/[/?#]|%3f|%23/i).some((segment) => {
    const text = shown(segment);
    return text !== segment && text.split('/').some(isDot);
  });
}

/**
 * Whether a name that is not a web address is unusable: it starts like a web
 * address, hides a `.` or `..` part, has one before a `;` or after its first `?`
 * or `#`, holds a `scheme:/` and a `.` or `..` part anywhere, or holds a
 * `scheme:/` and then a host with a `?`, `#`, `@` or backslash in it.
 */
function nameOutOfForm(value: string): boolean {
  if (URL_LIKE.test(value) || hidesAClimb(value) || ODD_HOST_IN_NAME.test(value)) return true;
  if (value.split('/').some((part) => isDot(part) && part !== '.' && part !== '..')) return true;
  const mark = value.search(MARK);
  if (mark >= 0 && tailHasADotPart(value.slice(mark))) return true;
  return SCHEME_IN_NAME.test(value) && value.split(/[/\\?#]/).some(isDot);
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
 * control characters, a path that climbs above its root, text that starts like
 * a web address but is not in its one form, a web address with a `.` or `..`
 * part, or a name that is unusable as the module comment says.
 */
export function normalizeResource(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  if (hasControlChars(value)) return null;
  if (urlStart(value) > 0) {
    if (urlProblem(value) !== null) return null;
    const [start, host, path, parts, tail] = urlParts(value);
    if ([host, ...parts].some((part) => isDot(shown(part))) || tailHasADotPart(tail)) return null;
    return joinUrl(start, host, path, parts, tail);
  }
  if (nameOutOfForm(value)) return null;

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

/** How a web address is written, as the reason a rule does not load says. */
const URL_FORM_SAID = 'a web address is written scheme://host/path or METHOD scheme://host/path';
const A_DOT_PART = 'it has a "." or ".." part';
const NOT_A_WHOLE_PART = 'it has a "**" that is not a whole part';

/** The error for a resource pattern that does not load, with its reason. */
function refused(value: string, reason: string): RuleError {
  return new RuleError(`resource pattern ${JSON.stringify(value)} does not load: ${reason}`, reason);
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
  if (hasControlChars(value)) throw refused(value, 'it holds a control character');

  let parts: string[];
  let tail = '';
  let normalised: string;
  let dropped = false;
  if (urlStart(value) > 0) {
    const problem = urlProblem(value, true);
    if (problem !== null) throw refused(value, `${URL_FORM_SAID}, but ${problem}`);
    let start: string;
    let host: string;
    let path: string;
    [start, host, path, parts, tail] = urlParts(value);
    if (tail.endsWith('/**') && !tail.slice(0, -3).includes('**')) {
      tail = tail.slice(0, -3);
      dropped = true;
    }
    normalised = joinUrl(start, host, path, parts, tail);
    // The method word is checked too: a `**` in it is not a whole part.
    parts = [start, host, ...parts];
  } else if (URL_LIKE.test(value)) {
    throw refused(value, `${URL_FORM_SAID}, but this one does not start that way`);
  } else {
    parts = value.split('/').filter((s) => s !== '');
    normalised = parts.join('/');
  }
  if (normalised === '') throw refused(value, 'it has nothing but slashes');
  // Counted at every `/`, a query's too, as it always was.
  if (normalised.split('/').filter((s) => s !== '').length > MAX_PATTERN_SEGMENTS) {
    throw new RuleError(`resource pattern has too many segments: ${JSON.stringify(value)}`);
  }

  for (const segment of parts) {
    if (segment === '.' || segment === '..') throw refused(value, A_DOT_PART);
    if (isDot(segment)) throw refused(value, `${A_DOT_PART} before a ";"`);
    if (segment.includes('**') && segment !== '**') throw refused(value, NOT_A_WHOLE_PART);
  }
  if (tailHasADotPart(tail)) throw refused(value, A_DOT_PART);
  // A `**` in the query or fragment, or written right before it, is not a
  // whole segment.
  const before = normalised.slice(0, normalised.length - tail.length).split('/').pop() as string;
  const segments = segmentsOf(normalised);
  if (tail !== '' && (before.includes('**') || segments[segments.length - 1].includes('**'))) {
    throw refused(value, NOT_A_WHOLE_PART);
  }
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

/**
 * Whether one pattern segment matches one resource segment. In a web address a
 * segment that is only a query or fragment matches a pattern segment that
 * starts with the same `?` or `#`, never a bare `*`.
 */
function fits(pattern: string, segment: string, url: boolean): boolean {
  if (url && (segment.startsWith('?') || segment.startsWith('#')) && pattern[0] !== segment[0]) return false;
  return segmentMatches(pattern, segment);
}

function matchSegments(pattern: string[], resource: string[], url = false): boolean {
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
    } else if (at < pattern.length && fits(pattern[at], resource[place], url)) {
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
  return matchSegments(segmentsOf(pattern), segmentsOf(resource), urlStart(resource) > 0);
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
