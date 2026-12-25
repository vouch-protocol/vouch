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
 * - matching is case sensitive;
 * - a resource or rule longer than 16384 characters is unusable.
 *
 * A web address has one form: an optional method word and one space, then a
 * scheme of two or more characters, `://` and a host, then an optional path,
 * query and fragment (`GET https://api.example/items?page=2`, as an HTTP guard
 * writes a request). A method word is a letter, then letters, digits, `_` and
 * `-`, such as `GET` or `M-SEARCH`; a rule may write `*` or `**` there for any
 * method. Its host is a name of ASCII letters and digits, `.`, `-`, `_`, `~` and
 * the letters and marks of other scripts that Unicode 15.0 has (see
 * scripts/gen_host_letters.py), or an IPv6 address in brackets, then an
 * optional `:` and port number. A rule may also write `*` in the host and port.
 * For the schemes a URL client fetches (http, https, ws, wss, ftp and file)
 * that is all, and only `file:` may leave the host empty. Any other scheme may
 * leave the host empty, as in `sqlite:///data/app.db`, or put one plain user
 * name before it, as in `ssh://git@github.com/org`. Its path holds no `//`, and
 * it does not end with a space. It is read as one:
 *
 * - the host is a segment of its own, also when it is empty. A `*` there never
 *   stands for an empty host and never reaches across a user name, which is
 *   compared exactly. A rule's `**` in the host spot is a `*` for the host,
 *   then a `**`, so a host is never read as a path segment;
 * - a `/` at the end of its path counts: `/api` and `/api/` are two addresses.
 *   `/api/**` covers both, and a `*` alone never matches the empty part after
 *   a last `/`. `https://h` and `https://h/` are one;
 * - its path and its query or fragment, everything from the first `?` or `#`,
 *   are matched apart, so nothing in the path reaches into the query. A rule
 *   with a query or fragment matches it piece by piece: there `*` covers one
 *   value and stops at `/`, `\`, `&`, `;`, `#` and their encoded forms, an
 *   empty piece matches only an empty piece, and a `**` that ends it stands
 *   for the rest. A key the rule's query names, with no `*` in it, must come
 *   in the call's query as many times as in the rule's, so `?user=alice&**`
 *   does not cover `?user=alice&user=bob`. A rule without one allows any query
 *   and fragment when its last part is `*` or `**`, and none otherwise; `?**`
 *   at its end allows any query;
 * - in its path a `*` stops at `;` and `%3b`, as in a query, so `docs/*.pdf`
 *   does not cover `docs/a.txt;.pdf`. A host name written in labels never
 *   covers an IPv6 address in brackets; one in brackets covers only itself,
 *   and a host of `*` alone covers any one host;
 * - it is read in one form, a rule and a call alike: the method word in upper
 *   case, the scheme in lower case and the port without leading zeros (see
 *   oneForm). For http, https, ws, wss, ftp and file a host that ends in a
 *   number is read as an IPv4 address by a URL reader, so it is unusable
 *   unless it is four numbers from 0 to 255 with no leading zeros (a rule may
 *   write `*` for whole numbers): `127.1` and `0x7f.0.0.1` are unusable, as
 *   both are read as `127.0.0.1`;
 * - a `.` or `..` part in its host name, user name or path, or as any piece
 *   of its query or fragment, also when written `%2e`, `%2f` or `%5c`, makes it
 *   unusable, and so does a control character written as an escape, or
 *   `%252e`, `%252f` or `%255c`. So
 *   does a backslash anywhere, or `%2f`, `%5c`, `%3f` or `%23` in its path.
 *   Senders and servers clean a path before a request is made, so a real
 *   request has none of these.
 *
 * Text that starts like a web address but is not in that form, such as
 * `https:/host`, `https:///x`, `https:\\host`, or a scheme after two spaces or
 * a `/`, is unusable. A single letter before `:/` is a drive, as in
 * `C:/reports` or `C://reports`, and stays a name. So is text with any other
 * word before the space, such as `G.T https://h`: it gets a name's checks.
 *
 * Anything else, such as `slack/#general`, is read as it always was: a `?` or
 * `#` is an ordinary character there. Such a name is unusable when it has a `.`
 * or `..` part after its first `?` or `#` (plain or written `%3f` or `%23`),
 * when it hides one anywhere behind percent-encoding or a backslash, or when it
 * holds a `scheme:/` anywhere and a `.` or `..` part anywhere. It is unusable
 * too when a `scheme:/` in it is followed by a host that holds a `?`, `#` or
 * `@`, a backslash, one of those or a `/` written `%3f`, `%23`, `%40`, `%5c` or
 * `%2f`, or a look-alike slash or `@`, before the next `/`, as in
 * `proxy/https://a?b/x`. A rule written that way does not load, as no name
 * could match it. A scheme there is two or more ASCII letters, digits, `+`,
 * `.` and `-`, starting with a letter.
 *
 * Everywhere, a part counts as `.` or `..` when it is one up to its first `;`,
 * `?` or `#` (plain or written `%3b`) once what some tools drop at both of its
 * ends is gone: a tab, a space, `+`, U+00A0, U+1680, U+2000 to U+200B, U+2028,
 * U+2029, U+202F, U+205F, U+3000, U+FEFF and the control characters, as in
 * `..;`, `.. `, ` ..` or `..%20`. It counts too when it is one once its escapes
 * are decoded again, as in `..%2500`. The look-alikes U+FF0E, U+2024 and U+FE52
 * count as `.`, U+2025 and U+FE30 as `..`, U+FF1B and U+FF1F as `;` and `?`,
 * and U+FF0F, U+FF3C, U+2215, U+2044, U+29F8, U+2216, U+FE68, U+00A5 and
 * U+20A9 as `/`, because some tools turn them into those characters.
 *
 * A resource with no `/` at all is one segment, which is what lets `public.*`
 * match a table name like `public.customers`.
 */

import { HOST_LETTER_BOUNDS, HOST_UPPER_BOUNDS } from './host-letters';

/** Stable, greppable reason strings. Callers branch on these, so they are API. */
export const ALLOWED = 'allowed';
export const REASON_UNKNOWN_DID = 'unknown did';
export const REASON_NO_MATCHING_RULE = 'no matching rule';
export const REASON_RESOURCE_OUTSIDE_SCOPE = 'resource outside scope';
export const REASON_INVALID_RESOURCE = 'invalid resource';
export const REASON_MALFORMED_RULES = 'malformed rules';

/** A pattern deeper than this is past legible. */
const MAX_PATTERN_SEGMENTS = 64;

/**
 * The longest resource or rule that is read, in characters (code points, as
 * Python counts them). A longer one is unusable, so no input takes long to read.
 */
const MAX_LENGTH = 16384;

const RULE_KEYS = new Set(['id', 'action', 'target', 'resource', 'tier', 'except']);

/**
 * An allow entry's `except` list: at most this many patterns, each at most
 * `MAX_EXCEPT_LENGTH` characters (code points, as Python counts them).
 */
const MAX_EXCEPTS = 64;
const MAX_EXCEPT_LENGTH = 4096;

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
  /**
   * The id of the entry whose `except` refused the call, for the server's own
   * log only. A refusal never shows it to the caller.
   */
  fence?: string;
  /**
   * With `fence`: true when the call was refused because its resource is not
   * written plain (see `plainProblem`), which that `except` needs, and false when
   * the `except` covers it.
   */
  notPlain?: boolean;
  /**
   * With `notPlain`: why the resource is not plain, in a few words that start
   * with "it" or "its" (see `plainCallProblem`), for the server's own log and
   * the owner only.
   */
  plainProblem?: string;
}

/**
 * One allow entry. `action` and `target` match exactly (or `*`); `resource`
 * globs. `except` holds the entry's except patterns, normalised: what they
 * cover is refused whatever any rule allows (see `RuleSet.check`).
 */
export interface Rule {
  action: string;
  target: string;
  resource: string;
  id: string;
  tier?: string;
  except?: string[];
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

/** The characters read as a space: the space, and the Unicode spaces that look like one. */
const SPACES = ' \u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff';

/**
 * A method word: a letter, then letters, digits, `_` and `-`, as in `GET` or
 * `M-SEARCH`. A rule may write `*` or `**` for any method.
 */
const METHOD = '(?:[A-Za-z][A-Za-z0-9_-]*|\\*\\*?)';

/**
 * The start of a web address: an optional method word and one space, then a
 * scheme of two or more characters and `://`, as an HTTP guard writes the
 * resource of a request. One letter is a drive. Anything else before the space
 * makes the whole text a name.
 */
const URL_START = new RegExp(`^(?:${METHOD} )?[A-Za-z][A-Za-z0-9+.-]+://`);

/**
 * What a URL reader may take for the start of a web address: after any slashes
 * or spaces, an optional method word and spaces, then a scheme of two or more
 * characters, `:` and a `/` or `\`. One letter is a drive.
 */
const URL_LIKE = new RegExp(`^[/\\\\${SPACES}]*(?:${METHOD}[${SPACES}]+)?[A-Za-z][A-Za-z0-9+.-]+:[/\\\\]`);

/** The pieces of a start that is not in the one form, to say what is wrong. */
const START_PIECES = new RegExp(
  `^([/\\\\${SPACES}]*)(?:(${METHOD})([${SPACES}]+))?([A-Za-z][A-Za-z0-9+.-]+):([/\\\\]*)`,
);

/** One of those spaces. */
const A_SPACE = new RegExp(`^[${SPACES}]$`);

/**
 * What the dot check drops at both ends of a piece before it decides whether
 * the piece is `.` or `..`: a tab, a space, `+` (a space in a query), the
 * Unicode spaces, the zero-width space and the byte-order mark, as some tools
 * drop them, and the control characters, which a name may hold written as
 * escapes. Written out the same in every language; never a library's own idea
 * of white space.
 */
const DROPPED_AT_ENDS = new Set<number>([
  0x09, 0x20, 0x2b, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009,
  0x200a, 0x200b, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff,
  ...Array.from({ length: 0x20 }, (_, code) => code),
  ...Array.from({ length: 0x21 }, (_, at) => 0x7f + at),
]);

/** An escaped `%` before the escape of a `.`, `/` or `\`, which a server that decodes twice reads as that character. */
const TWICE_ESCAPED = /%25(?:2e|2f|5c)/i;

/** A host name's last label that a URL reader takes for a number: digits, or `0x` and hex digits. */
const NUMBER_LABEL = /^(?:[0-9]+|0[xX][0-9A-Fa-f]*)$/;
/** An IPv4 address the one way every reader writes it: four numbers from 0 to 255, with no leading zeros. */
const OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])';
const DOTTED_QUAD = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);
const AN_OCTET = new RegExp(`^${OCTET}$`);

/** In a web address's path, where a part splits for a `*`: at `;` and its escape. */
const IN_A_PART = /(;|%3b)/i;

/** What a scheme holds: ASCII letters first, then also digits, `+`, `.` and `-`. */
const LETTERS = new Set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ');
const SCHEME_CHARACTERS = new Set([...LETTERS, ...'0123456789+.-']);

/**
 * The dots that some tools turn into plain ones: fullwidth, one dot leader,
 * small full stop, two dot leader and its vertical form. And the fullwidth `;`
 * and `?`, which end a part for some servers once mapped.
 */
const LOOK_ALIKE_DOTS_AS: Record<string, string> = {
  '\uff0e': '.',
  '\u2024': '.',
  '\ufe52': '.',
  '\u2025': '..',
  '\ufe30': '..',
  '\uff1b': ';',
  '\uff1f': '?',
};

/**
 * The slashes and backslashes that some tools turn into plain ones: fullwidth
 * slash and backslash, division slash, fraction slash, big solidus, set minus,
 * small reverse solidus, yen sign and won sign.
 */
const LOOK_ALIKE_SLASHES = '\uff0f\uff3c\u2215\u2044\u29f8\u2216\ufe68\u00a5\u20a9';

/**
 * After a scheme in a name, its slashes and then a host that holds a `?`, `#`,
 * `@` or `\`, one written encoded or as a look-alike, or an encoded `/`,
 * before the next `/`: a URL reader may read less of it as the host.
 */
const ODD_AFTER_SCHEME = new RegExp(
  `(:[/\\\\]+)[^/]*?([?#@\\\\${LOOK_ALIKE_SLASHES}\uff20\ufe6b]|%3f|%23|%40|%5c|%2f)`,
  'iy',
);

/**
 * The schemes a URL client fetches. Their addresses have a host and no user
 * name; only `file:` may leave the host empty.
 */
const FETCHED = new Set(['http', 'https', 'ws', 'wss', 'ftp', 'file']);

/** What a web address's host name holds besides letters of other scripts. */
const HOST_CHARACTERS = new Set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_~');

/** What the user name before a host may hold, with at most one `:`. */
const USER_CHARACTERS = new Set([...HOST_CHARACTERS, ':']);

/** Where a `*` stops inside a query or fragment: `/`, `\`, `&`, `;`, `#` and their percent-encoded forms. */
const IN_A_QUERY = /(\/|\\|&|;|#|%2f|%5c|%26|%3b|%23)/i;

/** What a web address's path may not hold: `/`, `\`, `?` and `#`, encoded. */
const ENCODED_IN_PATH = /%(?:2f|5c|3f|23)/i;

/** Where a name's query-like part starts: the first `?` or `#`, plain or encoded. */
const MARK = /[?#]|%3f|%23/i;

/**
 * What a server may read as a `/` or a `.` once it has decoded the resource: a
 * backslash and the look-alikes.
 */
const DISGUISED = new RegExp(`[\\\\${Object.keys(LOOK_ALIKE_DOTS_AS).join('')}${LOOK_ALIKE_SLASHES}]`, 'g');
const DISGUISED_AS: Record<string, string> = {
  '\\': '/',
  ...LOOK_ALIKE_DOTS_AS,
  ...Object.fromEntries([...LOOK_ALIKE_SLASHES].map((c) => [c, '/'])),
};

/** A run of percent escapes, decoded together as UTF-8. */
const ESCAPES = /(?:%[0-9A-Fa-f]{2})+/g;

/** Where a part ends for the dot check: its first `;`, `?` or `#`. */
const PART_END = /[;?#]/;

/**
 * Where a query or fragment splits into pieces for the dot check, once it is
 * decoded: `/`, `&`, `=`, `;`, `#` and `?`.
 */
const TAIL_BREAK = /([/&=;#?])/;

/** The port each scheme uses when an address names none. Its one form leaves it out, as a web guard does. */
const OWN_PORTS: Record<string, number> = { http: 80, ws: 80, https: 443, wss: 443, ftp: 21 };

/** Half of a UTF-16 pair on its own, which is not text. */
const LONE_SURROGATE = /[\uD800-\uDFFF]/u;

const NOT_UTF8 = 'its percent escapes do not spell UTF-8 text, so no call can match it';

/** The look-alike dots, as plain ones. */
const LOOK_ALIKE_DOTS = new RegExp(`[${Object.keys(LOOK_ALIKE_DOTS_AS).join('')}]`, 'g');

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

/** What a URL's path keeps as it is: letters, digits, `-`, `.`, `_`, `~` and `!$&()*+,;=:@/`. */
const KEPT_IN_PATH = new Set(
  [...'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&()*+,;=:@/'].map((c) => c.charCodeAt(0)),
);
/** What a URL's query and fragment keep as they are: the same and `?`. */
const KEPT_IN_QUERY = new Set([...KEPT_IN_PATH, 0x3f]);
/** What an escape stands for that is written plain: letters, digits, `-`, `.`, `_` and `~`. */
const UNESCAPED = new Set([...'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~'].map((c) => c.charCodeAt(0)));
/** Whether a byte is a hex digit. */
const isHex = (byte: number | undefined): boolean =>
  byte !== undefined && ((byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x46) || (byte >= 0x61 && byte <= 0x66));
const UTF8 = new TextEncoder();

/**
 * A URL's path, or its query or fragment with `query`, in the one form both HTTP guards sign and the rules read a
 * web address in. Each percent escape is written in upper case, and one that stands for a letter, digit, `-`, `.`,
 * `_` or `~` is written plain. A `%` that starts no escape becomes `%25`. Any other character than a letter, digit,
 * `-`, `.`, `_`, `~` or one of `!$&()*+,;=:@/` (and `?` in a query) is written as the escapes of its UTF-8 bytes. So
 * `/files/café`, `/files/caf%c3%a9` and `/%66iles/caf%C3%A9` are all `/files/caf%C3%A9`, and `q='x y'` is
 * `q=%27x%20y%27`. An escaped `/`, `?`, `#` or `;` stays escaped, so it never reads as a break. Same as Python's
 * `vouch.policy.rules.url_text`.
 */
export function urlText(text: string, query = false): string {
  const raw = UTF8.encode(text);
  const kept = query ? KEPT_IN_QUERY : KEPT_IN_PATH;
  const escaped = (byte: number): string => `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
  const out: string[] = [];
  for (let at = 0; at < raw.length; ) {
    const byte = raw[at];
    if (byte === 0x25 && isHex(raw[at + 1]) && isHex(raw[at + 2])) {
      const value = parseInt(String.fromCharCode(raw[at + 1], raw[at + 2]), 16);
      out.push(UNESCAPED.has(value) ? String.fromCharCode(value) : escaped(value));
      at += 3;
      continue;
    }
    out.push(kept.has(byte) ? String.fromCharCode(byte) : escaped(byte));
    at += 1;
  }
  return out.join('');
}

/**
 * `text` with every percent escape decoded, a run of them at a time as UTF-8,
 * or null when one does not spell UTF-8 text. A `%` that starts no escape stays
 * as it is.
 */
function decoded(text: string): string | null {
  try {
    return text.replace(ESCAPES, (run) => decodeURIComponent(run));
  } catch {
    return null;
  }
}

/**
 * `text` as a server may read it once it decodes it: every percent escape
 * decoded (see decoded), then a backslash and the look-alike slashes read as
 * `/` and the look-alike dots as dots. null when an escape does not spell UTF-8
 * text.
 */
function shown(text: string): string | null {
  const plain = decoded(text);
  return plain === null ? null : plain.replace(DISGUISED, (m) => DISGUISED_AS[m]);
}

/** `text` without what the dot check drops at both of its ends (see DROPPED_AT_ENDS). */
function bare(text: string): string {
  let start = 0;
  let end = text.length;
  // Every character dropped is one UTF-16 unit, so no pair is cut.
  while (start < end && DROPPED_AT_ENDS.has(text.charCodeAt(start))) start += 1;
  while (end > start && DROPPED_AT_ENDS.has(text.charCodeAt(end - 1))) end -= 1;
  return text.slice(start, end);
}

/**
 * Whether a piece is `.` or `..` up to its first `;`, `?` or `#`, once what
 * some tools drop at both ends is gone (see DROPPED_AT_ENDS). A look-alike dot
 * counts as a dot, and a fullwidth `;` or `?` as the plain one.
 */
function readsAsDots(piece: string): boolean {
  const cut = bare(piece.replace(LOOK_ALIKE_DOTS, (m) => LOOK_ALIKE_DOTS_AS[m]).split(PART_END, 1)[0]);
  return cut === '.' || cut === '..';
}

/**
 * Whether a part reads as `.` or `..`, as some servers read `..;`, `.. `,
 * ` ..`, `..%20` and `..%00`, and a reader that takes a `?` or `#` for the end
 * of a path reads `..?x`. So it does when its escapes are decoded once more, as
 * a server that decodes twice reads it.
 */
function isDot(piece: string): boolean {
  if (readsAsDots(piece)) return true;
  const again = piece.includes('%') ? shown(piece) : null;
  return again !== null && again !== piece && again.split('/').some(readsAsDots);
}

/**
 * Where a `scheme:/` or `scheme:\` stands in a name, left to right, as
 * `[start, colon]`. The scheme is two or more ASCII letters, digits, `+`, `.`
 * and `-` that start with a letter, taken from as far left as it goes. Found in
 * one pass: a regular expression search for it takes very long on a long name.
 */
function schemesIn(value: string): Array<[number, number]> {
  const found: Array<[number, number]> = [];
  for (let colon = value.indexOf(':'); colon >= 0; colon = value.indexOf(':', colon + 1)) {
    if (value[colon + 1] !== '/' && value[colon + 1] !== '\\') continue;
    let start = colon;
    while (start > 0 && SCHEME_CHARACTERS.has(value[start - 1])) start -= 1;
    for (let at = start; at < colon - 1; at += 1) {
      if (LETTERS.has(value[at])) {
        found.push([at, colon]);
        break;
      }
    }
  }
  return found;
}

/**
 * `[the scheme and its slashes, the odd character]` for the first `scheme:/` in
 * a name whose host holds a character a URL reader may end the host at (see
 * ODD_AFTER_SCHEME), else null.
 */
function oddHostInName(value: string): [string, string] | null {
  for (const [start, colon] of schemesIn(value)) {
    ODD_AFTER_SCHEME.lastIndex = colon;
    const odd = ODD_AFTER_SCHEME.exec(value);
    if (odd !== null) return [value.slice(start, colon) + odd[1], odd[2]];
  }
  return null;
}

/**
 * True when `text` holds a `.` or `..` part between `/` or `\`, plain, encoded
 * or written with look-alikes, or an escape that does not spell UTF-8 text.
 * `?v=1.2` holds none.
 */
export function hasADotPart(text: string): boolean {
  const seen = shown(text);
  return seen === null || seen.split('/').some(isDot);
}

/**
 * True when a web address's query or fragment holds a `.` or `..` piece,
 * plain, encoded or written with look-alikes, or an escape that does not spell
 * UTF-8 text. Pieces split at `/`, `&`, `=`, `;`, `#` and `?`. So
 * `?file=../b`, `?dir=..`, `?x=..&y=.` and `?next=..%2F..` hold one, and
 * `?v=1.2` and `?range=1..5` do not.
 */
export function tailHasADotPart(tail: string): boolean {
  const seen = shown(tail);
  if (seen === null) return true;
  const pieces = seen.split(TAIL_BREAK); // piece, mark, piece, mark, ..., piece
  return pieces.some((piece, at) => at % 2 === 0 && isDot(piece));
}

/**
 * A web address as `[start, host, path, path segments, tail]`. The path starts
 * at the first `/` after the host and ends before the tail. A `/` at its end
 * leaves an empty last segment; a path of `/` alone has none.
 */
function urlParts(value: string): [string, string, string, string[], string] {
  const n = urlStart(value);
  const [rest, tail] = splitTail(value.slice(n));
  const cut = rest.indexOf('/');
  const host = cut < 0 ? rest : rest.slice(0, cut);
  const path = cut < 0 ? '' : rest.slice(cut);
  return [value.slice(0, n), host, path, /^\/*$/.test(path) ? [] : path.split('/').slice(1), tail];
}

/**
 * The names in the text between a web address's `//` and its path that a tool
 * may read as a folder: the user name and password, and the host name without
 * its port. An IPv6 address in brackets is none.
 */
function authorityNames(authority: string): string[] {
  const at = authority.indexOf('@');
  const names = at >= 0 ? authority.slice(0, at).split(':') : [];
  const host = at >= 0 ? authority.slice(at + 1) : authority;
  if (!host.startsWith('[')) names.push(host.split(':', 1)[0]);
  return names;
}

/** Whether a code point is in the shared list of host letters and marks. */
function inHostLetters(code: number): boolean {
  let low = 0;
  let high = HOST_LETTER_BOUNDS.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (HOST_LETTER_BOUNDS[middle] <= code) low = middle + 1;
    else high = middle;
  }
  return low % 2 === 1;
}

/** Whether a code point is an upper-case letter outside ASCII that a host may otherwise hold. */
function isUpperLetter(code: number): boolean {
  let low = 0;
  let high = HOST_UPPER_BOUNDS.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (HOST_UPPER_BOUNDS[middle] <= code) low = middle + 1;
    else high = middle;
  }
  return code > 0x7f && low % 2 === 1;
}

/**
 * Whether a host name may hold `character`: an ASCII letter or digit, `.`, `-`,
 * `_` or `~`, a letter or mark of another script from the shared list (see
 * scripts/gen_host_letters.py), and in a rule a `*`.
 */
function inHostName(character: string, pattern: boolean): boolean {
  if (HOST_CHARACTERS.has(character) || (pattern && character === '*')) return true;
  return inHostLetters(character.codePointAt(0) as number);
}

/**
 * What is wrong with the text between a web address's `//` and its path, in a
 * few words, or null. It is a host: a name or an IPv6 address in brackets, then
 * an optional `:` and port number. A rule may write `*` in the name and the
 * port. For a scheme a URL client fetches (http, https, ws, wss, ftp, file)
 * that is all, and only `file:` may leave the host empty. Any other scheme may
 * leave it empty, or put one plain user name before it, as in `git@` or
 * `name:secret@`.
 */
function hostProblem(authority: string, scheme: string, pattern: boolean): string | null {
  const fetched = FETCHED.has(scheme);
  const at = authority.indexOf('@');
  const user = at >= 0 ? authority.slice(0, at) : '';
  const host = at >= 0 ? authority.slice(at + 1) : authority;
  if (at >= 0 && fetched) return `"${scheme}:" takes no user name before the host; write ${scheme}://host/path`;
  if (user.includes('%')) {
    return (
      'its user name or password holds "%"; leave the password out of the rule, and ' +
      'write the user name as plain text'
    );
  }
  if (host.includes('%')) {
    return (
      'its host holds "%"; write the host as plain text, with no zone id, or name a ' +
      'local socket with a plain name rule, such as unix/var/run/docker.sock'
    );
  }
  if ([...authority].some((character) => A_SPACE.test(character))) return 'its host holds a space; take it out';
  if (host.includes('@')) return 'it holds a second "@" before its path, so no rule can allow it';
  if (at >= 0) {
    let bad = [...user].find((c) => !USER_CHARACTERS.has(c));
    if (bad === undefined && user.split(':').length > 2) bad = ':';
    if (user === '' || bad !== undefined) {
      const said = bad !== undefined ? `holds "${bad}"` : 'is empty';
      return (
        `its user name before the host ${said}; write it exactly, with letters, ` +
        'digits, ".", "-", "_", "~" and at most one ":"'
      );
    }
    if (host === '') return 'it has a user name and no host; write the host after the @';
  }
  if (host.includes(',')) return 'it names more than one host; a rule names one host, so write one rule for each';
  if (host === '') {
    if (fetched && scheme !== 'file') return `"${scheme}:" needs a host; write ${scheme}://host/path`;
    return null;
  }
  if (scheme === 'file' && host.length === 2 && LETTERS.has(host[0]) && host[1] === ':') {
    return 'it has a drive where the host goes; write three slashes before the drive, as in file:///C:/data';
  }
  let port: string;
  if (host[0] === '[') {
    const end = host.indexOf(']');
    if (end < 0) return 'its IPv6 address needs its closing "]"';
    const bad = [...host.slice(1, end)].find((c) => !'0123456789abcdefABCDEF:.'.includes(c));
    if (end === 1 || bad !== undefined) return 'its IPv6 address in brackets holds only hex digits, ":" and "."';
    port = host.slice(end + 1);
  } else {
    const colon = host.indexOf(':');
    const name = colon < 0 ? host : host.slice(0, colon);
    if (name === '') return 'it has a port and no host name; write the host before the port';
    const bad = [...name].find((c) => !inHostName(c, pattern));
    if (bad !== undefined) {
      return (
        `its host holds "${bad}"; write a host of letters and marks from Unicode 15.0, ` +
        'digits, ".", "-", "_" and "~", or its xn-- form'
      );
    }
    port = colon < 0 ? '' : host.slice(colon);
  }
  if (port !== '' && port[0] !== ':') return `its host holds "${[...port][0]}" after "]"; write a port as :8443`;
  const digits = port.slice(1);
  if (port !== '' && (digits === '' || [...digits].some((c) => !('0123456789'.includes(c) || (pattern && c === '*'))))) {
    return 'its port is not a number; write it as digits, as in :8443';
  }
  const number = digits.replace(/^0+/, '');
  if (port !== '' && !digits.includes('*') && (number === '' || number.length > 5 || Number(number) > 65535)) {
    return 'its port is not between 1 and 65535; write a port in that range, as in :8443';
  }
  if (fetched) {
    const bad = [...host.slice(0, host.length - port.length)].find((c) => isUpperLetter(c.codePointAt(0) as number));
    if (bad !== undefined) return `its host holds the upper-case letter "${bad}"; write the host in lower case`;
    if (host[0] !== '[') return numberHostProblem(host.slice(0, host.length - port.length), pattern);
  }
  return null;
}

/**
 * What is wrong with a host name that a URL reader takes for an IPv4 address,
 * as its last label is a number, or null. It must be one written as four
 * numbers from 0 to 255 with no leading zeros, as the web guards sign it; a
 * rule may write `*` for whole numbers, as in `10.0.0.*`. `127.1`,
 * `0x7f.0.0.1` and `010.0.0.1` are read as `127.0.0.1` and `8.0.0.1`, so the
 * reason names that form.
 */
function numberHostProblem(name: string, pattern: boolean): string | null {
  const labels = name.split('.');
  const last = labels.length > 1 && labels[labels.length - 1] === '' ? labels[labels.length - 2] : labels[labels.length - 1];
  if (!NUMBER_LABEL.test(last) || DOTTED_QUAD.test(name)) return null;
  let address: string | null = null;
  if (pattern && name.includes('*')) {
    if (labels.length === 4 && labels.every((label) => label.includes('*') || AN_OCTET.test(label))) return null;
  } else {
    address = ipv4(labels);
  }
  if (address !== null) return `its host ${name} is read as the IP address ${address}; write ${address}`;
  return (
    'its host ends in a number, so it is read as an IP address, but it is not four numbers ' +
    'from 0 to 255; write the address that way, as in 127.0.0.1'
  );
}

/**
 * The IPv4 address a URL reader takes a host's labels for, as four numbers, or
 * null when it takes none (the WHATWG URL rules: a label is a decimal number,
 * an octal one after a "0", or a hex one after "0x"; the last stands for the
 * bytes the others leave). A label may have any number of zeros in front, as
 * `00000000000251` is 169. Same as Python's `_ipv4`.
 */
function ipv4(labels: string[]): string | null {
  if (labels.length > 1 && labels[labels.length - 1] === '') labels = labels.slice(0, -1);
  if (labels.length > 4) return null;
  const numbers: number[] = [];
  for (const label of labels) {
    let digits = label;
    let base = 10;
    if (label.startsWith('0x') || label.startsWith('0X')) {
      digits = label.slice(2);
      base = 16;
    } else if (label.length > 1 && label[0] === '0') {
      digits = label.slice(1);
      base = 8;
    }
    const allowed = '0123456789abcdefABCDEF'.slice(0, base < 16 ? base : 22);
    if ((digits === '' && base !== 16) || [...digits].some((c) => !allowed.includes(c))) return null;
    digits = digits.replace(/^0+/, '');
    if (digits.length > 12) return null;
    numbers.push(digits === '' ? 0 : parseInt(digits, base));
  }
  const lastNumber = numbers[numbers.length - 1];
  if (numbers.slice(0, -1).some((n) => n > 255) || lastNumber >= 256 ** (5 - numbers.length)) return null;
  let value = lastNumber;
  numbers.slice(0, -1).forEach((n, at) => {
    value += n * 256 ** (3 - at);
  });
  return [3, 2, 1, 0].map((k) => Math.floor(value / 256 ** k) % 256).join('.');
}

/** The method word (or "") and the scheme, in lower case, of a web address's start. */
function methodAndScheme(start: string): [string, string] {
  const words = start.slice(0, -3).split(' ');
  return [words.length === 2 ? words[0] : '', words[words.length - 1].toLowerCase()];
}

/**
 * What breaks a web address's one form, in a few words, or null: a `*` for its
 * method in a call, a control character written as an escape, an escaped
 * escape of a `.`, `/` or `\`, a backslash anywhere, a space at its end or
 * before a last `/`, a host out of its form (see hostProblem), or a `//` or an
 * encoded `/`, `\`, `?` or `#` in its path.
 */
function urlProblem(value: string, pattern = false): string | null {
  const [start, host, path, , tail] = urlParts(value);
  const [method, scheme] = methodAndScheme(start);
  if (!pattern && method.startsWith('*')) return 'a call names its method';
  if (LONE_SURROGATE.test(value)) return 'it holds half of a UTF-16 pair on its own, which is not text';
  const plain = decoded(value);
  if (plain !== null && hasControlChars(plain)) {
    return 'its escapes spell a control character, such as %0A or %00; take it out';
  }
  if (TWICE_ESCAPED.test(value)) {
    return (
      'it holds %252e, %252f or %255c, which a server that decodes twice reads as ".", "/" ' +
      'or "\\"; no rule can allow that'
    );
  }
  if (value.includes('\\')) return 'it holds a backslash; write "/" instead';
  let cut = value.length;
  while (tail === '' && cut > 0 && value[cut - 1] === '/') cut -= 1;
  const end = value.slice(0, cut);
  if (end !== '' && A_SPACE.test(end.slice(-1))) return 'it ends with a space; take it out';
  const problem = hostProblem(host, scheme, pattern);
  if (problem !== null) return problem;
  if (path.includes('//')) return 'its path holds "//"; write one "/", as no rule can allow a path with "//"';
  if (ENCODED_IN_PATH.test(path)) {
    return (
      'its path holds an encoded "/", "\\", "?" or "#"; no rule can allow that, so ask ' +
      'for the address with its path decoded'
    );
  }
  return null;
}

/**
 * What is wrong with the start of text that looks like a web address but is
 * not in its one form, in a few words.
 */
function startProblem(value: string): string {
  const [, lead, method, gap, scheme, slashes] = START_PIECES.exec(value) as RegExpExecArray;
  if (lead) return 'it has a "/", "\\" or space before its start; begin with the method word or scheme';
  if (method && gap !== ' ') {
    return 'it has more than one space, or another kind of space, after the method word; write one plain space';
  }
  if (slashes.includes('\\')) return `it has a backslash after "${scheme}:"; write "//"`;
  return `it has one "/" after "${scheme}:"; write two`;
}

/**
 * The normalised form of a web address: its start, its host, its path
 * segments, then the tail as it was written, after the `/` of a path that is
 * `/` alone.
 */
function joinUrl(start: string, host: string, path: string, parts: string[], tail: string): string {
  const slash = tail !== '' && path === '/' ? '/' : '';
  return start + host + parts.map((part) => '/' + part).join('') + slash + tail;
}

/**
 * A web address in its one form, as a rule and a call are read: the method
 * word in upper case, the scheme in lower case and the port without leading
 * zeros. For http, https, ws, wss, ftp
 * and file also the host's ASCII letters in lower case, no port when it is the
 * scheme's own, and the path, query and fragment as urlText writes them.
 * Another scheme keeps its host, path and tail as written, as its reader may
 * not decode them. Same as Python's `_one_form`.
 */
function oneForm(start: string, host: string, path: string, parts: string[], tail: string): string {
  const [method, scheme] = methodAndScheme(start);
  const at = host.lastIndexOf('@');
  const user = host.slice(0, at + 1);
  let name = host.slice(at + 1);
  let port: string;
  if (name.startsWith('[')) {
    const end = name.indexOf(']') + 1;
    port = name.slice(end);
    name = name.slice(0, end);
  } else {
    const colon = name.indexOf(':');
    port = colon < 0 ? '' : name.slice(colon);
    name = colon < 0 ? name : name.slice(0, colon);
  }
  if (port.length > 1 && !port.includes('*')) port = ':' + port.slice(1).replace(/^0+/, '');
  if (FETCHED.has(scheme)) {
    name = name.replace(/[A-Z]/g, (c) => c.toLowerCase());
    if (port.length > 1 && !port.includes('*') && Number(port.slice(1)) === OWN_PORTS[scheme]) port = '';
    parts = parts.map((part) => urlText(part));
    if (tail[0] === '?') {
      const mark = tail.indexOf('#');
      tail =
        mark < 0
          ? '?' + urlText(tail.slice(1), true)
          : '?' + urlText(tail.slice(1, mark), true) + '#' + urlText(tail.slice(mark + 1), true);
    } else if (tail !== '') {
      tail = '#' + urlText(tail.slice(1), true);
    }
  }
  // The method word is ASCII (see METHOD), so upper case keeps its length.
  return joinUrl((method !== '' ? method.toUpperCase() + ' ' : '') + scheme + '://', user + name + port, path, parts, tail);
}

/**
 * How a normalised resource or pattern is matched: its segments, and the query
 * or fragment that is matched apart from them. Only a web address has one,
 * from its first `?` or `#`, and a pattern matched against one is cut there
 * too, also one written as a name. In a web address the host is a segment,
 * also when empty, and a `/` at the end of the path leaves an empty last
 * segment. A rule's `**` host is a `*` and a `**`, so it takes a host first.
 * Anything else splits at every `/`.
 */
function view(value: string, url: boolean): [string[], string] {
  if (!url) return [value.split('/'), ''];
  if (urlStart(value) > 0) {
    const [start, host, , parts, tail] = urlParts(value);
    return [[start.slice(0, -2), ...(host === '**' ? ['*:*', '**'] : [host]), ...parts], tail];
  }
  const [head, tail] = splitTail(value);
  return [head.split('/').filter((segment) => segment !== ''), tail];
}

/**
 * True when a name holds a `.` or `..` segment that only shows once a server
 * decodes it, such as `%2e%2e/`, `..%2f`, `..\` or the look-alikes
 * `．．／`. The name counts whole, split
 * at every `/`, `?` and `#`, plain or encoded, so a hidden one is found wherever
 * it sits.
 */
function hidesAClimb(value: string): boolean {
  return value.split(/[/?#]|%3f|%23/i).some((segment) => {
    const text = shown(segment);
    return text === null || (text !== segment && text.split('/').some(isDot));
  });
}

/**
 * Whether a name that is not a web address is unusable: it starts like a web
 * address, hides a `.` or `..` part, has one written another way (see isDot)
 * or after its first `?` or `#`, holds a `scheme:/` and a `.` or `..` part
 * anywhere, or holds a `scheme:/` and then a host with a character a URL reader
 * may end the host at.
 */
function nameOutOfForm(value: string): boolean {
  if (URL_LIKE.test(value) || hidesAClimb(value) || oddHostInName(value) !== null) return true;
  if ((shown(value) ?? '').split('/').some((part) => isDot(part) && part !== '.' && part !== '..')) return true;
  const mark = value.search(MARK);
  if (mark >= 0 && hasADotPart(value.slice(mark))) return true;
  return schemesIn(value).length > 0 && value.split(/[/\\?#]/).some(isDot);
}

/** Whether a resource or rule is longer than MAX_LENGTH code points, counted cheaply. */
function tooLong(value: string): boolean {
  if (value.length <= MAX_LENGTH) return false;
  if (value.length > 2 * MAX_LENGTH) return true;
  let count = 0;
  for (let at = 0; at < value.length; at += 1) {
    const code = value.charCodeAt(at);
    // A high half followed by a low half is one code point.
    if (code >= 0xd800 && code <= 0xdbff && at + 1 < value.length) {
      const next = value.charCodeAt(at + 1);
      if (next >= 0xdc00 && next <= 0xdfff) at += 1;
    }
    count += 1;
  }
  return count > MAX_LENGTH;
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
 * was written, and the `/` at the end of its path. Its path has no `.` or `..`
 * part to resolve.
 *
 * Returns null (meaning "invalid, deny") for a non-string, an empty string,
 * control characters, a path that climbs above its root, text that starts like
 * a web address but is not in its one form, a web address with a `.` or `..`
 * part, or a name that is unusable as the module comment says.
 */
export function normalizeResource(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0 || tooLong(value)) return null;
  if (hasControlChars(value)) return null;
  if (urlStart(value) > 0) {
    if (urlProblem(value) !== null) return null;
    const [start, host, path, parts, tail] = urlParts(value);
    if ([...authorityNames(host), ...parts].some(hasADotPart) || tailHasADotPart(tail)) return null;
    return oneForm(start, host, path, parts, tail);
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
const A_DOT_PART = 'it has a "." or ".." part; write the path it leads to instead';
const READS_AS_A_DOT =
  'it has a part that reads as "." or "..", such as "..;", ".. " or "..%20"; no request ' +
  'with such a part is allowed, so leave it out';
const A_DOT_NAME = 'its host or user name reads as "." or "..", so no call can match it';
const NOT_A_WHOLE_PART = 'it has a "**" inside a part; write "*" there, or "**" alone between "/"';
const STAR_BEFORE_TAIL =
  'it has a "**" right before its query or fragment; write "*" there, or end the rule with ' +
  '"**", which covers any query';
const STAR_IN_TAIL = 'it has a "**" inside its query or fragment; "**" may only end it';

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
 * query or fragment is matched apart from the path, as in a resource, so a
 * `**` may only end it. One that ends in `/**`, as `vouch policy init` once wrote it, loads
 * without that `/**`, which allows less, and a warning says so once.
 */
export function normalizePattern(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new RuleError('resource pattern must be a non-empty string');
  }
  if (tooLong(value)) {
    throw refused(
      `${value.slice(0, 40)}...`,
      `it is longer than ${MAX_LENGTH} characters; write a shorter rule, with * or ** for the long parts`,
    );
  }
  if (hasControlChars(value)) throw refused(value, 'it holds a control character');
  if (decoded(value) === null) throw refused(value, NOT_UTF8);

  let parts: string[];
  let segments: string[];
  let names: string[] = [];
  let tail = '';
  let normalised: string;
  let shown: string;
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
      if (A_SPACE.test(tail.slice(-1))) throw refused(value, `${URL_FORM_SAID}, but it ends with a space; take it out`);
    }
    normalised = joinUrl(start, host, path, parts, tail);
    shown = oneForm(start, host, path, parts, tail);
    segments = [host, ...parts];
    names = authorityNames(host);
  } else if (URL_LIKE.test(value)) {
    throw refused(value, `${URL_FORM_SAID}, but ${startProblem(value)}`);
  } else {
    const odd = oddHostInName(value);
    if (odd !== null) {
      throw refused(value, `the host after "${odd[0]}" holds "${odd[1]}" before the next "/", so no call can match it`);
    }
    // As a call's name is read: once more decoded, no call can match.
    if (hidesAClimb(value)) throw refused(value, READS_AS_A_DOT);
    segments = value.split('/').filter((s) => s !== '');
    parts = [];
    normalised = shown = segments.join('/');
  }
  if (normalised === '') throw refused(value, 'it has nothing but slashes');
  // Counted at every `/`, a query's too, as it always was.
  if (normalised.split('/').filter((s) => s !== '').length > MAX_PATTERN_SEGMENTS) {
    throw new RuleError(`resource pattern has too many segments: ${JSON.stringify(value)}`);
  }

  if (names.some(isDot)) throw refused(value, A_DOT_NAME);
  for (const segment of segments) {
    if (segment === '.' || segment === '..') throw refused(value, A_DOT_PART);
    if (isDot(segment)) throw refused(value, READS_AS_A_DOT);
    if (segment.includes('**') && segment !== '**') throw refused(value, NOT_A_WHOLE_PART);
  }
  // A web address's path, read once its escapes are decoded, as a call's is:
  // no call with such a part is allowed.
  if (parts.some(hasADotPart)) throw refused(value, READS_AS_A_DOT);
  if (tailHasADotPart(tail)) throw refused(value, A_DOT_PART);
  const before = normalised.slice(0, normalised.length - tail.length).split('/').pop() as string;
  if (tail !== '' && before === '**' && (tail.slice(1) === '*' || tail.slice(1) === '**')) {
    throw refused(value, `"**" already covers any query and fragment, so drop "${tail}"`);
  }
  if (tail !== '' && before.includes('**')) throw refused(value, STAR_BEFORE_TAIL);
  // A `**` may end a query or fragment, where it stands for the rest.
  const rest = tail.endsWith('**') && !tail.endsWith('***');
  if ((rest ? tail.slice(0, -2) : tail).includes('**')) throw refused(value, STAR_IN_TAIL);
  if (dropped && !warned.has(value)) {
    warned.add(value);
    console.warn(
      `Vouch Protocol rules: ${JSON.stringify(value)} ends in /** after a ? or #. A query has nothing ` +
        `under it, so this rule now allows only ${JSON.stringify(shown)}. Write it that way to ` +
        'stop this warning.',
    );
  }
  return shown;
}

// ---------------------------------------------------------------------------
// Glob matching
// ---------------------------------------------------------------------------

/**
 * A web address's query or fragment, from its `?` or `#`, as pieces and the
 * marks between them: it splits at `/`, `\`, `&`, `;`, `#` and their
 * percent-encoded forms, and empty pieces stay. No query is one empty piece.
 */
function queryPieces(tail: string): string[] {
  if (tail === '') return [''];
  const pieces = tail.slice(1).split(IN_A_QUERY);
  pieces[0] = tail[0] + pieces[0];
  return pieces;
}

/**
 * Whether a rule's query or fragment covers a web address's. A `*` stops where
 * queryPieces splits, an empty piece matches only an empty piece, and a `**`
 * that ends the rule's stands for the rest of it, empty or not.
 */
function queryFits(pattern: string, tail: string): boolean {
  const rest = pattern.endsWith('**');
  const mine = queryPieces(rest ? pattern.slice(0, -2) : pattern);
  let theirs = queryPieces(tail);
  if (rest) {
    mine[mine.length - 1] += '*';
    theirs = theirs.slice(0, mine.length);
  }
  if (mine.length !== theirs.length) return false;
  return mine.every((mark, at) => {
    const piece = theirs[at];
    if (at % 2 === 1) return mark === piece;
    if (rest && at === mine.length - 1) return pieceMatches(mark, piece);
    return (mark === '') === (piece === '') && pieceMatches(mark, piece);
  });
}

/** The keys of a web address's query, from its `?` to its `#`: the text before the first `=` of each piece between `&` and `;`. */
function queryKeys(tail: string): string[] {
  if (tail[0] !== '?') return [];
  const query = tail.slice(1).split('#', 1)[0];
  return query.split(/[&;]/).map((piece) => piece.split('=', 1)[0]);
}

/**
 * Whether each key a rule's query names (one with no `*`) comes as many times
 * in the address's query as in the rule's, keys compared in the one form. A
 * server that reads one value per key may read the other one, so
 * `?user=alice&**` does not cover `?user=alice&user=bob`.
 */
function keysFit(pattern: string, tail: string): boolean {
  const named = new Map<string, number>();
  for (const key of queryKeys(pattern)) {
    if (key !== '' && !key.includes('*')) named.set(key, (named.get(key) ?? 0) + 1);
  }
  if (named.size === 0) return true;
  const theirs = new Map<string, number>();
  for (const key of queryKeys(tail)) theirs.set(key, (theirs.get(key) ?? 0) + 1);
  return [...named].every(([key, count]) => theirs.get(key) === count);
}

/**
 * Whether a pattern's host covers a web address's host. A `*` never stands for
 * an empty host and never reaches across an `@`, and the user name before an
 * `@` is compared exactly. The name and the port are matched apart (see
 * nameAndPortFit).
 */
function hostFits(pattern: string, host: string): boolean {
  if (host === '' || pattern.includes('@') || host.includes('@')) {
    if (pattern === host) return true;
    const mine = pattern.indexOf('@');
    const theirs = host.indexOf('@');
    if (mine < 0 || theirs < 0 || theirs === host.length - 1) return false;
    return pattern.slice(0, mine) === host.slice(0, theirs) && nameAndPortFit(pattern.slice(mine + 1), host.slice(theirs + 1));
  }
  return nameAndPortFit(pattern, host);
}

/** A host as `[name, port]`; the port is null when there is none. */
function hostAndPort(host: string): [string, string | null] {
  if (host[0] === '[') {
    const end = host.indexOf(']') + 1;
    return [host.slice(0, end), end < host.length ? host.slice(end + 1) : null];
  }
  const colon = host.indexOf(':');
  return colon < 0 ? [host, null] : [host.slice(0, colon), host.slice(colon + 1)];
}

/**
 * Whether a pattern's host name and port cover a web address's. A name of `*`
 * alone covers any one host name, dots and all. Otherwise the names are
 * compared label by label, between the dots, and a `*` in a label stands for
 * one or more characters of that label. A port of `*` covers any port and no
 * port; no port covers only no port; any other port is compared the same way
 * as a label.
 */
function nameAndPortFit(pattern: string, host: string): boolean {
  const [name, port] = hostAndPort(pattern);
  const [theirName, theirPort] = hostAndPort(host);
  if (port === null && theirPort !== null) return false;
  if (port !== null && port !== '*' && (theirPort === null || !labelFits(port, theirPort))) return false;
  if (name === '*') return theirName !== '';
  // An IPv6 address is one whole, never labels.
  if (name[0] === '[' || theirName[0] === '[') return name === theirName;
  const mine = name.split('.');
  const theirs = theirName.split('.');
  return mine.length === theirs.length && mine.every((label, at) => labelFits(label, theirs[at]));
}

/** Whether one label of a pattern's host covers one label of a host, where each `*` stands for one or more characters. */
function labelFits(pattern: string, text: string): boolean {
  const [start, ...middle] = pattern.split('*');
  if (middle.length === 0) return text === pattern;
  const end = middle.pop() as string;
  const stop = text.length - end.length;
  let at = start.length;
  if (!text.startsWith(start) || !text.endsWith(end)) return false;
  for (const piece of middle) {
    const found = text.indexOf(piece, at + 1);
    if (found < 0 || found + piece.length > stop) return false;
    at = found + piece.length;
  }
  return at < stop;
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
 * Whether one pattern segment matches one resource segment, the one at
 * `place`. In a web address the host is segment 1 (see hostFits), and the
 * empty segment after a `/` at the end of the path matches only an empty one:
 * a `*` alone never stands for it.
 */
function fits(pattern: string, segment: string, url: boolean, place: number): boolean {
  if (url && place === 1) return hostFits(pattern, segment);
  if (url && segment === '') return pattern === '';
  if (url && place > 1 && (segment.includes(';') || segment.includes('%'))) {
    // A `*` in a path part stops at `;` and its escape, as in a query.
    const mine = pattern.split(IN_A_PART);
    const theirs = segment.split(IN_A_PART);
    return (
      mine.length === theirs.length &&
      mine.every((piece, at) => (at % 2 === 1 ? piece === theirs[at] : pieceMatches(piece, theirs[at])))
    );
  }
  return pieceMatches(pattern, segment);
}

function matchSegments(pattern: string[], resource: string[], url = false, partFits = fits): boolean {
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
    } else if (at < pattern.length && partFits(pattern[at], resource[place], url, place)) {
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
 * A pattern written as a web address matches only web addresses. In a web
 * address the path and the query or fragment are matched apart: a pattern with
 * a query or fragment matches it by queryFits, and one without allows any when
 * its last segment is `*` or `**`, and none otherwise.
 */
export function resourceMatches(pattern: string, resource: string): boolean {
  const url = urlStart(resource) > 0;
  if (!url && urlStart(pattern) > 0) return false;
  const [segments, tail] = view(pattern, url);
  const [theirs, theirTail] = view(resource, url);
  if (!matchSegments(segments, theirs, url)) return false;
  if (tail === '?**' && theirTail[0] !== '?') return true;
  if (tail !== '') return queryFits(tail, theirTail) && keysFit(tail, theirTail);
  const last = segments[segments.length - 1];
  return theirTail === '' || last === '*' || last === '**';
}

// ---------------------------------------------------------------------------
// Except lists
// ---------------------------------------------------------------------------

/** A character that is not printable ASCII, which a plain resource holds nowhere (see `plainProblem`). */
const NOT_ASCII = /[^\x20-\x7e]/;

/** The signs a plain resource holds nowhere, and the pairs some tools read in their own way. */
const ODD = /[%\\;<>|^"'`[\]{}]|:\$|~[0-9]|[$+@!:]\(/;

/** What a shell reads in its own way: a variable, as in `$HOME`, `$1` or `$@`, and `&`. */
const SHELL = /\$[A-Za-z0-9_@*#?!$-]|&/;

/** A part, after a `/`, `:`, `?` or `#`, that starts with a space or a `:`. */
const PART_START = /(?:^|[/:?#])[ :]/;

/** A part that ends in a dot or a space. */
const ENDS_IN_DOT = /[. ](?:[/:?#]|$)/;

/** A part that ends in a `$`, as Windows names a drive shared on the network, as in `//localhost/c$/x`. */
const ENDS_IN_DOLLAR = /\$(?:[/:?#]|$)/;

/** In a name that is not a web address: an option word and a `:`, as in `/out:x` or `-Path:x`, which a tool reads as the name after the `:`. */
const OPTION_COLON = /(?:^|[ =@])[-/]+[A-Za-z0-9][A-Za-z0-9_.-]*:/;

/**
 * Schemes that read a file on this computer whatever host they name, as PHP
 * reads `phar://x/y` and `zip://x#y`, and fsspec reads `local://x/y` as the
 * file `x/y`.
 */
const FILE_SCHEMES = new Set(['expect', 'glob', 'local', 'netdoc', 'ogg', 'phar', 'php', 'rar', 'zip']);

/**
 * In a name that is not a web address: a wildcard, a `#` inside a part, and a
 * web scheme with no letter, digit or `_` before it, as some read `https:host`
 * and `--url=https:host` as an address.
 */
const NAME_WILDCARD = /[*?]/;
const NAME_HASH = /[^/]#/;
const NAME_SCHEME = /(?:^|[^A-Za-z0-9_])(?:https?|wss?|ftp|file):/i;

/** In a name that is not a web address: `local:` with no letter, digit or `_` before it, as fsspec reads `local:x/y` as the file `x/y`. */
const NAME_LOCAL = /(?:^|[^A-Za-z0-9_])local:/i;

/** In a name that is not a web address: a `~` that a shell or a file tool reads as a home folder, as in `~/x`. */
const NAME_HOME = /(?:^|[/: =])~/;

/**
 * Why a name whose first part, or an address whose host, has two or more `:`
 * is not plain: a tool may read it as an IPv6 address, written without its
 * brackets.
 */
const TWO_COLONS =
  'its first part or host holds two or more ":", as an IPv6 address does, and no call to one is allowed where an except holds';

/** How many times `text` holds `:`. */
function colons(text: string): number {
  return text.split(':').length - 1;
}

/**
 * Why a resource is not written plain, as an `except` needs a call to be, in
 * a few words that start with "it" or "its", or null when it is plain. A
 * server or the tool behind it may read one name in several ways (an escape, a
 * stream name, a short name, a trailing dot, a wildcard, a quoted name, a shell
 * variable); a plain name it reads in one. A plain name is printable ASCII
 * with:
 *
 * - no `%`, backslash, `;`, quote, backtick, `<`, `>`, `|`, `^`, `[`, `]`, `{`
 *   or `}`, so no IPv6 address either;
 * - no `:$`, no `~` right before a digit, and no `(` right after `$`, `+`,
 *   `@`, `!` or `:`;
 * - outside the query of a web address, no `&` and no `$` right before a
 *   letter, a digit or one of `_ @ * # ? ! $ -`;
 * - no part, after a `/`, `:`, `?` or `#`, that starts with a space or a `:`,
 *   and none that ends in a dot or a space;
 * - outside a web address, no `~` at the start or right after `/`, `:`, a
 *   space or `=`, as in `~/x`, no `*`, no `?`, a `#` only at the start of a
 *   part, as in `slack/#general`, no `://`, as in `--url=https://host` or
 *   `jdbc:mysql://host`, no web scheme after anything but a letter, a digit or
 *   `_`, as in `https:host/path`, no `local:` there either, no first part
 *   with two or more `:`, as an IPv6 address has, and no option word with a
 *   `:`, as in `/out:x`, `-Path:x` or `-out_file:x`;
 * - no part that ends in a `$`, as in `//localhost/c$/x`, which Windows reads
 *   as the drive `c:`;
 * - in a web address, no `*` in its path, no `+` or `.` in its scheme, as in
 *   `git+https` or `compress.zlib`, no scheme that reads a file whatever its
 *   host (`php`, `phar`, `zip`, `glob`, `rar`, `ogg`, `expect`, `netdoc`,
 *   `local`), no host with two or more `:`, no `~` in the host of a `file:`
 *   address, no host with an empty label, as in `a..example`, and none that
 *   is a number written another way than an IPv4 address is, as in
 *   `ssh://127.1`.
 *
 * With `pattern` it is an `except`, which may also hold `*`. The checks run in
 * this order in every language, so each names the same cause. Same as
 * Python's `_plain_problem`.
 */
export function plainProblem(resource: string, pattern = false): string | null {
  const text = pattern ? resource.replace(/\*/g, 'x') : resource;
  const url = urlStart(resource) > 0;
  const head = url ? splitTail(text)[0] : text;
  if (NOT_ASCII.test(text)) return 'it holds a character that is not printable ASCII';
  const odd = ODD.exec(text);
  if (odd) {
    if (odd[0] === '[' || odd[0] === ']') {
      return `it holds "${odd[0]}", as an IPv6 address does, and no call to one is allowed where an except holds`;
    }
    return `it holds "${odd[0]}"`;
  }
  const shell = SHELL.exec(head);
  if (shell) {
    const does = shell[0] === '&' ? 'ends a command in' : 'is a variable to';
    return `it holds "${shell[0]}", which ${does} a shell`;
  }
  if (PART_START.test(text)) return 'it has a part that starts with a space or a ":"';
  if (ENDS_IN_DOT.test(text)) return 'it has a part that ends in a dot or a space';
  if (ENDS_IN_DOLLAR.test(head)) return 'it has a part that ends in "$", as in c$, which Windows reads as a whole drive';
  if (!url) {
    if (NAME_HOME.test(text)) return 'it holds a "~", which a shell reads as a home folder';
    const wildcard = NAME_WILDCARD.exec(text);
    if (wildcard) return `it holds "${wildcard[0]}"`;
    if (NAME_HASH.test(text)) return 'it holds a "#" inside a part';
    if (text.includes('://')) return 'it holds "://" after its start, so a tool may read an address there';
    if (NAME_SCHEME.test(text)) {
      return 'it holds a web scheme without its "//"; write a web address in full, as in https://host/path';
    }
    if (NAME_LOCAL.test(text)) return 'it holds "local:", which a file tool reads as a file on this computer';
    if (colons(text.split('/')[0]) > 1) return TWO_COLONS;
    if (OPTION_COLON.test(text)) {
      return 'it starts with an option word and a ":", as in /out:x or -Path:x, which a tool reads as the name after the ":"';
    }
    return null;
  }
  if (head.includes('*')) return 'it holds a "*" in its path';
  const [start, authority] = urlParts(resource);
  const scheme = methodAndScheme(start)[1];
  if (scheme.includes('+')) {
    return 'its scheme holds a "+", as in git+https, which a tool reads as another scheme';
  }
  if (scheme.includes('.')) return 'its scheme holds a ".", as in compress.zlib, which a tool reads as a file on this computer';
  if (FILE_SCHEMES.has(scheme)) return `its scheme ${scheme} reads a file on this computer, whatever host it names`;
  const host = authority.slice(authority.lastIndexOf('@') + 1);
  if (colons(host) > 1) return TWO_COLONS;
  if (scheme === 'file' && host.includes('~')) return 'its host holds a "~", which a tool may read as a home folder';
  const [name] = hostAndPort(host);
  if (name.startsWith('.') || name.includes('..')) return 'its host has an empty part, as in a..example';
  return numberHostProblem(name, pattern);
}

/** ASCII letters in lower case, and nothing else changed. */
function asciiLower(text: string): string {
  return text.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

/**
 * A normalised resource (or, with `pattern`, an `except`) as a fence compares
 * them: its parts, with ASCII letters in lower case. A web address is `method
 * scheme://`, its host and its path parts, with nothing that leaves the server
 * or the path the same: no user name, query, fragment or `/` at the end, and
 * no host for file. A call with no port gets its scheme's own.
 */
function fenceParts(normalised: string, pattern: boolean): string[] {
  const folded = asciiLower(normalised);
  if (urlStart(folded) === 0) return folded.split('/');
  const [start, written, , parts] = urlParts(folded);
  const [method, scheme] = methodAndScheme(start);
  let host = scheme === 'file' ? '' : written.slice(written.lastIndexOf('@') + 1);
  if (host !== '' && !pattern && hostAndPort(host)[1] === null && FETCHED.has(scheme)) host += `:${OWN_PORTS[scheme]}`;
  const kept = parts.length > 0 && parts[parts.length - 1] === '' ? parts.slice(0, -1) : parts;
  const shown = `${method} ${scheme}://`;
  return [shown, ...(host === '**' ? ['*', '**'] : [host]), ...kept];
}

/** The host of a `file:` address, in lower case and without its port, or "" for anything else. */
function fileHost(normalised: string): string {
  const folded = asciiLower(normalised);
  const start = urlStart(folded);
  if (start === 0 || methodAndScheme(folded.slice(0, start))[1] !== 'file') return '';
  const host = urlParts(folded)[1];
  return hostAndPort(host.slice(host.lastIndexOf('@') + 1))[0];
}

/** The start of an address that names no scheme (see `readings`). */
const NO_SCHEME = ' ://';

/**
 * The same, for a reading that is surely an address, as it came after a `//`
 * or a user name: a fence whose host is `*` covers any host there.
 */
const AN_ADDRESS = ' ?://';

/**
 * A host as Windows names a web folder in a network path: `host@SSL`,
 * `host@8080` or `host@SSL@8443`, which it reaches over HTTP or HTTPS.
 */
const WEB_FOLDER = /@(?:ssl|[0-9]+)(?:[@:]|$)/;

/** The part of a network path that is a web folder's root, as in `//host/DavWWWRoot/x`, which is `x` on that host. */
const WEB_ROOT = 'davwwwroot';

/** The most forms a word may give (see `namedBy`). */
const MAX_FORMS = 64;

/** A name that starts with a drive, as in `c:reports` or `c:/reports`. */
const DRIVE = /^[a-z]:/;

/** Why a name is not plain when its port is written with a sign or a `_`. */
const SIGNED_PORT = 'it has a port written with a sign or a "_", which some tools read as a number';

/** Why a name is not plain when its port is out of range. */
const PORT_RANGE = 'its port is not a number from 1 to 65535';

/** Why a name is not plain when its host is a number that tools read two ways. */
const ZERO_IN_FRONT =
  'its host is an IP address with a 0 in front of a number, which some tools read as octal and others as ' +
  'decimal; write it as four numbers from 0 to 255 with no 0 in front';

/**
 * The IPv4 address a reader that takes every number as decimal, with any zeros
 * in front, takes a host's labels for, or null. Older readers do this, so
 * `0127.0.0.1` is `127.0.0.1` to them and `87.0.0.1` to a URL reader (see
 * `ipv4`). Same as Python's `_decimal_ipv4`.
 */
function decimalIpv4(labels: string[]): string | null {
  if (labels.length > 1 && labels[labels.length - 1] === '') labels = labels.slice(0, -1);
  if (labels.length === 0 || labels.some((label) => !/^[0-9]+$/.test(label))) return null;
  return ipv4(labels.map((label) => label.replace(/^0+/, '') || '0'));
}

/** The host and what follows its `:` in the first part of a name read as an address with no scheme. */
function hostAndAfter(first: string): [string, string] {
  const word = first.slice(first.lastIndexOf(' ') + 1);
  const named = word.slice(word.lastIndexOf('@') + 1);
  const colon = named.indexOf(':');
  return colon < 0 ? [named, ''] : [named.slice(0, colon), named.slice(colon + 1)];
}

/**
 * Why the first part of a name (or an `except`) cannot be read as an address
 * with no scheme (see `noScheme`), or null: its port is written with a sign or
 * a `_`, as in `+8080` or `80_80`, which some readers take as 8080, or is not
 * one from 1 to 65535, or its host is a number that a URL reader and a decimal
 * reader take for two addresses (see `decimalIpv4`). Same as Python's
 * `_no_scheme_problem`.
 */
function noSchemeProblem(first: string): string | null {
  const [written, after] = hostAndAfter(first);
  if (/^[+-]?[0-9][0-9_]*$/.test(after) && !/^[0-9]+$/.test(after)) return SIGNED_PORT;
  if (/^[0-9]+$/.test(after)) {
    const digits = after.replace(/^0+/, '');
    if (digits === '' || digits.length > 5 || Number(digits) > 65535) return PORT_RANGE;
  }
  const labels = written.split('.');
  const decimal = decimalIpv4(labels);
  if (decimal !== null && decimal !== ipv4(labels)) return ZERO_IN_FRONT;
  return null;
}

/**
 * The first part of a name (or an `except`) read as an address with no scheme,
 * as curl reads `api.example:8443/x` and git reads `git@h.example:org/x`: its
 * host, an IPv4 address in its one form, with its port as a URL reader takes it
 * (`08443` is 8443), or else what follows the `:`. Null when `noSchemeProblem`
 * names a problem.
 */
function noScheme(first: string): string[] | null {
  if (noSchemeProblem(first) !== null) return null;
  const [written, after] = hostAndAfter(first);
  const host = ipv4(written.split('.')) ?? written;
  if (!/^[0-9]+$/.test(after)) return after ? [host, after] : [host];
  return [`${host}:${after.replace(/^0+/, '')}`];
}

/**
 * Whether a host name (with no port, in lower case) is this computer: empty,
 * `localhost`, `localhost.localdomain`, a name that ends in `.localhost`, or a
 * number a URL reader takes for `0.0.0.0` or an address from `127.0.0.0` to
 * `127.255.255.255`. Same as Python's `_is_local`.
 */
function isLocal(name: string): boolean {
  if (name === '' || name === 'localhost' || name === 'localhost.localdomain' || name.endsWith('.localhost')) {
    return true;
  }
  const address = ipv4(name.split('.'));
  return address !== null && (address === '0.0.0.0' || address.startsWith('127.'));
}

/**
 * An address on this computer (see `isLocal`) read as the name of its path and
 * as a `file:` address, with and without a first part that starts with `~`, as
 * ssh reads `localhost/~/x` as `x` in the home folder. Same as Python's
 * `_local_paths`.
 */
function localPaths(path: string[]): string[][] {
  const paths = [path];
  if (path.length > 0 && path[0].startsWith('~')) paths.push(path.slice(1));
  return [...withDrives(paths), ...paths.map((one) => [' file://', '', ...one])];
}

/**
 * Whether the first part of an `except` that is a name looks like a host: two
 * or more labels between dots, none empty, as in `admin.corp.example` or
 * `169.254.169.254`, `localhost`, or a number a URL reader takes for an IPv4
 * address, as in `2852039166`.
 */
function hostLike(first: string): boolean {
  const word = first.slice(first.lastIndexOf(' ') + 1);
  const host = word.slice(word.lastIndexOf('@') + 1).split(':')[0];
  const labels = host.split('.');
  if (host === 'localhost' || (host !== '' && ipv4(labels) !== null)) return true;
  return labels.length > 1 && labels.every((label) => label !== '');
}

/**
 * `names`, and each one that starts with a drive also without it and with the
 * drive as a part of its own: `c:reports/x` is also `reports/x` and
 * `c:/reports/x`, as Windows reads it on the drive's current folder.
 */
function withDrives(names: string[][]): string[][] {
  const out = [...names];
  for (const name of names) {
    if (name.length > 0 && DRIVE.test(name[0])) {
      const rest = name[0].slice(2);
      out.push(rest ? [rest, ...name.slice(1)] : name.slice(1));
      if (rest) out.push([name[0].slice(0, 2), rest, ...name.slice(1)]);
    }
  }
  return out;
}

/** A group of short options, as in `-xvf`. The value of the last one may follow it in the same word, as in `-xf/etc/x`. */
const SHORT_OPTIONS = /^-[a-z0-9]+/;

/** Why a name is not plain when a word in it gives too many names. */
const TOO_MANY_OPTIONS = 'it has a group of more than 64 short options';
const TOO_MANY_FORMS = 'it can be read as more than 64 names';

/** Why a name is not plain when it names a Windows web folder. */
const A_WEB_FOLDER =
  'it names a Windows web folder, as in host@SSL or host@8080, which Windows reaches over the web';

/**
 * A word without what some tools read before the name it gives: an option up
 * to its last `=`, as in `--file=x` or `if=x`, and a leading `@` or `-`, as in
 * `@x` (the file at x). A group of short options is also read from each place
 * inside it, without any `@` there, as `-T/etc/x` names `/etc/x`, `-xf/etc/x`
 * names `/etc/x` and `-d@x` names `x`. Each form is read the same way again, as
 * in `x=-x169.254.169.254`. Each one differs from `word`. With them, why the
 * word is not plain, or null: a group of short options is longer than 64 signs
 * or there are more than 64 forms, as no call written plain has that many.
 * Same as Python's `_named_by`.
 */
function namedBy(word: string): [string[], string | null] {
  const out: string[] = [];
  const todo = [word];
  while (todo.length > 0) {
    const taken = todo.pop() as string;
    const value = taken.slice(taken.lastIndexOf('=') + 1);
    const forms = [value.replace(/^[@-]+/, '')];
    const options = value.replace(/^@+/, '');
    const group = SHORT_OPTIONS.exec(options);
    if (group && group[0].length > MAX_FORMS) return [[], TOO_MANY_OPTIONS];
    if (group) {
      for (let at = 2; at <= group[0].length; at += 1) forms.push(options.slice(at).replace(/^@+/, ''));
    }
    for (const form of forms) {
      if (form !== word && !out.includes(form)) {
        if (out.length === MAX_FORMS) return [[], TOO_MANY_FORMS];
        out.push(form);
        todo.push(form);
      }
    }
  }
  return [out, null];
}

/**
 * An address with no scheme, and the same without a first part that is a web
 * folder's root, as Windows reads `//host/DavWWWRoot/x` as `x` on that host.
 */
function withoutWebRoot(reading: string[]): string[][] {
  if (reading.length > 2 && reading[2] === WEB_ROOT) return [reading, [...reading.slice(0, 2), ...reading.slice(3)]];
  return [reading];
}

/**
 * A call (from `fenceParts`), and what else a tool may read it as, with null;
 * or no readings and why the call is not plain, as a tool may read it as an
 * address no rule can name. A name may be a path on this computer, as `/etc/x`
 * is `file:///etc/x`, a name after a method word, an option sign or a drive, as
 * in `GET reports`, `--file=reports`, `@reports`, `-freports` or `c:reports`
 * (see `namedBy` and `withDrives`), or an address without its scheme (see
 * `noScheme`), also after an option sign, as in `--url=169.254.169.254` and
 * `--url=//api.example/x`. A `file:` address may be the name of its path, with
 * or without its host and its drive: `file://reports/x` is `reports/x` to some.
 * One with a host other than `localhost` is also an address with no scheme, as
 * Windows reads `file://host/share/x` as the network path `\\host\share\x`. A web
 * address on another scheme, and an address with no scheme, whose host is this
 * computer (see `isLocal`) is also the name of its path (see `localPaths`), as
 * PHP reads `compress.zlib:///etc/x` as the file `/etc/x` and scp reads
 * `u@localhost:/etc/x` as `/etc/x`. A web address whose path starts with a `~`
 * part is also read without it, as ssh and scp read `host/~/x` as `x` in the
 * home folder. An address with no scheme is also read without a web folder's
 * root (see `withoutWebRoot`), and one whose host names a web folder, as in
 * `host@SSL/x` or `host@8080/x`, is not plain. An
 * empty reading is the root, which everything is under.
 */
function readings(call: string[], host = ''): [string[][], string | null] {
  if (call[0].endsWith('://')) {
    const out = [call];
    if (call.length > 2 && call[2].startsWith('~')) out.push([...call.slice(0, 2), ...call.slice(3)]);
    const path = call.slice(2);
    if (!call[0].endsWith(' file://')) {
      if (isLocal(hostAndPort(call[1])[0])) out.push(...localPaths(path));
      return [out, null];
    }
    out.push(...withDrives(host ? [path, [host, ...path]] : [path]));
    if (host !== '' && host !== 'localhost') out.push(...withoutWebRoot([AN_ADDRESS, ipv4(host.split('.')) ?? host, ...path]));
    return [out, null];
  }
  const names = [call];
  const word = call[0].slice(call[0].lastIndexOf(' ') + 1);
  if (word !== call[0]) names.push([word, ...call.slice(1)]);
  const [forms, problem] = namedBy(word);
  if (problem !== null) return [[], problem];
  // What follows an option sign and an empty value, as in --url=//host/x, is
  // surely an address.
  const bare = word.slice(word.lastIndexOf('=') + 1).replace(/^[@-]+/, '') === '';
  const starts: Array<[string[], boolean]> = [[call, false]];
  for (const named of forms) {
    const name = named ? [named, ...call.slice(1)] : call.slice(1);
    names.push(name);
    if (name.length > 0) starts.push([name, bare && !named]);
  }
  const addresses: string[][] = [];
  for (const [start, sure] of starts) {
    const first = start[0].slice(start[0].lastIndexOf(' ') + 1);
    const why = noSchemeProblem(first) ?? (WEB_FOLDER.test(first) ? A_WEB_FOLDER : null);
    if (why !== null) return [[], why];
    const address = noScheme(first) as string[];
    const mark = sure || first.lastIndexOf('@') > 0 ? AN_ADDRESS : NO_SCHEME;
    addresses.push(...withoutWebRoot([mark, ...address, ...start.slice(1)]));
    if (isLocal(hostAndPort(address[0])[0])) addresses.push(...localPaths([...address.slice(1), ...start.slice(1)]));
  }
  return [[...withDrives(names), [' file://', '', ...call], ...addresses], null];
}

/**
 * A call's resource as `readings` reads it, from the resource as sent: its
 * readings and null, or none and why it is not plain. Same as Python's
 * `_call_readings`.
 */
function callReadings(resource: string): [string[][], string | null] {
  const normalised = normalizeResource(resource);
  if (normalised === null) return [[], 'it is not a resource the rules can read'];
  const problem = plainProblem(resource) ?? plainProblem(normalised);
  if (problem !== null) return [[], problem];
  return readings(fenceParts(normalised, false), fileHost(normalised));
}

/**
 * Why a call's resource is not written plain, as an `except` needs it to be,
 * in a few words that start with "it" or "its", or null when it is plain.
 * These are the words for the server's log and for the owner. A caller is told
 * only `resource outside scope`. Same as Python's `plain_call_problem`.
 */
export function plainCallProblem(resource: string): string | null {
  return callReadings(resource)[1];
}

/** Whether a fence's scheme (`scheme://`) fits a call's: every scheme fits every other, but `file` fits only itself. */
function schemesFit(scheme: string, theirs: string): boolean {
  return scheme === theirs || (scheme !== 'file://' && theirs !== 'file://');
}

/**
 * Whether one part of a fence covers one part of a call (both from
 * `fenceParts`). Where the two leave something open, it does:
 *
 * - a method word that only one of them has does not count, and `GET` covers
 *   `HEAD`, which many servers answer with their GET handler;
 * - a scheme fits every scheme but `file`, which fits only itself, as many
 *   clients answer one server and path on several schemes (`http` and `https`,
 *   `postgres` and `postgresql`, `ssh` and `sftp`); a fence or a call with no
 *   scheme (see `readings`) fits every scheme;
 * - an `except` with no port covers every port, and one with a port also a call
 *   with none, when the scheme's own port is not known;
 * - a `*` that is a host name's first label covers one label or more;
 * - a part of a name or path counts whole and up to each `:` in it, so
 *   `reports/a.txt` covers `reports/a.txt:notes`.
 */
function fenceFits(pattern: string, segment: string, url: boolean, place: number): boolean {
  if (url && place === 0 && pattern.endsWith('://')) {
    const [method, scheme] = pattern.split(' ');
    const [theirs, theirScheme] = segment.split(' ');
    const same = schemesFit(scheme, theirScheme) || [pattern, segment].some((x) => x === NO_SCHEME || x === AN_ADDRESS);
    return same && (['', '*', '**', theirs].includes(method) || theirs === '' || (method === 'get' && theirs === 'head'));
  }
  if (url && place === 1) {
    const [name, port] = hostAndPort(pattern);
    const [host, theirPort] = hostAndPort(segment);
    if (port !== null && theirPort !== null && port !== '*' && !labelFits(port, theirPort)) return false;
    if (name === '*') return true;
    const mine = name.split('.');
    let labels = host.split('.');
    if (mine[0] === '*') labels = labels.slice(Math.max(0, labels.length - mine.length));
    return mine.length === labels.length && mine.every((label, at) => labelFits(label, labels[at]));
  }
  return pieceMatches(pattern, segment) || (segment.includes(':') && pieceMatches(`${pattern}:*`, segment));
}

/** `fenceFits` for a call whose host the caller picked, as a web guard reads it from the Host header: every host and port fit. */
function fenceFitsAnyHost(pattern: string, segment: string, url: boolean, place: number): boolean {
  return (url && place === 1) || fenceFits(pattern, segment, url, place);
}

/**
 * Whether a fence's host (with its port) can cover the host of a call read as
 * an address with no scheme. A fence with no host (a `file:` address) cannot.
 * A fence whose host is `*` alone covers one that is surely an address
 * (`sure`), as in `--url=//intranet/admin`, `x@intranet/admin` or
 * `file://intranet/admin`, and one that has a port or looks like a host (see
 * `hostLike`), as in `x.example/admin` or `169.254.169.254/admin`, but a plain
 * name such as `reports/admin` is no host.
 */
function namesHost(fenceHost: string, callHost: string, sure = false): boolean {
  const name = hostAndPort(fenceHost)[0];
  if (name === '') return false;
  return name !== '*' || sure || hostAndPort(callHost)[1] !== null || hostLike(callHost);
}

/**
 * Whether an `except` covers a call: a name the `except` matches, or anything
 * under one. With `under`, also whether it covers something under the call's
 * resource: some first parts of the `except` match the resource whole, and what
 * is left can match what lies below. `fence` is from `fences` and `call` from
 * `readings`; an empty call is the root, and everything is under it. With
 * `anyHost` a web address's host counts for nothing (see `fenceFitsAnyHost`).
 */
function fenceCovers(fence: string[], call: string[], under: boolean, anyHost = false): boolean {
  if (call.length === 0) return under;
  const url = call[0].endsWith('://');
  if ((call[0] === NO_SCHEME || call[0] === AN_ADDRESS) && !namesHost(fence[1], call[1], call[0] === AN_ADDRESS)) {
    return false;
  }
  const fits = anyHost ? fenceFitsAnyHost : fenceFits;
  if (matchSegments([...fence, '**'], call, url, fits)) return true;
  for (let end = 1; under && end < fence.length; end += 1) {
    if (matchSegments(fence.slice(0, end), call, url, fits)) return true;
  }
  return false;
}

/**
 * An `except` as a fence compares it (see `fenceParts`). One written as a name
 * whose first part looks like a host (see `hostLike`) is also read as an
 * address with no scheme, so `169.254.169.254` covers
 * `http://169.254.169.254/x` on every scheme and port, as a call written that
 * way is read too. One that starts with a drive and names more is also read
 * without it, so `c:/reports` covers `/reports`, which Windows reads on the
 * current drive.
 */
function fences(pattern: string): string[][] {
  const fence = fenceParts(pattern, true);
  if (fence[0].endsWith('://')) return [fence];
  const out = [fence];
  if (/^[a-z]:$/.test(fence[0]) && fence.length > 1) out.push(fence.slice(1));
  const address = hostLike(fence[0]) ? noScheme(fence[0]) : null;
  return address === null ? out : [...out, [NO_SCHEME, ...address, ...fence.slice(1)]];
}

/**
 * `fenceFits` for an entry's own pattern read as a name, where a `*` stands
 * for any text: a part of the `except` covers it only when it covers every name
 * it stands for. A `**` inside the entry is covered only by a `**`, and a
 * method the entry leaves open only by one the `except` leaves open.
 */
function entryFits(pattern: string, segment: string, url: boolean, place: number): boolean {
  if (segment === '**') return false;
  if (url && place === 0) {
    const [method, scheme] = pattern.split(' ');
    const [theirs, theirScheme] = segment.split(' ');
    return (
      (schemesFit(scheme, theirScheme) || pattern === NO_SCHEME) &&
      (['', '*', '**'].includes(method) ||
        (method === theirs && !['', '*', '**'].includes(theirs)) ||
        (method === 'get' && theirs === 'head'))
    );
  }
  return fenceFits(pattern, segment, url, place);
}

/**
 * Whether an `except` (normalised) covers every name its entry's resource
 * pattern (normalised) allows, so the entry would allow nothing. The entry's
 * `**` at its end may stand for nothing, and a `**` alone for any one name or
 * more.
 */
export function coversEntry(pattern: string, resource: string): boolean {
  let entry = fenceParts(resource, false);
  const url = entry[0].endsWith('://');
  while (entry.length > (url ? 2 : 1) && entry[entry.length - 1] === '**') entry = entry.slice(0, -1);
  if (entry.length === 1 && entry[0] === '**') entry = ['*'];
  return fences(pattern).some(
    (fence) => fence[0].endsWith('://') === url && matchSegments([...fence, '**'], entry, url, entryFits),
  );
}

/** The words for a resource pattern that does not load, as the policy loader names them. */
export function patternProblem(error: unknown): string {
  const text = error instanceof Error ? error.message : String(error);
  if (error instanceof RuleError && error.reason) {
    return `pattern is not a valid resource pattern, because ${error.reason}`;
  }
  if (text.startsWith('resource pattern has too many segments')) return 'pattern has more than 64 segments';
  return 'pattern is not a valid resource pattern';
}

/**
 * What is wrong with the first part of an `except` that is a name, in the words
 * of `plainProblem`, or null: a drive with a name right after it, as in
 * `c:secret`, which Windows reads in the drive's current folder, and a host
 * with a port that is not one from 1 to 65535.
 */
function firstPartProblem(first: string): string | null {
  const folded = asciiLower(first);
  if (DRIVE.test(folded) && first.length > 2) {
    return `it names a drive with no / after it; write ${first.slice(0, 2)}/${first.slice(2)}`;
  }
  if (hostLike(folded)) return noSchemeProblem(folded);
  return null;
}

/** What is wrong with an entry's `except` value as a whole, or null. */
export function exceptListProblem(value: unknown): string | null {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_EXCEPTS) {
    return `must be a list of 1 to ${MAX_EXCEPTS} resource patterns`;
  }
  return null;
}

/**
 * One `except` pattern, normalised. It covers every name it matches and
 * everything under each of them. `resource` is the entry's own pattern,
 * normalised, or null when it does not load (the except is then checked on
 * its own).
 *
 * @throws RuleError in a few plain words, what is wrong with it.
 */
export function normalizeExcept(value: unknown, resource: string | null): string {
  if (typeof value !== 'string' || value.length === 0) throw new RuleError('must be a non-empty string');
  if ([...value].length > MAX_EXCEPT_LENGTH) throw new RuleError(`must be at most ${MAX_EXCEPT_LENGTH} characters`);
  let normalised: string;
  try {
    normalised = normalizePattern(value);
  } catch (error) {
    if (!(error instanceof RuleError)) throw error;
    throw new RuleError(patternProblem(error));
  }
  if (urlStart(normalised) > 0 && urlParts(normalised)[4] !== '') {
    throw new RuleError('must have no query or fragment, as an except covers a path whatever query a call adds');
  }
  // Also in its one form, which a policy written back out holds.
  let problem = plainProblem(value, true) ?? plainProblem(normalised, true);
  if (problem === null && urlStart(normalised) === 0) problem = firstPartProblem(normalised.split('/')[0]);
  if (problem !== null) throw new RuleError(`must be written plain, as a call it covers must be, but ${problem}`);
  if (resource !== null) {
    if (coversEntry(normalised, resource)) {
      throw new RuleError("covers all of the entry's resource, so the entry would allow nothing");
    }
    if (!resourceMatches(resource, normalised)) throw new RuleError("must lie inside the entry's resource");
  }
  return normalised;
}

/** A DID as a block with an `except` must write it: `did:`, a method in lower case, `:` and printable ASCII with no space. */
const BLOCK_DID = /^did:[a-z0-9]+:[!-~]+$/;

/** In a `did:web` or `did:webvh` DID: a port and an SCID. */
const WEB_PORT = /^[1-9][0-9]{0,4}$/;
const WEB_SCID = /^[1-9A-HJ-NP-Za-km-z]{46}$/;

/** What is wrong with one label of a `did:web` domain, or null. Same as Python's `_label_problem`. */
function labelProblem(label: string): string | null {
  if (label === '') return 'its domain has an empty part';
  if (label.includes('%')) return 'its domain holds an escape such as %2E';
  const odd = /[^a-z0-9-]/.exec(label);
  if (odd) return `its domain holds "${odd[0]}"`;
  if (label.startsWith('-') || label.endsWith('-')) return 'a part of its domain starts or ends with "-"';
  if (label.length > 63) return 'a part of its domain is longer than 63 characters';
  return null;
}

/**
 * What keeps a `did:web` or `did:webvh` DID, split at its `:` with its domain
 * at `at`, from the form a caller can present, in a few words, or null. That
 * form is: a domain of lower-case letter, digit and hyphen labels that is not
 * an IP address, then an optional `%3A` and a port from 1 to 65535, then path
 * segments of letters, digits, `.`, `_` and `-` that are not `.` or `..`. A
 * `did:webvh` also has its 46-character SCID, and a domain of two labels or
 * more that does not end in `localhost`. Same as Python's `_web_did_problem`.
 */
function webDidProblem(parts: string[], at: number): string | null {
  const written = parts[at].replace(/%3[Aa]/g, '%3a');
  const cut = written.indexOf('%3a');
  const [domain, port] = cut < 0 ? [written, ''] : [written.slice(0, cut), written.slice(cut + 3)];
  if (port && (!WEB_PORT.test(port) || Number(port) > 65535)) {
    return 'its port is not a number from 1 to 65535 with no 0 in front';
  }
  if (domain.length > 253) return 'its domain is longer than 253 characters';
  const labels = domain.split('.');
  for (const label of labels) {
    const problem = labelProblem(label);
    if (problem) return problem;
  }
  const last = labels[labels.length - 1];
  if (/^[0-9]+$/.test(last) || ipv4(labels) !== null) return 'its domain is an IP address or ends in a number';
  if (at === 3 && !WEB_SCID.test(parts[2])) return 'it has no 46-character SCID before its domain';
  if (at === 3 && labels.length < 2) return 'its domain has one part only';
  if (at === 3 && last === 'localhost') return 'its domain ends in localhost';
  for (const part of parts.slice(at + 1)) {
    const odd = /[^A-Za-z0-9._-]/.exec(part);
    if (part === '') return 'it has an empty part between two ":"';
    if (odd) return `a part of its path holds "${odd[0]}"`;
    if (part === '.' || part === '..') return 'a part of its path is "." or ".."';
  }
  return null;
}

/** `problem`, and the DID to write instead when that one would load. */
function withHint(problem: string, shown: string): string {
  return blockDidProblem(shown) === null ? `${problem}; write ${shown}` : problem;
}

/**
 * What is wrong with the DID of a block that has an `except`, when no caller's
 * DID can match it, or null. Its excepts would then hold for nobody. A caller's
 * DID is `did:`, a method in lower case, `:` and printable ASCII with no space,
 * holds no `#` or `?` (those make a DID URL) and does not end in `:`. A
 * `did:web` or `did:webvh` names its domain in lower case, with no dot at its
 * end, and is in the form `webDidProblem` reads. An escape such as `%3A` stays
 * as it is. The words name the DID to write instead only when that one loads.
 * `"*"`, the block for every caller, is no DID and is fine. Same as Python's
 * `block_did_problem`.
 */
export function blockDidProblem(did: unknown): string | null {
  if (typeof did !== 'string' || did === '*') return null;
  if (!BLOCK_DID.test(did)) {
    return "is not written as a DID: did:, a method in lower case, :, and then no space, so no caller's DID matches it";
  }
  const cuts = [did.indexOf('#'), did.indexOf('?')].filter((at) => at >= 0);
  if (cuts.length > 0) {
    const cut = Math.min(...cuts);
    const problem = `is a DID URL, as it holds "${did[cut]}", so no caller's DID matches it`;
    return withHint(problem, did.slice(0, cut).replace(/:+$/, ''));
  }
  if (did.endsWith(':')) return withHint(`ends in ":", so no caller's DID matches it`, did.replace(/:+$/, ''));
  const parts = did.split(':');
  const at = parts[1] === 'web' ? 2 : parts[1] === 'webvh' ? 3 : undefined;
  if (at === undefined) return null;
  const cannot = (cause: string): string =>
    `is not a did:${parts[1]} DID a caller can present, as ${cause}, so no caller's DID matches it`;
  if (parts.length <= at) return cannot('it needs both a 46-character SCID and a domain');
  const pieces = parts[at].split(/(%[0-9A-Fa-f]{2})/);
  const lower = pieces.map((piece, i) => (i % 2 ? piece : asciiLower(piece))).join('');
  const domain = lower.replace(/\.+((?:%3[Aa][0-9]*)?)$/, '$1');
  if (domain === parts[at]) {
    const cause = webDidProblem(parts, at);
    return cause === null ? null : cannot(cause);
  }
  const shown = [...parts.slice(0, at), domain, ...parts.slice(at + 1)].join(':');
  if (domain !== lower) return withHint("has a dot at the end of its domain, so no caller's DID matches it", shown);
  return withHint("has an upper-case letter in its domain, so no caller's DID matches it", shown);
}

// ---------------------------------------------------------------------------
// Rule sets
// ---------------------------------------------------------------------------

/** Parsed rules. A RuleSet that failed to load denies everything. */
export class RuleSet {
  readonly byDid: Map<string, Rule[]>;
  readonly malformedReason?: string;
  /**
   * Entries with an `except` list kept from the set this one was made from, by
   * DID, so a fence holds wherever a check names its block. The entries in
   * `byDid` count as well, also ones added after the set was made (see
   * `fenceMap`).
   */
  readonly fences: Map<string, Rule[]>;

  constructor(byDid?: Map<string, Rule[]>, malformedReason?: string, fences?: Map<string, Rule[]>) {
    this.byDid = byDid ?? new Map();
    this.malformedReason = malformedReason;
    this.fences = fences ?? new Map();
  }

  /** Every entry with an `except` list, by DID: those kept in `fences` and those in `byDid`, each once. */
  fenceMap(): Map<string, Rule[]> {
    const out = new Map<string, Rule[]>();
    const seen = new Map<string, Set<Rule>>();
    for (const source of [this.fences, this.byDid]) {
      for (const [did, rules] of source) {
        const kept = out.get(did) ?? [];
        const known = seen.get(did) ?? new Set<Rule>();
        seen.set(did, known);
        for (const rule of rules) {
          if ((rule.except ?? []).length > 0 && !known.has(rule)) {
            known.add(rule);
            kept.push(rule);
          }
        }
        if (kept.length > 0) out.set(did, kept);
      }
    }
    return out;
  }

  get ok(): boolean {
    return this.malformedReason === undefined;
  }

  /** Whether any entry has an `except` list. */
  get hasExcepts(): boolean {
    return this.fenceMap().size > 0;
  }

  /**
   * Decide one call. See the module comment for glob semantics. The caller's
   * own block and the `"*"` block are both consulted; any allow wins, unless
   * an `except` covers the call.
   *
   * An entry's `except` patterns refuse what they cover, whatever any entry
   * allows (see `fenceHit`). `chain` is the DIDs of the caller's delegation
   * chain, root first, or `[]` for a caller that has none: their blocks add
   * their excepts and nothing else. Left out, the chain is not known, and the
   * excepts of every block hold. A fenced call gets `resource outside scope`,
   * as any call outside what is allowed does; only `fence` on the decision
   * names the entry. `options.anyHost`: the caller picked the web address's host, as a
   * web guard reads it from the Host header, so an `except` covers its path on
   * every host. Same as Python's `RuleSet.check`.
   *
   * @throws TypeError `chain` is one string, not a list of DIDs, or `options`
   *   is not an object.
   */
  check(
    did: string,
    action: string,
    target: string,
    resource: string,
    chain?: readonly string[],
    options: { anyHost?: boolean } = {},
  ): RuleDecision {
    checkChain(chain);
    checkOptions(options);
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
        const hit = this.fenceHit(did, action, target, resource, chain, { anyHost: options.anyHost });
        if (hit !== null) {
          const decision: RuleDecision = {
            allow: false,
            reason: REASON_RESOURCE_OUTSIDE_SCOPE,
            fence: hit.ruleId,
            notPlain: hit.notPlain,
          };
          if (hit.plainProblem !== undefined) decision.plainProblem = hit.plainProblem;
          return decision;
        }
        return { allow: true, reason: ALLOWED, ruleId: rule.id, tier: rule.tier };
      }
    }

    return {
      allow: false,
      reason: actMatched ? REASON_RESOURCE_OUTSIDE_SCOPE : REASON_NO_MATCHING_RULE,
    };
  }

  /**
   * The entry whose `except` covers `resource`, else null. With `under`, also
   * one that covers anything under it, for a grant that would cover all of
   * it. `notPlain` is true when the resource is refused because it is not
   * written plain, which that entry's `except` needs, and false when the
   * `except` covers it. With it, `plainProblem` says why (see
   * `plainCallProblem`).
   *
   * An `except` holds in the caller's block, the `"*"` block and the block of
   * every DID in `chain` (see `check`), for a call the entry's own action and
   * target cover. Left out, the chain is not known and every block's hold, the
   * caller's and `"*"` first and then the rest by DID, so the same entry is
   * named in every language. Where one holds, the resource as sent and in its
   * one form must be plain (see `plainProblem`); one that is not, or is not usable,
   * counts as fenced. `options.under` and `options.anyHost` are Python's
   * `under` and `any_host`; `anyHost` is as in `check`. Same as Python's
   * `RuleSet.fence_hit`.
   *
   * @throws TypeError `chain` is one string, not a list of DIDs, or `options`
   *   is not an object.
   */
  fenceHit(
    did: string,
    action: string,
    target: string,
    resource: string,
    chain?: readonly string[],
    options: { under?: boolean; anyHost?: boolean } = {},
  ): { ruleId: string; notPlain: boolean; plainProblem?: string } | null {
    checkChain(chain);
    checkOptions(options);
    const under = options.under === true;
    const anyHost = options.anyHost === true;
    const fenced = this.fenceMap();
    const others = chain === undefined ? [...fenced.keys()].sort(compareText) : chain;
    const entries: Rule[] = [];
    for (const name of new Set([did, ANY, ...others])) {
      for (const rule of fenced.get(name) ?? []) {
        if ((rule.action === ANY || rule.action === action) && (rule.target === ANY || rule.target === target)) {
          entries.push(rule);
        }
      }
    }
    if (entries.length === 0) return null;
    const [read, problem] = callReadings(resource);
    if (problem !== null) return { ruleId: entries[0].id, notPlain: true, plainProblem: problem };
    const [call, ...rest] = read;
    for (const rule of entries) {
      const excepts = exceptsOf(rule);
      if (excepts === null) return { ruleId: rule.id, notPlain: false };
      for (const pattern of excepts) {
        for (const fence of fences(pattern)) {
          // A name's other readings are addresses, and an address's a name. An
          // empty reading is a name: the root.
          const address = fence[0].endsWith('://');
          const alike = rest.filter((r) => (r.length === 0 ? !address : r[0].endsWith('://') === address));
          if ([call, ...alike].some((reading) => fenceCovers(fence, reading, under, anyHost))) {
            return { ruleId: rule.id, notPlain: false };
          }
        }
      }
    }
    return null;
  }
}

/** Text in code-unit order, as Python and Go sort it for ASCII DIDs. */
function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Refuse a chain given as one string: its letters would be read as the DIDs,
 * and no block would be named.
 *
 * @throws TypeError `chain` is a string.
 */
function checkChain(chain: unknown): void {
  if (typeof chain === 'string') throw new TypeError('chain must be a list of DIDs, not one string');
}

/**
 * Refuse options given as anything but an object, as in `true` for
 * `{ under: true }`: the flag would be read as left out.
 *
 * @throws TypeError `options` is not an object.
 */
function checkOptions(options: unknown): void {
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new TypeError('options must be an object, as in { under: true } or { anyHost: true }');
  }
}

/**
 * Each rule's excepts in their one form, or null when one does not load, with
 * the resource and the except list they were worked out from. A rule's fields
 * can be changed after a check, so the answer counts only while they are the
 * same.
 */
const EXCEPTS = new WeakMap<Rule, { seen: string; out: string[] | null }>();

/**
 * A rule's `except` patterns in their one form. A rule read from a policy has
 * them so already; one made by hand gets the same checks here, and one whose
 * excepts do not load counts as covering every call (null), so a fence never
 * fails open. An except added to the rule, or a list put in place of its own,
 * holds from the next check.
 */
function exceptsOf(rule: Rule): string[] | null {
  let seen: string;
  try {
    seen = JSON.stringify([rule.resource, rule.except ?? []]);
  } catch {
    return null;
  }
  const known = EXCEPTS.get(rule);
  if (known !== undefined && known.seen === seen) return known.out;
  let resource: string | null;
  try {
    resource = normalizePattern(rule.resource);
  } catch {
    resource = null;
  }
  let out: string[] | null;
  try {
    out = (rule.except ?? []).map((pattern) => normalizeExcept(pattern, resource));
  } catch {
    out = null;
  }
  EXCEPTS.set(rule, { seen, out });
  return out;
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
    if (allow.some((entry) => isPlainObject(entry) && Object.prototype.hasOwnProperty.call(entry, 'except'))) {
      const problem = blockDidProblem(did);
      if (problem !== null) throw new RuleError(`rules[${blockIndex}].did ${problem}`);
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
      const resource = normalizePattern(entry.resource);
      const rule: Rule = {
        action: entry.action as string,
        target: entry.target as string,
        resource,
        id: (rawId as string) || `${did}#${entryIndex}`,
        tier: tier as string | undefined,
      };
      if (Object.prototype.hasOwnProperty.call(entry, 'except')) {
        const problem = exceptListProblem(entry.except);
        if (problem !== null) throw new RuleError(`${where}.except ${problem}`);
        rule.except = (entry.except as unknown[]).map((pattern, exceptIndex) => {
          try {
            return normalizeExcept(pattern, resource);
          } catch (error) {
            if (!(error instanceof RuleError)) throw error;
            throw new RuleError(`${where}.except[${exceptIndex}] ${error.message}`);
          }
        });
      }
      parsed.push(rule);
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
