/**
 * Help for refusals and errors: one or two plain sentences on what to do next.
 *
 * The wording lives in one table (`scripts/reference/help.json`), copied into
 * `help-data.ts`. This lookup gives the same answer as the Python one in
 * `vouch/_help.py`, and the shared cases in `test-vectors/refusal-help/cases.json`
 * check that every language agrees.
 *
 * Help is fixed text. It never repeats what the caller sent, and it is never
 * part of anything that is signed or canonicalized.
 *
 * How a text finds its help, in this order:
 *
 * 1. The exact reason. A detail with its own row wins over the reason's row.
 * 2. A reason written as a template, such as `credential <index> failed
 *    verification`. Each `<...>` part matches any text that is not empty.
 * 3. A wrapper around another text, such as `REJECTED: <inner>`. The first
 *    wrapper that fits decides, and the text inside is looked up.
 * 4. A code with a `root_`, `recognized_issuer_` or `identity_` prefix uses the
 *    code after the prefix.
 * 5. A core error uses its kind, the text before the first colon.
 *
 * Steps 2 to 5 run only on texts of at most `MAX_LOOKUP_BYTES` bytes of UTF-8,
 * so the lookup stays fast whatever the text is.
 */

import * as d from './help-data';

const REASON_HELP: ReadonlyMap<string, string> = new Map(d.REASONS);
const DETAIL_ROWS = new Map(d.DETAILS.map(([key, exact, templates]) => [key, { exact: new Map(exact), templates }] as const));
const ALIASES: ReadonlyMap<string, string> = new Map(d.KIND_ALIASES);
const GROUP_HELP: ReadonlyMap<string, string> = new Map(d.GROUPS.map((g) => [g[0], g[1]] as const));

/** Length in UTF-8 bytes; a lone surrogate counts as 3 bytes, as Python's surrogatepass does. */
function utf8Len(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      n += 4;
      i += 1;
    } else n += 3;
  }
  return n;
}

/** White space as Python's `str.strip()` reads it (not the same set as JavaScript's `trim`). */
function isSpace(c: number): boolean {
  return (
    (c >= 0x09 && c <= 0x0d) ||
    (c >= 0x1c && c <= 0x20) ||
    c === 0x85 ||
    c === 0xa0 ||
    c === 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) ||
    c === 0x2028 ||
    c === 0x2029 ||
    c === 0x202f ||
    c === 0x205f ||
    c === 0x3000
  );
}

function pyStrip(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && isSpace(text.charCodeAt(start))) start++;
  while (end > start && isSpace(text.charCodeAt(end - 1))) end--;
  return text.slice(start, end);
}

/**
 * The text in each `<...>` gap when `text` fits the template, else undefined.
 * Every gap holds at least one character, and each middle piece is placed at
 * its first possible spot, so all languages read the gaps the same way.
 */
function fit(parts: readonly string[], text: string): string[] | undefined {
  const first = parts[0];
  if (!text.startsWith(first)) return undefined;
  let pos = first.length;
  const gaps: string[] = [];
  for (let i = 1; i < parts.length - 1; i++) {
    const piece = parts[i];
    const at = text.indexOf(piece, pos + 1);
    if (at < 0) return undefined;
    gaps.push(text.slice(pos, at));
    pos = at + piece.length;
  }
  const last = parts[parts.length - 1];
  const end = text.length - last.length;
  if (end < pos + 1 || !text.endsWith(last)) return undefined;
  gaps.push(text.slice(pos, end));
  return gaps;
}

function reasonKey(reason: string, small: boolean): string | undefined {
  if (REASON_HELP.has(reason)) return reason;
  if (!small) return undefined;
  for (const [parts, key] of d.TEMPLATES) if (fit(parts, reason) !== undefined) return key;
  return undefined;
}

function detailHelp(key: string, detail: string): string | undefined {
  const rows = DETAIL_ROWS.get(key);
  if (rows === undefined) return undefined;
  const exact = rows.exact.get(detail);
  if (exact !== undefined) return exact;
  if (utf8Len(detail) > d.MAX_LOOKUP_BYTES) return undefined;
  for (const [parts, text] of rows.templates) if (fit(parts, detail) !== undefined) return text;
  return undefined;
}

function lookup(reason: string, detail: string | undefined, depth: number): string | undefined {
  const small = utf8Len(reason) <= d.MAX_LOOKUP_BYTES;
  const key = reasonKey(reason, small);
  if (key !== undefined) {
    if (detail !== undefined) {
      const found = detailHelp(key, detail);
      if (found !== undefined) return found;
    }
    return REASON_HELP.get(key);
  }
  if (!small || depth >= d.MAX_DEPTH) return undefined;
  for (const [parts, inner] of d.WRAPPERS) {
    const gaps = fit(parts, reason);
    if (gaps !== undefined) return lookup(gaps[inner], undefined, depth + 1);
  }
  for (const prefix of d.PREFIXES) {
    if (reason.startsWith(prefix) && reason.length > prefix.length) {
      return lookup(reason.slice(prefix.length), undefined, depth + 1);
    }
  }
  const colon = reason.indexOf(':');
  if (colon >= 0) {
    let head = pyStrip(reason.slice(0, colon));
    head = ALIASES.get(head) ?? head;
    if (d.KINDS.includes(head)) return REASON_HELP.get(head);
  }
  return undefined;
}

/**
 * The help for a refusal reason, and its detail when there is one.
 *
 * Returns `undefined` when the table has no help for the text. A refusal is
 * never held back for want of help.
 *
 * @example
 * ```ts
 * import { helpFor } from '@vouch-protocol-official/sdk';
 *
 * console.log(helpFor('no credential')); // This server only accepts signed requests. ...
 * console.log(helpFor('something unknown')); // undefined
 * ```
 */
export function helpFor(reason: unknown, detail?: unknown): string | undefined {
  if (typeof reason !== 'string' || reason === '') return undefined;
  return lookup(reason, typeof detail === 'string' && detail !== '' ? detail : undefined, 0);
}

function message(text: string, exitCode: number | undefined, depth: number): string | undefined {
  const found = helpFor(text);
  if (found !== undefined) return found;
  if (utf8Len(text) <= d.MAX_LOOKUP_BYTES) {
    if (depth === 0) {
      for (const prefix of d.TOOL_PREFIXES) {
        if (text.startsWith(prefix)) {
          return message(text.slice(prefix.length), undefined, 1) ?? GROUP_HELP.get(d.TOOL_GROUP);
        }
      }
    }
    for (const [, textHelp, prefixes, contains] of d.GROUPS) {
      if (prefixes.some((p) => text.startsWith(p)) || contains.some((c) => text.includes(c))) return textHelp;
    }
    // text.split(': ', 2) in Python: at most three fields.
    const one = text.indexOf(': ');
    if (one >= 0) {
      const two = text.indexOf(': ', one + 2);
      if (two >= 0) {
        const second = text.slice(one + 2, two);
        if (second === '' || second.startsWith('/')) return GROUP_HELP.get(d.SHAPE_GROUP);
      }
    }
  }
  if (exitCode !== undefined) {
    for (const [, textHelp, , , exits] of d.GROUPS) if (exits.includes(exitCode)) return textHelp;
  }
  return undefined;
}

/**
 * The help for an error a command or a server prints, by its text.
 *
 * Known reasons get their own help, then the message groups (missing identity,
 * policy problems, and so on) are tried, then the exit code. Text that matches
 * nothing gets the general help for an unexpected error.
 *
 * @example
 * ```ts
 * import { helpForMessage } from '@vouch-protocol-official/sdk';
 *
 * console.log(helpForMessage('no credential')); // always returns a line of help
 * console.log(helpForMessage('something odd')); // the general help for an unexpected error
 * ```
 */
export function helpForMessage(text: unknown, exitCode?: number): string {
  const code = typeof exitCode === 'number' && Number.isInteger(exitCode) ? exitCode : undefined;
  const found = message(pyStrip(typeof text === 'string' ? text : ''), code, 0);
  return found ?? (GROUP_HELP.get(d.FALLBACK_GROUP) as string);
}

/**
 * The help for a message group, for code that knows its group already (for
 * example from the type of the error it caught).
 *
 * @example
 * ```ts
 * import { helpForGroup } from '@vouch-protocol-official/sdk';
 *
 * console.log(helpForGroup('no-such-group')); // undefined
 * ```
 */
export function helpForGroup(name: string): string | undefined {
  return GROUP_HELP.get(name);
}

let TABLE_TEXTS: ReadonlySet<string> | undefined;

/**
 * True when `text` is, word for word, one of the help table's texts. Code that
 * passes on a `help` it was handed checks it here first, so only the table's
 * fixed text is ever repeated. Internal: not exported from the package.
 */
export function isTableText(text: unknown): boolean {
  if (TABLE_TEXTS === undefined) {
    const texts = new Set<string>([...REASON_HELP.values(), ...GROUP_HELP.values()]);
    for (const [, exact, templates] of d.DETAILS) {
      for (const [, found] of exact) texts.add(found);
      for (const [, found] of templates) texts.add(found);
    }
    TABLE_TEXTS = texts;
  }
  return typeof text === 'string' && TABLE_TEXTS.has(text);
}
