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
 * The same table holds the fixed codes ({@link REFUSAL_CODES}): one short word
 * for each kind of problem with a chain of grants, and one for a credential
 * that was already used. `codeFor` finds the code the same way `helpFor` finds
 * the help, so the two never disagree on which row a text belongs to.
 *
 * How a text finds its row, in this order:
 *
 * 1. The exact reason. A detail with its own row wins over the reason's row.
 * 2. A reason written as a template, such as `credential <index> failed
 *    verification`. Each `<...>` part matches any text that is not empty.
 * 3. A wrapper around another text, such as `REJECTED: <inner>`. The first
 *    wrapper that fits decides, and the text inside is looked up.
 * 4. A code with a `root_`, `recognized_issuer_` or `identity_` prefix uses the
 *    code after the prefix.
 * 5. A core error, such as `json error: <text>`, uses the row of the text
 *    after its kind (one space after the colon is skipped) when that text has
 *    one, and else the row of its kind, the text before the first colon.
 *
 * A detail with a row of its own gives that row's help. The detail row is the
 * exact detail, or else the detail template it fits. A code comes from an
 * exact detail only.
 *
 * Steps 2 to 5 run only on texts of at most `MAX_LOOKUP_BYTES` bytes of UTF-8,
 * so the lookup stays fast whatever the text is.
 *
 * A few reasons also have help for one case, such as which check failed. Code
 * that knows the case passes it (`helpFor(reason, detail, helpCase)`), and the
 * case's help is used when the exact reason has that case and the case is for
 * this detail. The reason, detail and code stay as they are.
 */

import * as d from './help-data';

const REASON_HELP: ReadonlyMap<string, string> = new Map(d.REASONS);
const DETAIL_ROWS = new Map(d.DETAILS.map(([key, exact, templates]) => [key, { exact: new Map(exact), templates }] as const));
const ALIASES: ReadonlyMap<string, string> = new Map(d.KIND_ALIASES);
const GROUP_HELP: ReadonlyMap<string, string> = new Map(d.GROUPS.map((g) => [g[0], g[1]] as const));

/** Every fixed refusal code, spelled the same in every language of Vouch Protocol. */
export const REFUSAL_CODES = d.REFUSAL_CODES;

/** One of the fixed refusal codes, such as `scope_exceeds_parent`. */
export type RefusalCode = (typeof REFUSAL_CODES)[number];

const CODE_ROWS: ReadonlyMap<string, RefusalCode> = new Map(d.CODES);
const GRANT_CODE_ROWS: ReadonlyMap<string, RefusalCode | null> = new Map(d.GRANT_CODES);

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

/** The table row a text belongs to, and the detail that still counts for that row. */
interface Row {
  key: string;
  detail?: string;
}

/** The one walk through the table: help and code both start from the row it finds. */
function find(reason: string, detail: string | undefined, depth: number): Row | undefined {
  const small = utf8Len(reason) <= d.MAX_LOOKUP_BYTES;
  const key = reasonKey(reason, small);
  if (key !== undefined) return { key, detail };
  if (!small || depth >= d.MAX_DEPTH) return undefined;
  for (const [parts, inner] of d.WRAPPERS) {
    const gaps = fit(parts, reason);
    if (gaps !== undefined) return find(gaps[inner], undefined, depth + 1);
  }
  for (const prefix of d.PREFIXES) {
    if (reason.startsWith(prefix) && reason.length > prefix.length) {
      return find(reason.slice(prefix.length), undefined, depth + 1);
    }
  }
  const colon = reason.indexOf(':');
  if (colon >= 0) {
    let head = pyStrip(reason.slice(0, colon));
    head = ALIASES.get(head) ?? head;
    if (d.KINDS.includes(head)) {
      let rest = reason.slice(colon + 1);
      if (rest.startsWith(' ')) rest = rest.slice(1);
      return (rest === '' ? undefined : find(rest, undefined, depth + 1)) ?? { key: head };
    }
  }
  return undefined;
}

/** {@link find} for what a caller gives: nothing for a reason that is no text, and an odd detail counts as none. */
// A reason or detail that holds a zero byte has no row, because the C ABI
// reads a text only up to a zero byte.
function rowOf(reason: unknown, detail?: unknown): Row | undefined {
  if (typeof reason !== 'string' || reason === '' || reason.includes('\0')) return undefined;
  if (typeof detail === 'string' && detail.includes('\0')) return undefined;
  return find(reason, typeof detail === 'string' && detail !== '' ? detail : undefined, 0);
}

/**
 * The help for a refusal reason, and its detail when there is one.
 *
 * `helpCase` names one case of the reason, such as which check failed, when the
 * caller knows it. Its help is used when the table has it for this exact reason
 * and detail; otherwise the case changes nothing. `time` is a time the case's
 * help may name, such as when a request stopped being valid: it is added, in the
 * table's sentence, only after the case's own help and only when it is written
 * exactly as UTC ISO 8601 with Z.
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
export function helpFor(reason: unknown, detail?: unknown, helpCase?: unknown, time?: unknown): string | undefined {
  const fromCase = caseHelp(reason, detail, helpCase);
  if (fromCase !== undefined) return timed(reason, helpCase, fromCase, time);
  const row = rowOf(reason, detail);
  if (row === undefined) return undefined;
  return (row.detail === undefined ? undefined : detailHelp(row.key, row.detail)) ?? REASON_HELP.get(row.key);
}

const TIME = new RegExp(`^(?:${d.TIME_PATTERN})$`);

/**
 * `text` with the case's time sentence, when the case has one and `time` is
 * written exactly as UTC ISO 8601 with Z; else `text`. A caller hands over
 * only a time it has checked: one from a signature that holds.
 */
function timed(reason: unknown, helpCase: unknown, text: string, time: unknown): string {
  if (typeof time !== 'string' || !TIME.test(time)) return text;
  const row = d.CASE_TIMES.find(([key, name]) => key === reason && name === helpCase);
  return row === undefined ? text : `${text} ${row[2]}${time}${row[3]}`;
}

/** The help for `helpCase` of the exact `reason`, when it is for `detail`. */
function caseHelp(reason: unknown, detail: unknown, helpCase: unknown): string | undefined {
  if (typeof helpCase !== 'string' || typeof reason !== 'string' || reason.includes('\0')) return undefined;
  const row = d.CASES.find(([key, name]) => key === reason && name === helpCase);
  if (row === undefined) return undefined;
  const given = typeof detail === 'string' && detail !== '' ? detail : null;
  return row[2] === null || row[2] === given ? row[3] : undefined;
}

/**
 * The case of `credential did not verify` that fits what the verifier found:
 * its refusal text, and its cause (for the log) when it gave one. `undefined`
 * when no case fits, so the general help stays. A refusal for the validity
 * window has a case only when the signature was checked too, because only then
 * are the times the signer's. Internal: not exported from the package.
 */
export function verifierHelpCase(reason: unknown, cause?: unknown): string | undefined {
  if (typeof reason !== 'string') return undefined;
  const given = typeof cause === 'string' && cause !== '' ? cause : null;
  return d.VERIFIER_CASES.find(([text, why]) => text === reason && why === given)?.[2];
}

/**
 * The fixed code for a refusal reason, and its detail when there is one: one of
 * {@link REFUSAL_CODES}, or `undefined` when the refusal has no code.
 *
 * A code names a problem with a chain of grants, or a credential that was
 * already used. It is a word from the list and never holds any of the text it
 * was asked about. Use it in logs, tests and programs; the answer to a call is
 * always decided by the check itself, never by a code.
 *
 * @example
 * ```ts
 * import { codeFor } from '@vouch-protocol-official/sdk';
 *
 * console.log(codeFor('scope_exceeds_parent:resource')); // scope_exceeds_parent
 * console.log(codeFor('credential already used')); // nonce_replay
 * console.log(codeFor('no credential')); // undefined
 * ```
 */
export function codeFor(reason: unknown, detail?: unknown): RefusalCode | undefined {
  const row = rowOf(reason, detail);
  if (row === undefined) return undefined;
  return d.DETAIL_CODES.find(([key, text]) => key === row.key && text === row.detail)?.[2] ?? CODE_ROWS.get(row.key);
}

/**
 * The code when `reason` refuses a grant that was handed over as part of a
 * chain. A plain credential's own fault is then a fault of the chain, so a
 * reason with no code of its own gets one here. The few reasons no code fits
 * truthfully stay without, and anything else says the grant has the wrong
 * shape. Internal: not exported from the package.
 */
export function grantCodeFor(reason: unknown): RefusalCode | undefined {
  if (typeof reason !== 'string' || reason === '') return undefined;
  const row = rowOf(reason);
  const code = row && (CODE_ROWS.get(row.key) ?? GRANT_CODE_ROWS.get(row.key));
  // null: the table says that no code fits.
  return code === null ? undefined : (code ?? 'malformed_delegation');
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
    for (const row of d.CASES) texts.add(row[3]);
    for (const [, exact, templates] of d.DETAILS) {
      for (const [, found] of exact) texts.add(found);
      for (const [, found] of templates) texts.add(found);
    }
    TABLE_TEXTS = texts;
  }
  if (typeof text !== 'string') return false;
  if (TABLE_TEXTS.has(text)) return true;
  // A case's help with its time sentence, the time written as UTC with Z.
  for (const [reason, name, before, after] of d.CASE_TIMES) {
    const row = d.CASES.find(([key, caseName]) => key === reason && caseName === name);
    if (row === undefined) continue;
    const lead = `${row[3]} ${before}`;
    if (text.startsWith(lead) && text.endsWith(after) && TIME.test(text.slice(lead.length, text.length - after.length))) {
      return true;
    }
  }
  return false;
}
