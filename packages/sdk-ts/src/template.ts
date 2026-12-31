/**
 * Templates such as `reports/{path}`, filled from a call's arguments.
 *
 * The agent that signs a call and the server that checks it fill one the same
 * way, so both come to the same text. Mirrors vouch/_template.py.
 *
 * A template says what a call acts on, so a filled one keeps two promises:
 *
 * - What stands before a field stays in charge of it. A value that is a place
 *   of its own, such as `/etc/passwd` or `https://other.example/x`, does not
 *   count as something under `reports/`, and neither does one with a `.` or
 *   `..` part, however it is written.
 * - One text stands for one call. The value of a field that another field
 *   follows cannot hold the character between the two, and no value holds
 *   `*`, which a rule reads as a pattern for many names.
 *
 * A value is text, a number, or true or false.
 */

import { WholeNumberError } from './core';
import { canonicalizeExact } from './jcs';

const FIELD = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

/** The kind {@link resourceProblem} gives for an argument that holds a whole number outside the 64-bit range. */
export const WHOLE_NUMBER_KIND = 'WholeNumber';

/**
 * How a template refuses a whole number outside the 64-bit range, after the
 * field's name. It leaves the value out: a refusal can go into a log.
 */
const WIDE_FIELD = 'holds a whole number outside the 64-bit range, which has no exact JSON reading: write it as text';

/**
 * A value that names a place of its own, wherever it is put: an absolute path,
 * a drive letter (`C:`) or a URL.
 */
const ELSEWHERE = /^(?:[/\\]|[a-z]:|(?:https?|wss?|ftp|file):|[a-z][a-z0-9+.-]*:\/\/)/i;

/** What a rule reads as a pattern for many names. */
const PATTERN = /\*/;

/** What a URL parser drops, wherever it stands in a value. */
// eslint-disable-next-line no-control-regex
const DROPPED = /[\x00-\x1f\x7f]/g;

/** The white space a schema or a URL parser may trim off a value's ends. */
const SPACE = '\\x20\\x85\\xa0\\u1680\\u2000-\\u200b\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff';
const LEADING_SPACE = new RegExp(`^[${SPACE}]+`);

/**
 * A `.` or `..` part. One program ends a part at `/`, the next also at `\`,
 * `?`, `#` or `;`, and some read `%2e` and `%2f` first.
 */
const DOTS = new RegExp(
  `(?:^|[/\\\\?#;]|%(?:25)*(?:2f|5c))[${SPACE}]*(?:\\.|%(?:25)*2e){1,2}[${SPACE}]*(?=$|[/\\\\?#;]|%(?:25)*(?:2f|5c))`,
  'gi',
);

/** What `resource` takes on a guarded handler or tool: a template, or a function of the arguments. */
export type Resource = string | ((args: Record<string, unknown>) => string);

/**
 * What an adapter gives a Guard as `resourceError` for a resource it could not compute.
 *
 * @example
 * ```ts
 * import { resourceProblem } from '@vouch-protocol-official/sdk';
 *
 * const resource = (args: { path?: string }) => args.path!.toLowerCase();
 * try {
 *   resource({});
 * } catch (error) {
 *   console.log(resourceProblem(error)); // TypeError
 * }
 * ```
 */
export function resourceProblem(error: unknown): string {
  if (error instanceof TemplateError) return `TemplateError: ${error.message}`;
  // Fixed text with no value in it: it goes into the guard's log.
  if (error instanceof WholeNumberError) return `${WHOLE_NUMBER_KIND}: an argument ${WIDE_FIELD}`;
  return error instanceof Error ? error.name : 'Error';
}

/** A call's arguments do not fit a template. */
export class TemplateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TemplateError';
  }
}

/** One argument as a template shows it: text as it is, a number, true or false as JSON writes them. */
function fieldText(given: unknown, name: string): string {
  const toJSON = (given as { toJSON?: unknown } | null)?.toJSON;
  const value = typeof toJSON === 'function' ? toJSON.call(given) : given; // a Date, for one
  if (typeof value === 'string') return value;
  if (typeof value === 'object') {
    throw new TemplateError(
      `{${name}} is ${Array.isArray(value) ? 'a list' : 'an object'}, and a template takes text, a number, or true or false`,
    );
  }
  try {
    return canonicalizeExact(value);
  } catch (e) {
    // A whole number outside the 64-bit range: JSON keeps only the nearest
    // double of it, so two amounts would fill the template the same way. The
    // refusal names the field and never the value, which may go into a log.
    if (e instanceof WholeNumberError) {
      throw new TemplateError(`{${name}} ${WIDE_FIELD}`);
    }
    throw new TemplateError(`{${name}} has no JSON form`);
  }
}

/**
 * Fill the `{name}` fields of a template from a call's arguments.
 *
 * @throws TemplateError an argument is missing or null, is not text, a number
 *   or a boolean, names a place of its own (an absolute path after a `/`), has
 *   a `.` or `..` part, or makes one with the text around it, holds the
 *   character that ends its field, or holds `*`.
 */
export function fillTemplate(template: string, args: Record<string, unknown>): string {
  const parts = template.split(FIELD); // text, name, text, name, ..., text
  let out = parts[0];
  for (let i = 1; i < parts.length; i += 2) {
    const name = parts[i];
    const after = parts[i + 1];
    const given = Object.prototype.hasOwnProperty.call(args, name) ? args[name] : undefined;
    if (given === undefined || given === null) {
      throw new TemplateError(`the template '${template}' names {${name}}, which this call does not pass`);
    }
    const value = fieldText(given, name);
    if (PATTERN.test(value)) {
      throw new TemplateError(
        `{${name}} holds '*', which a rule reads as a pattern for many names: a template takes one name`,
      );
    }
    const plain = value.replace(DROPPED, '');
    if (plain.match(DOTS)) {
      throw new TemplateError(
        `{${name}} has a '.' or '..' part, so it may lead out of the rest of '${template}': write the path without it`,
      );
    }
    if (parts[i - 1].endsWith('/') && ELSEWHERE.test(plain.replace(LEADING_SPACE, ''))) {
      throw new TemplateError(`{${name}} is a place of its own, so it is not under the rest of '${template}'`);
    }
    if (after.startsWith('/') && (value === '' || value.endsWith('/'))) {
      throw new TemplateError(`{${name}} leaves an empty part in '${template}'`);
    }
    if (i + 2 < parts.length) {
      if (!after) throw new TemplateError(`nothing stands between {${name}} and the next field in '${template}'`);
      const ends = String.fromCodePoint(after.codePointAt(0)!);
      if (value.includes(ends)) {
        throw new TemplateError(`{${name}} holds '${ends}', which ends that field in '${template}': put {${name}} last in it`);
      }
    }
    out += value + after;
  }
  const own = template.replace(FIELD, 'x').match(DOTS)?.length ?? 0; // what the author wrote there
  if ((out.replace(DROPPED, '').match(DOTS)?.length ?? 0) > own) {
    throw new TemplateError(`these arguments give '${template}' a '.' or '..' part`);
  }
  return out;
}

/** The names a template fills, in order. */
export function fieldNames(template: string): string[] {
  return [...template.matchAll(FIELD)].map((match) => match[1]);
}

/**
 * A name without its letter case. It goes through small, capital and small letters, as some letters have more than
 * one form of each: the long s (U+017F) is an s, and the Kelvin sign (U+212A) is a k. An i is an i with a dot or
 * without one, as some readers take them.
 */
export function foldedName(name: string): string {
  return name.replace(/[\u0130\u0131]/g, 'i').toLowerCase().toUpperCase().toLowerCase();
}

/**
 * A member of `held` whose name differs from `name` only in letter case, or undefined. Many readers take the two for
 * one, so what is checked and what a handler reads could be two different values.
 */
export function otherSpelling(name: string, held: Record<string, unknown>): string | undefined {
  const folded = foldedName(name);
  return Object.keys(held).find((other) => other !== name && foldedName(other) === folded);
}

/** Why a call to a tool whose template names none of its arguments is refused. */
export const NAMES_NO_ARGUMENT = "the resource template names none of the tool's arguments";

/**
 * True when `resource` is a template with no `{name}` field, for a tool or a
 * call that has arguments (the credential aside): one credential for it would
 * cover any arguments. Mirrors names_no_argument in vouch/_template.py.
 */
export function namesNoArgument(resource: unknown, names: readonly string[]): boolean {
  if (typeof resource !== 'string' || resource.match(FIELD) !== null) return false;
  return names.some((name) => name !== 'credential');
}

/**
 * Refuse a `resource` that could not work, when it is given.
 *
 * @param takes says whether the tool has an argument of that name; leave it
 *   out when its arguments are not known.
 * @throws TypeError neither a template nor a function, an empty template, one
 *   with braces that are not a `{name}` field, one with two fields and nothing
 *   between them, or one that names something the tool does not take.
 *
 * @example
 * ```ts
 * import { checkResource } from '@vouch-protocol-official/sdk';
 *
 * const takes = (name: string) => name === 'path';
 * checkResource('reports/{path}', 'read_report', takes); // fine
 * // TypeError, because {file} is not one of its arguments:
 * // checkResource('reports/{file}', 'read_report', takes);
 * ```
 */
export function checkResource(resource: unknown, tool: string, takes?: (name: string) => boolean): void {
  if (resource === undefined || typeof resource === 'function') return;
  if (typeof resource !== 'string') {
    throw new TypeError(
      `tool '${tool}': resource takes a template such as "reports/{path}", or a function of the tool's arguments`,
    );
  }
  if (!resource || /[{}]/.test(resource.replace(FIELD, ''))) {
    throw new TypeError(
      `tool '${tool}': the resource template '${resource}' may hold text and {name} fields only`,
    );
  }
  if (resource.includes('}{')) {
    throw new TypeError(
      `tool '${tool}': put a character such as / between the fields of the resource template '${resource}', ` +
        'so that one text stands for one call',
    );
  }
  for (const [, name] of resource.matchAll(FIELD)) {
    if (takes && !takes(name)) {
      throw new TypeError(
        `tool '${tool}': the resource template '${resource}' names {${name}}, which is not one of its arguments`,
      );
    }
  }
}
