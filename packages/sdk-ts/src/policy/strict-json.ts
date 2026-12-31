/**
 * A strict JSON reader for the policy file.
 *
 * `JSON.parse` keeps the last of two equal keys without a word, turns
 * `1e999` into Infinity and accepts lone surrogates. A policy file must never
 * be read that loosely, so this reader reports each of those with its JSON
 * pointer, and refuses nesting deeper than 64 and integers longer than 4,300
 * digits. Mirrors vouch/policy/_file.py.
 */

export const MAX_DEPTH = 64;
export const MAX_INT_DIGITS = 4300;

/** A problem inside an otherwise readable document: [pointer, message]. */
export type Problem = [string, string];

export class JsonSyntaxError extends Error {
  /** @param line the line the parser stopped at, counted from 1. */
  constructor(
    message: string,
    readonly line?: number,
  ) {
    super(message);
    this.name = 'JsonSyntaxError';
  }
}

export class JsonTooDeepError extends Error {
  constructor() {
    super('nested too deeply');
    this.name = 'JsonTooDeepError';
  }
}

/**
 * Numbers written with a "." or an exponent ("8.0", "1e3"). Python reads
 * them as floats, so an integer setting refuses them even when the value is
 * whole; JavaScript has one number type, so the reader notes them here, by
 * the container and key that hold them.
 */
const DECIMALS = new WeakMap<object, Set<string>>();

function markDecimal(container: object, key: string): void {
  let keys = DECIMALS.get(container);
  if (!keys) {
    keys = new Set();
    DECIMALS.set(container, keys);
  }
  keys.add(key);
}

/** Whether `container[key]` was written as a decimal number (see DECIMALS). */
export function isDecimal(container: object, key: string): boolean {
  return DECIMALS.get(container)?.has(key) ?? false;
}

/** A value as the Python reference prints it: a whole decimal is "8.0". */
export function decimalText(value: number): string {
  return Number.isInteger(value) && Math.abs(value) < 1e16 ? `${value}.0` : String(value);
}

/** One JSON pointer reference token (RFC 6901 escaping). */
export function pointerToken(key: string): string {
  return key.replace(/~/g, '~0').replace(/\//g, '~1');
}

function cut(value: string): string {
  return value.length <= 80 ? value : `${value.slice(0, 77)}...`;
}

export function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Parse `text` as strict JSON.
 *
 * `asServers` is for a request's body, where only the amount matters: it takes
 * what the servers' own readers take elsewhere in it, a number too large to be
 * finite (as Infinity) and half of a surrogate pair, and it nests to `depth`.
 *
 * @returns the document and the problems found inside it (duplicate keys,
 *   numbers too large to be finite).
 * @throws JsonSyntaxError the text is not JSON (or holds a lone surrogate or
 *   an integer longer than 4,300 digits).
 * @throws JsonTooDeepError it nests more than 64 levels.
 */
export function parseStrictJson(
  text: string,
  { asServers = false, depth: most = MAX_DEPTH }: { asServers?: boolean; depth?: number } = {},
): { document: unknown; problems: Problem[] } {
  let i = 0;
  const problems: Problem[] = [];
  let lastDecimal = false;

  const fail = (what = 'unexpected text'): never => {
    throw new JsonSyntaxError(`${what} at offset ${i}`, text.slice(0, i).split('\n').length);
  };
  const ws = (): void => {
    while (i < text.length && ' \t\n\r'.includes(text[i])) i++;
  };

  const str = (): string => {
    if (text[i] !== '"') fail('expected a string');
    i++;
    let out = '';
    for (;;) {
      if (i >= text.length) fail('unterminated string');
      const ch = text[i];
      if (ch === '"') {
        i++;
        break;
      }
      if (ch === '\\') {
        const esc = text[i + 1];
        i += 2;
        if (esc === 'u') {
          const hex = text.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('bad \\u escape');
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else {
          const map: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
          if (!(esc in map)) fail('bad escape');
          out += map[esc];
        }
        continue;
      }
      if (ch.charCodeAt(0) < 0x20) fail('control character in a string');
      out += ch;
      i++;
    }
    if (!asServers && hasLoneSurrogate(out)) fail('lone surrogate');
    return out;
  };

  const num = (pointer: string): number => {
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) fail('bad number');
    const raw = m![0];
    i += raw.length;
    lastDecimal = Boolean(m![2] || m![3]);
    if (!m![2] && !m![3] && m![1].length > MAX_INT_DIGITS) fail('integer too long');
    const value = Number(raw);
    if (!asServers && !Number.isFinite(value)) {
      problems.push([pointer || '/', 'NaN and Infinity are not allowed']);
      return Number.NaN;
    }
    return value;
  };

  const value = (pointer: string, depth: number): unknown => {
    ws();
    const ch = text[i];
    if (ch === '{' || ch === '[') {
      if (depth + 1 > most) throw new JsonTooDeepError();
    }
    if (ch === '{') {
      i++;
      const out: Record<string, unknown> = Object.create(null);
      const seen = new Set<string>();
      const dups: string[] = [];
      ws();
      if (text[i] === '}') {
        i++;
        return out;
      }
      for (;;) {
        ws();
        const key = str();
        ws();
        if (text[i] !== ':') fail('expected ":"');
        i++;
        lastDecimal = false;
        const item = value(`${pointer}/${pointerToken(key)}`, depth + 1);
        if (typeof item === 'number' && lastDecimal) markDecimal(out, key);
        if (seen.has(key)) {
          if (!dups.includes(key)) dups.push(key);
        }
        seen.add(key);
        out[key] = item;
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === '}') {
          i++;
          break;
        }
        fail('expected "," or "}"');
      }
      for (const dup of dups) problems.push([pointer || '/', `duplicate key "${cut(dup)}"`]);
      return out;
    }
    if (ch === '[') {
      i++;
      const out: unknown[] = [];
      ws();
      if (text[i] === ']') {
        i++;
        return out;
      }
      for (;;) {
        lastDecimal = false;
        const item = value(`${pointer}/${out.length}`, depth + 1);
        if (typeof item === 'number' && lastDecimal) markDecimal(out, String(out.length));
        out.push(item);
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === ']') {
          i++;
          break;
        }
        fail('expected "," or "]"');
      }
      return out;
    }
    if (ch === '"') return str();
    if (text.startsWith('true', i)) {
      i += 4;
      return true;
    }
    if (text.startsWith('false', i)) {
      i += 5;
      return false;
    }
    if (text.startsWith('null', i)) {
      i += 4;
      return null;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) return num(pointer);
    if (text.startsWith('NaN', i) || text.startsWith('Infinity', i) || text.startsWith('-Infinity', i)) {
      fail('NaN and Infinity are not JSON');
    }
    return fail();
  };

  const document = value('', 0);
  ws();
  if (i !== text.length) fail('text after the document');
  return { document, problems };
}

/**
 * Walk a parsed YAML document the way the JSON reader would. The result is
 * built from objects with no prototype, so a key like "__proto__" is an
 * ordinary key, and decimal marks on the input carry over. The depth limit
 * counts containers only, as in the JSON reader.
 */
export function checkPlainDocument(document: unknown, problems: Problem[]): unknown {
  const walk = (v: unknown, pointer: string, depth: number): unknown => {
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) {
        problems.push([pointer || '/', 'NaN and Infinity are not allowed']);
        return Number.NaN;
      }
      return v;
    }
    if (typeof v === 'string') {
      if (hasLoneSurrogate(v)) throw new JsonSyntaxError('lone surrogate');
      return v;
    }
    if (v === null || typeof v === 'boolean') return v;
    if (Array.isArray(v)) {
      if (depth > MAX_DEPTH) throw new JsonTooDeepError();
      const out = v.map((item, index) => walk(item, `${pointer}/${index}`, depth + 1));
      v.forEach((_item, index) => {
        if (isDecimal(v, String(index))) markDecimal(out, String(index));
      });
      return out;
    }
    const proto = typeof v === 'object' ? Object.getPrototypeOf(v) : undefined;
    if (typeof v === 'object' && (proto === Object.prototype || proto === null)) {
      if (depth > MAX_DEPTH) throw new JsonTooDeepError();
      const out: Record<string, unknown> = Object.create(null);
      for (const key of Object.keys(v as object)) {
        out[key] = walk((v as Record<string, unknown>)[key], `${pointer}/${pointerToken(key)}`, depth + 1);
        if (isDecimal(v as object, key)) markDecimal(out, key);
      }
      return out;
    }
    throw new JsonSyntaxError('not a JSON value');
  };
  return walk(document, '', 1);
}

/** The parts of the yaml package's document model the reader below uses. */
export interface YamlModel {
  isMap(node: unknown): boolean;
  isSeq(node: unknown): boolean;
  isScalar(node: unknown): boolean;
}

const YAML_INT = /^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$/;
const YAML_FLOAT_TAG = 'tag:yaml.org,2002:float';

/**
 * Turn a parsed YAML node tree into plain values with no-prototype objects,
 * the way the Python reference reads it: every key must be a string, and a
 * number the core schema reads as a float ("8.0", "!!float 8") is marked as
 * a decimal. Anchors and aliases are refused before this runs.
 */
export function yamlNodeToPlain(model: YamlModel, node: unknown): unknown {
  const walk = (n: unknown, depth: number): unknown => {
    if (n === null || n === undefined) return null;
    if (model.isMap(n)) {
      if (depth > MAX_DEPTH) throw new JsonTooDeepError();
      const out: Record<string, unknown> = Object.create(null);
      for (const pair of (n as { items: { key: unknown; value: unknown }[] }).items) {
        const k = pair.key as { value?: unknown; tag?: string } | null;
        if (!model.isScalar(k) || typeof k!.value !== 'string' || (k!.tag && k!.tag !== 'tag:yaml.org,2002:str')) {
          throw new JsonSyntaxError('keys must be strings');
        }
        const key = k!.value as string;
        if (Object.prototype.hasOwnProperty.call(out, key)) throw new JsonSyntaxError('duplicate key');
        out[key] = walk(pair.value, depth + 1);
        if (isFloatScalar(pair.value)) markDecimal(out, key);
      }
      return out;
    }
    if (model.isSeq(n)) {
      if (depth > MAX_DEPTH) throw new JsonTooDeepError();
      const out: unknown[] = [];
      for (const item of (n as { items: unknown[] }).items) {
        if (isFloatScalar(item)) markDecimal(out, String(out.length));
        out.push(walk(item, depth + 1));
      }
      return out;
    }
    if (model.isScalar(n)) {
      const value = (n as { value: unknown }).value;
      if (value === null || typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value;
    }
    throw new JsonSyntaxError('not a JSON value');
  };
  const isFloatScalar = (n: unknown): boolean => {
    if (!model.isScalar(n)) return false;
    const s = n as { value: unknown; tag?: string; source?: string };
    if (typeof s.value !== 'number') return false;
    if (s.tag === YAML_FLOAT_TAG) return true;
    return !s.tag && !YAML_INT.test(String(s.source ?? ''));
  };
  return walk(node, 1);
}
