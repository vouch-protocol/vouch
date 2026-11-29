/**
 * Small helpers that reproduce what the Python reference implementation does
 * byte for byte, where Node's own functions behave differently.
 *
 *   - `pyJsonDumps` writes JSON the way Python's `json.dumps` does: the same
 *     separators, `sort_keys` in code point order, and `ensure_ascii`, which
 *     escapes every character outside printable ASCII as a lowercase `\uXXXX`.
 *     `JSON.stringify` leaves non-ASCII characters as they are.
 *   - `pyB64Decode` is a port of CPython's `binascii.a2b_base64`, in its strict
 *     form (`base64.b64decode(s, validate=True)`) and its lenient form
 *     (`base64.b64decode(s)`), so a key file is accepted or refused exactly as
 *     the Python keystore accepts or refuses it.
 *   - `pyTruthy` is Python's truth test for a parsed JSON value.
 *   - `parsePyJson` reads JSON text the way Python's `json.loads` does, and
 *     keeps what `JSON.parse` loses: a number written with a fraction or an
 *     exponent stays a float (`PyFloat`), and an integer too large for a
 *     double stays exact (a `bigint`). Rules such as "v must be the integer 1"
 *     then mean the same thing in both languages.
 *
 * Internal to the SDK; not exported from the package index.
 */

/** A JSON number written with a fraction or an exponent: a float in Python. */
export class PyFloat {
  constructor(readonly value: number) {}
}

/** Raised for text Python's `json.loads` refuses. */
export class PyJsonError extends Error {}

/**
 * Raised when `uniqueMembers` is set and an object names a member twice, when
 * that object closes (where Python's `object_pairs_hook` sees it).
 */
export class PyRepeatedMember extends Error {}

/**
 * Raised when an integer has more digits than `maxIntDigits` allows (CPython
 * refuses to read one longer than 4300 digits).
 */
export class PyNumberTooLong extends Error {}

/** CPython's limit on the digits of an integer it reads from text. */
export const PY_INT_MAX_DIGITS = 4300;

export interface ParsePyJsonOptions {
  /** Accept `NaN`, `Infinity` and `-Infinity`, as `json.loads` does by default. */
  constants?: boolean;
  /**
   * Called with each number as it is written, in document order, before it is
   * converted. Throwing stops the parse, as Python's `parse_int` and
   * `parse_float` hooks do.
   */
  onNumber?: (lexeme: string, isFloat: boolean) => void;
  /**
   * How deeply objects and lists may nest before the text is refused, as
   * Python's decoder refuses it (CPython 3.12 stops at 9997 levels).
   */
  maxDepth?: number;
  /**
   * Refuse an object that names the same member twice, as the Python readers
   * do with an `object_pairs_hook`: readers differ on which copy wins.
   */
  uniqueMembers?: boolean;
  /** Refuse an integer with more digits than this (PyNumberTooLong). */
  maxIntDigits?: number;
}

/** The nesting CPython 3.12's json decoder reaches before it gives up. */
export const PY_JSON_MAX_DEPTH = 9997;

/** Where `parsePyJson` keeps an object's keys in the order Python keeps them. */
const PY_KEY_ORDER = Symbol('pyKeyOrder');

/**
 * An object's keys in the order Python's dict has them: the order they were
 * first written. JavaScript puts keys that look like array indexes ("1", "2")
 * first, so objects read by `parsePyJson` carry their written order.
 */
export function pyKeys(obj: object): string[] {
  const own = Object.keys(obj);
  const order = (obj as { [PY_KEY_ORDER]?: string[] })[PY_KEY_ORDER];
  if (!order) return own;
  const present = new Set(own);
  const out = order.filter((k) => present.has(k));
  if (out.length !== own.length) {
    const seen = new Set(out);
    for (const k of own) if (!seen.has(k)) out.push(k);
  }
  return out;
}

const JSON_WHITESPACE = new Set([' ', '\t', '\n', '\r']);
const JSON_ESCAPES: Record<string, string> = {
  '"': '"',
  '\\': '\\',
  '/': '/',
  b: '\b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
};

/**
 * Parse JSON text as Python's `json.loads(text)` does, in document order.
 *
 * Integers come back as numbers, or as bigints when they do not fit a double
 * exactly. Numbers with a fraction or an exponent come back as `PyFloat`.
 * Objects keep the first position and the last value of a repeated key.
 *
 * @throws PyJsonError for text that is not JSON, or for a constant when
 *   `constants` is not set. Errors thrown by `onNumber` pass through.
 */
export function parsePyJson(text: string, opts: ParsePyJsonOptions = {}): unknown {
  const maxDepth = opts.maxDepth ?? PY_JSON_MAX_DEPTH;
  let at = 0;
  const fail = (what: string): never => {
    throw new PyJsonError(`${what} at character ${at}`);
  };
  const skip = (): void => {
    while (at < text.length && JSON_WHITESPACE.has(text[at])) at++;
  };
  const isDigit = (ch: string | undefined): boolean => ch !== undefined && ch >= '0' && ch <= '9';

  const constant = (name: string, value: number): PyFloat => {
    if (!opts.constants) fail(`${name} is not JSON`);
    at += name.length;
    return new PyFloat(value);
  };

  const number = (): unknown => {
    const start = at;
    if (text[at] === '-') at++;
    if (text[at] === '0') {
      at++;
    } else if (isDigit(text[at]) && text[at] !== '0') {
      while (isDigit(text[at])) at++;
    } else {
      fail('Expecting value');
    }
    let isFloat = false;
    if (text[at] === '.' && isDigit(text[at + 1])) {
      isFloat = true;
      at++;
      while (isDigit(text[at])) at++;
    }
    if ((text[at] === 'e' || text[at] === 'E') &&
      (isDigit(text[at + 1]) || ((text[at + 1] === '+' || text[at + 1] === '-') && isDigit(text[at + 2])))) {
      isFloat = true;
      at += 2;
      while (isDigit(text[at])) at++;
    }
    const lexeme = text.slice(start, at);
    if (!isFloat && opts.maxIntDigits !== undefined) {
      const digits = lexeme.length - (lexeme.startsWith('-') ? 1 : 0);
      if (digits > opts.maxIntDigits) throw new PyNumberTooLong(lexeme.slice(0, 20));
    }
    opts.onNumber?.(lexeme, isFloat);
    if (isFloat) return new PyFloat(Number(lexeme));
    const exact = BigInt(lexeme);
    return exact >= BigInt(Number.MIN_SAFE_INTEGER) && exact <= BigInt(Number.MAX_SAFE_INTEGER)
      ? Number(exact)
      : exact;
  };

  const string = (): string => {
    at++; // the opening quote
    let out = '';
    let chunk = at;
    while (true) {
      if (at >= text.length) fail('Unterminated string');
      const ch = text[at];
      if (ch === '"') {
        out += text.slice(chunk, at);
        at++;
        return out;
      }
      if (ch.charCodeAt(0) < 0x20) fail('Invalid control character');
      if (ch !== '\\') {
        at++;
        continue;
      }
      out += text.slice(chunk, at);
      const esc = text[at + 1];
      if (esc === 'u') {
        const hex = text.slice(at + 2, at + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('Invalid \\uXXXX escape');
        out += String.fromCharCode(parseInt(hex, 16));
        at += 6;
      } else if (esc !== undefined && JSON_ESCAPES[esc] !== undefined) {
        out += JSON_ESCAPES[esc];
        at += 2;
      } else {
        fail('Invalid \\escape');
      }
      chunk = at;
    }
  };

  // An open object or list. The parse keeps these on its own stack, not the
  // JavaScript call stack, so how deep a text may nest does not depend on the
  // engine's stack size.
  interface ObjectFrame {
    obj: Record<string, unknown>;
    order: string[];
    repeated: string | null;
    key: string;
  }
  type Frame = { list: unknown[] } | ObjectFrame;
  const frames: Frame[] = [];
  const OPEN = Symbol('open');

  /** Read the key of the next member of the object on top, and its ':'. */
  const memberKey = (frame: ObjectFrame): void => {
    skip();
    if (text[at] !== '"') fail('Expecting property name enclosed in double quotes');
    frame.key = string();
    skip();
    if (text[at] !== ':') fail("Expecting ':' delimiter");
    at++;
  };

  /** Read a scalar, or open an object or list (returning OPEN, or the empty one). */
  const begin = (): unknown => {
    skip();
    const ch = text[at];
    if (ch === '"') return string();
    if (ch === '{' || ch === '[') {
      if (frames.length + 1 > maxDepth) fail('it is nested too deeply');
      at++;
      skip();
      if (ch === '{') {
        const obj: Record<string, unknown> = {};
        const order: string[] = [];
        Object.defineProperty(obj, PY_KEY_ORDER, { value: order, enumerable: false });
        if (text[at] === '}') {
          at++;
          return obj;
        }
        const frame: ObjectFrame = { obj, order, repeated: null, key: '' };
        frames.push(frame);
        memberKey(frame);
        return OPEN;
      }
      if (text[at] === ']') {
        at++;
        return [];
      }
      frames.push({ list: [] });
      return OPEN;
    }
    if (text.startsWith('true', at)) {
      at += 4;
      return true;
    }
    if (text.startsWith('false', at)) {
      at += 5;
      return false;
    }
    if (text.startsWith('null', at)) {
      at += 4;
      return null;
    }
    if (text.startsWith('NaN', at)) return constant('NaN', NaN);
    if (text.startsWith('Infinity', at)) return constant('Infinity', Infinity);
    if (text.startsWith('-Infinity', at)) return constant('-Infinity', -Infinity);
    return number();
  };

  let value = begin();
  for (;;) {
    if (value === OPEN) {
      value = begin();
      continue;
    }
    const top = frames[frames.length - 1];
    if (top === undefined) break;
    if ('list' in top) {
      top.list.push(value);
      skip();
      if (text[at] === ']') {
        at++;
        frames.pop();
        value = top.list;
        continue;
      }
      if (text[at] !== ',') fail("Expecting ',' delimiter");
      at++;
      value = begin();
      continue;
    }
    // A repeated key keeps its first place and its last value, as in Python.
    if (!Object.prototype.hasOwnProperty.call(top.obj, top.key)) top.order.push(top.key);
    else if (top.repeated === null) top.repeated = top.key;
    // Own data property, so a key such as "__proto__" is kept as data.
    Object.defineProperty(top.obj, top.key, { value, writable: true, enumerable: true, configurable: true });
    skip();
    if (text[at] === '}') {
      at++;
      frames.pop();
      // Where Python's object_pairs_hook sees the object: when it closes.
      if (top.repeated !== null && opts.uniqueMembers) throw new PyRepeatedMember(top.repeated);
      value = top.obj;
      continue;
    }
    if (text[at] !== ',') fail("Expecting ',' delimiter");
    at++;
    memberKey(top);
    value = begin();
  }
  skip();
  if (at !== text.length) fail('Extra data');
  return value;
}

/**
 * True when objects and lists in `text` nest deeper than `limit` levels (the
 * outermost is level 1). Counts "[" and "{" outside strings, honouring
 * escapes, without parsing anything else, so the answer is the same whatever
 * else is wrong with the text and whatever stack the reader has.
 */
export function nestingTooDeep(text: string | Uint8Array, limit: number): boolean {
  // On bytes the same rules hold: the characters counted are ASCII, and no
  // byte of a longer UTF-8 sequence is below 0x80.
  const at = typeof text === 'string' ? (i: number) => text.charCodeAt(i) : (i: number) => text[i];
  let depth = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = at(i);
    if (inString) {
      if (ch === 0x5c /* \ */) i++;
      else if (ch === 0x22 /* " */) inString = false;
      continue;
    }
    if (ch === 0x22) inString = true;
    else if (ch === 0x5b /* [ */ || ch === 0x7b /* { */) {
      if (++depth > limit) return true;
    } else if (ch === 0x5d /* ] */ || ch === 0x7d /* } */) {
      depth--;
    }
  }
  return false;
}

/** True when a string holds no lone UTF-16 surrogate (Python can encode it). */
export function isWellFormedText(text: string): boolean {
  return !/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(text);
}

/** True when every string in a parsed JSON value, keys included, is well formed. */
export function allTextWellFormed(value: unknown): boolean {
  return requestProblem(value, Infinity) === null;
}

/**
 * Why a parsed request cannot be signed exactly, or null: "text" for a string
 * that is not valid Unicode (a lone surrogate, keys included), "depth" for
 * objects and lists nested deeper than `maxDepth` (the top level is 1).
 *
 * The walk is the same stack walk as the Python sidecar's `_request_problem`,
 * in the same order, so a request with both problems gets the same answer.
 */
export function requestProblem(value: unknown, maxDepth: number): 'text' | 'depth' | null {
  const stack: Array<[unknown, number]> = [[value, 1]];
  while (stack.length > 0) {
    const [item, depth] = stack.pop() as [unknown, number];
    if (typeof item === 'string') {
      if (!isWellFormedText(item)) return 'text';
    } else if (Array.isArray(item) || isJsonObject(item)) {
      if (depth > maxDepth) return 'depth';
      if (Array.isArray(item)) {
        for (const v of item) stack.push([v, depth + 1]);
      } else {
        const keys = pyKeys(item);
        for (const k of keys) stack.push([k, depth]);
        for (const k of keys) stack.push([item[k], depth + 1]);
      }
    }
  }
  return null;
}

/**
 * The same value with every `PyFloat` turned back into a number (and every
 * bigint into the nearest number), for code that takes plain JSON values.
 */
export function plainJson(value: unknown): unknown {
  if (value instanceof PyFloat) return value.value;
  if (typeof value === 'bigint') return Number(value);
  if (Array.isArray(value)) return value.map(plainJson);
  if (isJsonObject(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      Object.defineProperty(out, k, { value: plainJson(v), writable: true, enumerable: true, configurable: true });
    }
    return out;
  }
  return value;
}

/** Options for {@link pyJsonDumps}, named after Python's keyword arguments. */
export interface PyJsonDumpsOptions {
  /** Sort object members by key, in code point order (`sort_keys=True`). */
  sortKeys?: boolean;
  /**
   * The item and key separators. Python's default is `[', ', ': ']`, or
   * `[',', ': ']` when `indent` is set.
   */
  separators?: [string, string];
  /** Pretty-print with this many spaces per level (`indent=N`). */
  indent?: number;
}

/**
 * Serialize a JSON value exactly as Python's `json.dumps(value, ...)` does
 * with `ensure_ascii=True` (Python's default).
 *
 * Numbers that are whole are written as integers. Other numbers are written
 * the way Python writes a float (`repr`), for example `1e-07` and `0.5`.
 */
export function pyJsonDumps(value: unknown, opts: PyJsonDumpsOptions = {}): string {
  const indent = opts.indent;
  const [itemSep, keySep] =
    opts.separators ?? (indent === undefined ? [', ', ': '] : [',', ': ']);
  const sortKeys = opts.sortKeys ?? false;

  const encode = (v: unknown, level: number): string => {
    if (v === null) return 'null';
    if (v === true) return 'true';
    if (v === false) return 'false';
    if (typeof v === 'number') return pyNumber(v);
    if (typeof v === 'bigint') return v.toString();
    if (v instanceof PyFloat) return pyFloatRepr(v.value);
    if (typeof v === 'string') return pyString(v);
    if (Array.isArray(v)) {
      if (v.length === 0) return '[]';
      const parts = v.map((item) => encode(item === undefined ? null : item, level + 1));
      return wrap('[', ']', parts, level);
    }
    if (typeof v === 'object') {
      let keys = pyKeys(v as Record<string, unknown>).filter(
        (k) => (v as Record<string, unknown>)[k] !== undefined
      );
      if (keys.length === 0) return '{}';
      if (sortKeys) keys = [...keys].sort(compareCodePoints);
      const parts = keys.map(
        (k) => pyString(k) + keySep + encode((v as Record<string, unknown>)[k], level + 1)
      );
      return wrap('{', '}', parts, level);
    }
    throw new TypeError(`Object of type ${typeof v} is not JSON serializable`);
  };

  const wrap = (open: string, close: string, parts: string[], level: number): string => {
    if (indent === undefined) return open + parts.join(itemSep) + close;
    const inner = '\n' + ' '.repeat(indent * (level + 1));
    const outer = '\n' + ' '.repeat(indent * level);
    return open + inner + parts.join(itemSep + inner) + outer + close;
  };

  return encode(value, 0);
}

const SHORT_ESCAPES: Record<string, string> = {
  '\\': '\\\\',
  '"': '\\"',
  '\b': '\\b',
  '\f': '\\f',
  '\n': '\\n',
  '\r': '\\r',
  '\t': '\\t',
};

/**
 * A JSON string as Python's `ensure_ascii` encoder writes it. JavaScript
 * strings are UTF-16, so a character above U+FFFF is already a surrogate pair
 * and comes out as two escapes, as in Python.
 */
function pyString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const code = s.charCodeAt(i);
    const short = SHORT_ESCAPES[ch];
    if (short !== undefined) {
      out += short;
    } else if (code < 0x20 || code > 0x7e) {
      out += '\\u' + code.toString(16).padStart(4, '0');
    } else {
      out += ch;
    }
  }
  return out + '"';
}

/** Compare two strings by Unicode code point, as Python sorts `str`. */
function compareCodePoints(a: string, b: string): number {
  const ca = Array.from(a);
  const cb = Array.from(b);
  const n = Math.min(ca.length, cb.length);
  for (let i = 0; i < n; i++) {
    const x = ca[i].codePointAt(0) as number;
    const y = cb[i].codePointAt(0) as number;
    if (x !== y) return x - y;
  }
  return ca.length - cb.length;
}

/** A number as Python writes it: whole numbers as `int`, others as `repr(float)`. */
function pyNumber(n: number): string {
  if (!Number.isFinite(n)) {
    throw new TypeError(`Out of range float values are not JSON compliant: ${n}`);
  }
  if (Number.isInteger(n)) return BigInt(n).toString();
  return pyFloatRepr(n);
}

/** Python's `repr(float)`, which `json.dumps` writes for a float. */
function pyFloatRepr(n: number): string {
  if (Number.isNaN(n)) return 'NaN';
  if (n === Infinity) return 'Infinity';
  if (n === -Infinity) return '-Infinity';
  if (n === 0) return Object.is(n, -0) ? '-0.0' : '0.0';
  // The shortest digits that round-trip, which both languages agree on.
  const [mantissa, expPart] = n.toExponential().split('e');
  const exp = Number(expPart);
  const negative = mantissa.startsWith('-');
  const digits = mantissa.replace('-', '').replace('.', '');
  let body: string;
  if (exp < -4 || exp >= 16) {
    const lead = digits[0] + (digits.length > 1 ? '.' + digits.slice(1) : '');
    const sign = exp < 0 ? '-' : '+';
    body = lead + 'e' + sign + String(Math.abs(exp)).padStart(2, '0');
  } else if (exp < 0) {
    body = '0.' + '0'.repeat(-exp - 1) + digits;
  } else if (digits.length > exp + 1) {
    body = digits.slice(0, exp + 1) + '.' + digits.slice(exp + 1);
  } else {
    body = digits + '0'.repeat(exp + 1 - digits.length) + '.0';
  }
  return (negative ? '-' : '') + body;
}

// ---------------------------------------------------------------------------
// base64, as CPython decodes it
// ---------------------------------------------------------------------------

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_VALUE = new Map<string, number>([...B64_ALPHABET].map((c, i) => [c, i]));

/** Raised for input Python's base64 decoder refuses. */
export class PyBase64Error extends Error {}

/**
 * Decode standard base64 exactly as Python 3.11+ does.
 *
 * With `strict` this is `base64.b64decode(text, validate=True)`: only the
 * alphabet and correct padding are accepted, and nothing may follow the
 * padding. Without it this is `base64.b64decode(text)`: other characters are
 * skipped and decoding stops at the first complete padding.
 *
 * Like Python, unused low bits in the last character are ignored, so two
 * spellings can decode to the same bytes. Callers that need one spelling
 * re-encode and compare.
 *
 * @throws PyBase64Error for input Python refuses, including non-strings.
 */
export function pyB64Decode(text: unknown, strict: boolean): Uint8Array {
  if (typeof text !== 'string') {
    throw new PyBase64Error('argument should be a bytes-like object or ASCII string');
  }
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) > 0x7f) {
      throw new PyBase64Error('string argument should contain only ASCII characters');
    }
  }
  const out: number[] = [];
  let quadPos = 0;
  let leftChar = 0;
  let pads = 0;
  let paddingStarted = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '=') {
      paddingStarted = true;
      if (strict && quadPos === 0) {
        throw new PyBase64Error(i === 0 ? 'Leading padding not allowed' : 'Excess padding not allowed');
      }
      if (quadPos >= 2 && quadPos + ++pads >= 4) {
        // A complete pad sequence ends the data.
        if (strict && i + 1 < text.length) {
          throw new PyBase64Error('Excess data after padding');
        }
        return new Uint8Array(out);
      }
      continue;
    }
    const value = B64_VALUE.get(ch);
    if (value === undefined) {
      if (strict) throw new PyBase64Error('Only base64 data is allowed');
      continue;
    }
    if (strict && paddingStarted) {
      throw new PyBase64Error('Discontinuous padding not allowed');
    }
    pads = 0;
    switch (quadPos) {
      case 0:
        quadPos = 1;
        leftChar = value;
        break;
      case 1:
        quadPos = 2;
        out.push(((leftChar << 2) | (value >> 4)) & 0xff);
        leftChar = value & 0x0f;
        break;
      case 2:
        quadPos = 3;
        out.push(((leftChar << 4) | (value >> 2)) & 0xff);
        leftChar = value & 0x03;
        break;
      default:
        quadPos = 0;
        out.push(((leftChar << 6) | value) & 0xff);
        leftChar = 0;
    }
  }
  if (quadPos === 1) {
    throw new PyBase64Error(
      'Invalid base64-encoded string: number of data characters cannot be 1 more than a multiple of 4'
    );
  }
  if (quadPos !== 0) throw new PyBase64Error('Incorrect padding');
  return new Uint8Array(out);
}

/**
 * Strict base64url, as a JWK member: the URL-safe alphabet, written the one
 * canonical way, with no padding or exactly the padding its length needs
 * ("==" after 4n + 2 characters, "=" after 4n + 3), as Python's
 * `_b64url_decode` in the sidecar and `_strict_b64url` in the keystore read it.
 *
 * @throws PyBase64Error for anything else, including non-strings.
 */
export function strictB64url(value: unknown): Uint8Array {
  if (typeof value !== 'string') throw new PyBase64Error('not base64url');
  const text = value.replace(/=+$/, '');
  if (!text || !/^[A-Za-z0-9_-]+$/.test(text) || text.length % 4 === 1) {
    throw new PyBase64Error('not base64url');
  }
  const padding = value.length - text.length;
  if (padding !== 0 && padding !== (4 - (text.length % 4)) % 4) throw new PyBase64Error('not base64url');
  const raw = Buffer.from(text, 'base64url');
  if (raw.toString('base64url') !== text) throw new PyBase64Error('not canonical base64url');
  return new Uint8Array(raw);
}

/** Standard base64 with padding, as Python's `base64.b64encode` writes it. */
export function pyB64Encode(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
}

/**
 * Python's truth test for a parsed JSON value: `null`, `false`, `0`, `""`,
 * `[]` and `{}` are false, everything else is true.
 */
export function pyTruthy(value: unknown): boolean {
  if (value === null || value === undefined) return false;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  if (typeof value === 'bigint') return value !== BigInt(0);
  if (value instanceof PyFloat) return value.value !== 0;
  if (typeof value === 'string') return value.length > 0;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'object') return Object.keys(value as object).length > 0;
  return true;
}

/** True for a JSON object (not an array, not null, not a `PyFloat`). */
export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return (
    value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof PyFloat)
  );
}

/** True for a JSON integer (a number or a bigint, as `parsePyJson` gives them). */
export function isJsonInteger(value: unknown): value is number | bigint {
  return typeof value === 'bigint' || (typeof value === 'number' && Number.isInteger(value));
}
