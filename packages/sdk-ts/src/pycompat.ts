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

// ---------------------------------------------------------------------------
// repr, ==, deepcopy and str slicing, as Python does them on JSON values
// ---------------------------------------------------------------------------

/**
 * The code points at or above U+0080 that Python's `str.isprintable()`
 * refuses (the Unicode categories Cc, Cf, Cs, Co, Cn, Zl, Zp and Zs), as
 * inclusive [first, last] pairs, sorted: 711 ranges, from Python 3.12.3
 * (Unicode 15.0.0) with
 *
 *     [cp for cp in range(0x80, 0x110000) if not chr(cp).isprintable()]
 *
 * The same table the Rust core and the Go sidecar carry, so every language
 * quotes a value with the same escapes whatever Unicode version its runtime
 * ships (the categories of a newly assigned character move between versions).
 */
const PY_NOT_PRINTABLE: readonly number[] = [
  0x0080, 0x00A0, 0x00AD, 0x00AD, 0x0378, 0x0379, 0x0380, 0x0383, 0x038B, 0x038B, 0x038D, 0x038D,
  0x03A2, 0x03A2, 0x0530, 0x0530, 0x0557, 0x0558, 0x058B, 0x058C, 0x0590, 0x0590, 0x05C8, 0x05CF,
  0x05EB, 0x05EE, 0x05F5, 0x0605, 0x061C, 0x061C, 0x06DD, 0x06DD, 0x070E, 0x070F, 0x074B, 0x074C,
  0x07B2, 0x07BF, 0x07FB, 0x07FC, 0x082E, 0x082F, 0x083F, 0x083F, 0x085C, 0x085D, 0x085F, 0x085F,
  0x086B, 0x086F, 0x088F, 0x0897, 0x08E2, 0x08E2, 0x0984, 0x0984, 0x098D, 0x098E, 0x0991, 0x0992,
  0x09A9, 0x09A9, 0x09B1, 0x09B1, 0x09B3, 0x09B5, 0x09BA, 0x09BB, 0x09C5, 0x09C6, 0x09C9, 0x09CA,
  0x09CF, 0x09D6, 0x09D8, 0x09DB, 0x09DE, 0x09DE, 0x09E4, 0x09E5, 0x09FF, 0x0A00, 0x0A04, 0x0A04,
  0x0A0B, 0x0A0E, 0x0A11, 0x0A12, 0x0A29, 0x0A29, 0x0A31, 0x0A31, 0x0A34, 0x0A34, 0x0A37, 0x0A37,
  0x0A3A, 0x0A3B, 0x0A3D, 0x0A3D, 0x0A43, 0x0A46, 0x0A49, 0x0A4A, 0x0A4E, 0x0A50, 0x0A52, 0x0A58,
  0x0A5D, 0x0A5D, 0x0A5F, 0x0A65, 0x0A77, 0x0A80, 0x0A84, 0x0A84, 0x0A8E, 0x0A8E, 0x0A92, 0x0A92,
  0x0AA9, 0x0AA9, 0x0AB1, 0x0AB1, 0x0AB4, 0x0AB4, 0x0ABA, 0x0ABB, 0x0AC6, 0x0AC6, 0x0ACA, 0x0ACA,
  0x0ACE, 0x0ACF, 0x0AD1, 0x0ADF, 0x0AE4, 0x0AE5, 0x0AF2, 0x0AF8, 0x0B00, 0x0B00, 0x0B04, 0x0B04,
  0x0B0D, 0x0B0E, 0x0B11, 0x0B12, 0x0B29, 0x0B29, 0x0B31, 0x0B31, 0x0B34, 0x0B34, 0x0B3A, 0x0B3B,
  0x0B45, 0x0B46, 0x0B49, 0x0B4A, 0x0B4E, 0x0B54, 0x0B58, 0x0B5B, 0x0B5E, 0x0B5E, 0x0B64, 0x0B65,
  0x0B78, 0x0B81, 0x0B84, 0x0B84, 0x0B8B, 0x0B8D, 0x0B91, 0x0B91, 0x0B96, 0x0B98, 0x0B9B, 0x0B9B,
  0x0B9D, 0x0B9D, 0x0BA0, 0x0BA2, 0x0BA5, 0x0BA7, 0x0BAB, 0x0BAD, 0x0BBA, 0x0BBD, 0x0BC3, 0x0BC5,
  0x0BC9, 0x0BC9, 0x0BCE, 0x0BCF, 0x0BD1, 0x0BD6, 0x0BD8, 0x0BE5, 0x0BFB, 0x0BFF, 0x0C0D, 0x0C0D,
  0x0C11, 0x0C11, 0x0C29, 0x0C29, 0x0C3A, 0x0C3B, 0x0C45, 0x0C45, 0x0C49, 0x0C49, 0x0C4E, 0x0C54,
  0x0C57, 0x0C57, 0x0C5B, 0x0C5C, 0x0C5E, 0x0C5F, 0x0C64, 0x0C65, 0x0C70, 0x0C76, 0x0C8D, 0x0C8D,
  0x0C91, 0x0C91, 0x0CA9, 0x0CA9, 0x0CB4, 0x0CB4, 0x0CBA, 0x0CBB, 0x0CC5, 0x0CC5, 0x0CC9, 0x0CC9,
  0x0CCE, 0x0CD4, 0x0CD7, 0x0CDC, 0x0CDF, 0x0CDF, 0x0CE4, 0x0CE5, 0x0CF0, 0x0CF0, 0x0CF4, 0x0CFF,
  0x0D0D, 0x0D0D, 0x0D11, 0x0D11, 0x0D45, 0x0D45, 0x0D49, 0x0D49, 0x0D50, 0x0D53, 0x0D64, 0x0D65,
  0x0D80, 0x0D80, 0x0D84, 0x0D84, 0x0D97, 0x0D99, 0x0DB2, 0x0DB2, 0x0DBC, 0x0DBC, 0x0DBE, 0x0DBF,
  0x0DC7, 0x0DC9, 0x0DCB, 0x0DCE, 0x0DD5, 0x0DD5, 0x0DD7, 0x0DD7, 0x0DE0, 0x0DE5, 0x0DF0, 0x0DF1,
  0x0DF5, 0x0E00, 0x0E3B, 0x0E3E, 0x0E5C, 0x0E80, 0x0E83, 0x0E83, 0x0E85, 0x0E85, 0x0E8B, 0x0E8B,
  0x0EA4, 0x0EA4, 0x0EA6, 0x0EA6, 0x0EBE, 0x0EBF, 0x0EC5, 0x0EC5, 0x0EC7, 0x0EC7, 0x0ECF, 0x0ECF,
  0x0EDA, 0x0EDB, 0x0EE0, 0x0EFF, 0x0F48, 0x0F48, 0x0F6D, 0x0F70, 0x0F98, 0x0F98, 0x0FBD, 0x0FBD,
  0x0FCD, 0x0FCD, 0x0FDB, 0x0FFF, 0x10C6, 0x10C6, 0x10C8, 0x10CC, 0x10CE, 0x10CF, 0x1249, 0x1249,
  0x124E, 0x124F, 0x1257, 0x1257, 0x1259, 0x1259, 0x125E, 0x125F, 0x1289, 0x1289, 0x128E, 0x128F,
  0x12B1, 0x12B1, 0x12B6, 0x12B7, 0x12BF, 0x12BF, 0x12C1, 0x12C1, 0x12C6, 0x12C7, 0x12D7, 0x12D7,
  0x1311, 0x1311, 0x1316, 0x1317, 0x135B, 0x135C, 0x137D, 0x137F, 0x139A, 0x139F, 0x13F6, 0x13F7,
  0x13FE, 0x13FF, 0x1680, 0x1680, 0x169D, 0x169F, 0x16F9, 0x16FF, 0x1716, 0x171E, 0x1737, 0x173F,
  0x1754, 0x175F, 0x176D, 0x176D, 0x1771, 0x1771, 0x1774, 0x177F, 0x17DE, 0x17DF, 0x17EA, 0x17EF,
  0x17FA, 0x17FF, 0x180E, 0x180E, 0x181A, 0x181F, 0x1879, 0x187F, 0x18AB, 0x18AF, 0x18F6, 0x18FF,
  0x191F, 0x191F, 0x192C, 0x192F, 0x193C, 0x193F, 0x1941, 0x1943, 0x196E, 0x196F, 0x1975, 0x197F,
  0x19AC, 0x19AF, 0x19CA, 0x19CF, 0x19DB, 0x19DD, 0x1A1C, 0x1A1D, 0x1A5F, 0x1A5F, 0x1A7D, 0x1A7E,
  0x1A8A, 0x1A8F, 0x1A9A, 0x1A9F, 0x1AAE, 0x1AAF, 0x1ACF, 0x1AFF, 0x1B4D, 0x1B4F, 0x1B7F, 0x1B7F,
  0x1BF4, 0x1BFB, 0x1C38, 0x1C3A, 0x1C4A, 0x1C4C, 0x1C89, 0x1C8F, 0x1CBB, 0x1CBC, 0x1CC8, 0x1CCF,
  0x1CFB, 0x1CFF, 0x1F16, 0x1F17, 0x1F1E, 0x1F1F, 0x1F46, 0x1F47, 0x1F4E, 0x1F4F, 0x1F58, 0x1F58,
  0x1F5A, 0x1F5A, 0x1F5C, 0x1F5C, 0x1F5E, 0x1F5E, 0x1F7E, 0x1F7F, 0x1FB5, 0x1FB5, 0x1FC5, 0x1FC5,
  0x1FD4, 0x1FD5, 0x1FDC, 0x1FDC, 0x1FF0, 0x1FF1, 0x1FF5, 0x1FF5, 0x1FFF, 0x200F, 0x2028, 0x202F,
  0x205F, 0x206F, 0x2072, 0x2073, 0x208F, 0x208F, 0x209D, 0x209F, 0x20C1, 0x20CF, 0x20F1, 0x20FF,
  0x218C, 0x218F, 0x2427, 0x243F, 0x244B, 0x245F, 0x2B74, 0x2B75, 0x2B96, 0x2B96, 0x2CF4, 0x2CF8,
  0x2D26, 0x2D26, 0x2D28, 0x2D2C, 0x2D2E, 0x2D2F, 0x2D68, 0x2D6E, 0x2D71, 0x2D7E, 0x2D97, 0x2D9F,
  0x2DA7, 0x2DA7, 0x2DAF, 0x2DAF, 0x2DB7, 0x2DB7, 0x2DBF, 0x2DBF, 0x2DC7, 0x2DC7, 0x2DCF, 0x2DCF,
  0x2DD7, 0x2DD7, 0x2DDF, 0x2DDF, 0x2E5E, 0x2E7F, 0x2E9A, 0x2E9A, 0x2EF4, 0x2EFF, 0x2FD6, 0x2FEF,
  0x2FFC, 0x3000, 0x3040, 0x3040, 0x3097, 0x3098, 0x3100, 0x3104, 0x3130, 0x3130, 0x318F, 0x318F,
  0x31E4, 0x31EF, 0x321F, 0x321F, 0xA48D, 0xA48F, 0xA4C7, 0xA4CF, 0xA62C, 0xA63F, 0xA6F8, 0xA6FF,
  0xA7CB, 0xA7CF, 0xA7D2, 0xA7D2, 0xA7D4, 0xA7D4, 0xA7DA, 0xA7F1, 0xA82D, 0xA82F, 0xA83A, 0xA83F,
  0xA878, 0xA87F, 0xA8C6, 0xA8CD, 0xA8DA, 0xA8DF, 0xA954, 0xA95E, 0xA97D, 0xA97F, 0xA9CE, 0xA9CE,
  0xA9DA, 0xA9DD, 0xA9FF, 0xA9FF, 0xAA37, 0xAA3F, 0xAA4E, 0xAA4F, 0xAA5A, 0xAA5B, 0xAAC3, 0xAADA,
  0xAAF7, 0xAB00, 0xAB07, 0xAB08, 0xAB0F, 0xAB10, 0xAB17, 0xAB1F, 0xAB27, 0xAB27, 0xAB2F, 0xAB2F,
  0xAB6C, 0xAB6F, 0xABEE, 0xABEF, 0xABFA, 0xABFF, 0xD7A4, 0xD7AF, 0xD7C7, 0xD7CA, 0xD7FC, 0xF8FF,
  0xFA6E, 0xFA6F, 0xFADA, 0xFAFF, 0xFB07, 0xFB12, 0xFB18, 0xFB1C, 0xFB37, 0xFB37, 0xFB3D, 0xFB3D,
  0xFB3F, 0xFB3F, 0xFB42, 0xFB42, 0xFB45, 0xFB45, 0xFBC3, 0xFBD2, 0xFD90, 0xFD91, 0xFDC8, 0xFDCE,
  0xFDD0, 0xFDEF, 0xFE1A, 0xFE1F, 0xFE53, 0xFE53, 0xFE67, 0xFE67, 0xFE6C, 0xFE6F, 0xFE75, 0xFE75,
  0xFEFD, 0xFF00, 0xFFBF, 0xFFC1, 0xFFC8, 0xFFC9, 0xFFD0, 0xFFD1, 0xFFD8, 0xFFD9, 0xFFDD, 0xFFDF,
  0xFFE7, 0xFFE7, 0xFFEF, 0xFFFB, 0xFFFE, 0xFFFF, 0x1000C, 0x1000C, 0x10027, 0x10027, 0x1003B, 0x1003B,
  0x1003E, 0x1003E, 0x1004E, 0x1004F, 0x1005E, 0x1007F, 0x100FB, 0x100FF, 0x10103, 0x10106, 0x10134, 0x10136,
  0x1018F, 0x1018F, 0x1019D, 0x1019F, 0x101A1, 0x101CF, 0x101FE, 0x1027F, 0x1029D, 0x1029F, 0x102D1, 0x102DF,
  0x102FC, 0x102FF, 0x10324, 0x1032C, 0x1034B, 0x1034F, 0x1037B, 0x1037F, 0x1039E, 0x1039E, 0x103C4, 0x103C7,
  0x103D6, 0x103FF, 0x1049E, 0x1049F, 0x104AA, 0x104AF, 0x104D4, 0x104D7, 0x104FC, 0x104FF, 0x10528, 0x1052F,
  0x10564, 0x1056E, 0x1057B, 0x1057B, 0x1058B, 0x1058B, 0x10593, 0x10593, 0x10596, 0x10596, 0x105A2, 0x105A2,
  0x105B2, 0x105B2, 0x105BA, 0x105BA, 0x105BD, 0x105FF, 0x10737, 0x1073F, 0x10756, 0x1075F, 0x10768, 0x1077F,
  0x10786, 0x10786, 0x107B1, 0x107B1, 0x107BB, 0x107FF, 0x10806, 0x10807, 0x10809, 0x10809, 0x10836, 0x10836,
  0x10839, 0x1083B, 0x1083D, 0x1083E, 0x10856, 0x10856, 0x1089F, 0x108A6, 0x108B0, 0x108DF, 0x108F3, 0x108F3,
  0x108F6, 0x108FA, 0x1091C, 0x1091E, 0x1093A, 0x1093E, 0x10940, 0x1097F, 0x109B8, 0x109BB, 0x109D0, 0x109D1,
  0x10A04, 0x10A04, 0x10A07, 0x10A0B, 0x10A14, 0x10A14, 0x10A18, 0x10A18, 0x10A36, 0x10A37, 0x10A3B, 0x10A3E,
  0x10A49, 0x10A4F, 0x10A59, 0x10A5F, 0x10AA0, 0x10ABF, 0x10AE7, 0x10AEA, 0x10AF7, 0x10AFF, 0x10B36, 0x10B38,
  0x10B56, 0x10B57, 0x10B73, 0x10B77, 0x10B92, 0x10B98, 0x10B9D, 0x10BA8, 0x10BB0, 0x10BFF, 0x10C49, 0x10C7F,
  0x10CB3, 0x10CBF, 0x10CF3, 0x10CF9, 0x10D28, 0x10D2F, 0x10D3A, 0x10E5F, 0x10E7F, 0x10E7F, 0x10EAA, 0x10EAA,
  0x10EAE, 0x10EAF, 0x10EB2, 0x10EFC, 0x10F28, 0x10F2F, 0x10F5A, 0x10F6F, 0x10F8A, 0x10FAF, 0x10FCC, 0x10FDF,
  0x10FF7, 0x10FFF, 0x1104E, 0x11051, 0x11076, 0x1107E, 0x110BD, 0x110BD, 0x110C3, 0x110CF, 0x110E9, 0x110EF,
  0x110FA, 0x110FF, 0x11135, 0x11135, 0x11148, 0x1114F, 0x11177, 0x1117F, 0x111E0, 0x111E0, 0x111F5, 0x111FF,
  0x11212, 0x11212, 0x11242, 0x1127F, 0x11287, 0x11287, 0x11289, 0x11289, 0x1128E, 0x1128E, 0x1129E, 0x1129E,
  0x112AA, 0x112AF, 0x112EB, 0x112EF, 0x112FA, 0x112FF, 0x11304, 0x11304, 0x1130D, 0x1130E, 0x11311, 0x11312,
  0x11329, 0x11329, 0x11331, 0x11331, 0x11334, 0x11334, 0x1133A, 0x1133A, 0x11345, 0x11346, 0x11349, 0x1134A,
  0x1134E, 0x1134F, 0x11351, 0x11356, 0x11358, 0x1135C, 0x11364, 0x11365, 0x1136D, 0x1136F, 0x11375, 0x113FF,
  0x1145C, 0x1145C, 0x11462, 0x1147F, 0x114C8, 0x114CF, 0x114DA, 0x1157F, 0x115B6, 0x115B7, 0x115DE, 0x115FF,
  0x11645, 0x1164F, 0x1165A, 0x1165F, 0x1166D, 0x1167F, 0x116BA, 0x116BF, 0x116CA, 0x116FF, 0x1171B, 0x1171C,
  0x1172C, 0x1172F, 0x11747, 0x117FF, 0x1183C, 0x1189F, 0x118F3, 0x118FE, 0x11907, 0x11908, 0x1190A, 0x1190B,
  0x11914, 0x11914, 0x11917, 0x11917, 0x11936, 0x11936, 0x11939, 0x1193A, 0x11947, 0x1194F, 0x1195A, 0x1199F,
  0x119A8, 0x119A9, 0x119D8, 0x119D9, 0x119E5, 0x119FF, 0x11A48, 0x11A4F, 0x11AA3, 0x11AAF, 0x11AF9, 0x11AFF,
  0x11B0A, 0x11BFF, 0x11C09, 0x11C09, 0x11C37, 0x11C37, 0x11C46, 0x11C4F, 0x11C6D, 0x11C6F, 0x11C90, 0x11C91,
  0x11CA8, 0x11CA8, 0x11CB7, 0x11CFF, 0x11D07, 0x11D07, 0x11D0A, 0x11D0A, 0x11D37, 0x11D39, 0x11D3B, 0x11D3B,
  0x11D3E, 0x11D3E, 0x11D48, 0x11D4F, 0x11D5A, 0x11D5F, 0x11D66, 0x11D66, 0x11D69, 0x11D69, 0x11D8F, 0x11D8F,
  0x11D92, 0x11D92, 0x11D99, 0x11D9F, 0x11DAA, 0x11EDF, 0x11EF9, 0x11EFF, 0x11F11, 0x11F11, 0x11F3B, 0x11F3D,
  0x11F5A, 0x11FAF, 0x11FB1, 0x11FBF, 0x11FF2, 0x11FFE, 0x1239A, 0x123FF, 0x1246F, 0x1246F, 0x12475, 0x1247F,
  0x12544, 0x12F8F, 0x12FF3, 0x12FFF, 0x13430, 0x1343F, 0x13456, 0x143FF, 0x14647, 0x167FF, 0x16A39, 0x16A3F,
  0x16A5F, 0x16A5F, 0x16A6A, 0x16A6D, 0x16ABF, 0x16ABF, 0x16ACA, 0x16ACF, 0x16AEE, 0x16AEF, 0x16AF6, 0x16AFF,
  0x16B46, 0x16B4F, 0x16B5A, 0x16B5A, 0x16B62, 0x16B62, 0x16B78, 0x16B7C, 0x16B90, 0x16E3F, 0x16E9B, 0x16EFF,
  0x16F4B, 0x16F4E, 0x16F88, 0x16F8E, 0x16FA0, 0x16FDF, 0x16FE5, 0x16FEF, 0x16FF2, 0x16FFF, 0x187F8, 0x187FF,
  0x18CD6, 0x18CFF, 0x18D09, 0x1AFEF, 0x1AFF4, 0x1AFF4, 0x1AFFC, 0x1AFFC, 0x1AFFF, 0x1AFFF, 0x1B123, 0x1B131,
  0x1B133, 0x1B14F, 0x1B153, 0x1B154, 0x1B156, 0x1B163, 0x1B168, 0x1B16F, 0x1B2FC, 0x1BBFF, 0x1BC6B, 0x1BC6F,
  0x1BC7D, 0x1BC7F, 0x1BC89, 0x1BC8F, 0x1BC9A, 0x1BC9B, 0x1BCA0, 0x1CEFF, 0x1CF2E, 0x1CF2F, 0x1CF47, 0x1CF4F,
  0x1CFC4, 0x1CFFF, 0x1D0F6, 0x1D0FF, 0x1D127, 0x1D128, 0x1D173, 0x1D17A, 0x1D1EB, 0x1D1FF, 0x1D246, 0x1D2BF,
  0x1D2D4, 0x1D2DF, 0x1D2F4, 0x1D2FF, 0x1D357, 0x1D35F, 0x1D379, 0x1D3FF, 0x1D455, 0x1D455, 0x1D49D, 0x1D49D,
  0x1D4A0, 0x1D4A1, 0x1D4A3, 0x1D4A4, 0x1D4A7, 0x1D4A8, 0x1D4AD, 0x1D4AD, 0x1D4BA, 0x1D4BA, 0x1D4BC, 0x1D4BC,
  0x1D4C4, 0x1D4C4, 0x1D506, 0x1D506, 0x1D50B, 0x1D50C, 0x1D515, 0x1D515, 0x1D51D, 0x1D51D, 0x1D53A, 0x1D53A,
  0x1D53F, 0x1D53F, 0x1D545, 0x1D545, 0x1D547, 0x1D549, 0x1D551, 0x1D551, 0x1D6A6, 0x1D6A7, 0x1D7CC, 0x1D7CD,
  0x1DA8C, 0x1DA9A, 0x1DAA0, 0x1DAA0, 0x1DAB0, 0x1DEFF, 0x1DF1F, 0x1DF24, 0x1DF2B, 0x1DFFF, 0x1E007, 0x1E007,
  0x1E019, 0x1E01A, 0x1E022, 0x1E022, 0x1E025, 0x1E025, 0x1E02B, 0x1E02F, 0x1E06E, 0x1E08E, 0x1E090, 0x1E0FF,
  0x1E12D, 0x1E12F, 0x1E13E, 0x1E13F, 0x1E14A, 0x1E14D, 0x1E150, 0x1E28F, 0x1E2AF, 0x1E2BF, 0x1E2FA, 0x1E2FE,
  0x1E300, 0x1E4CF, 0x1E4FA, 0x1E7DF, 0x1E7E7, 0x1E7E7, 0x1E7EC, 0x1E7EC, 0x1E7EF, 0x1E7EF, 0x1E7FF, 0x1E7FF,
  0x1E8C5, 0x1E8C6, 0x1E8D7, 0x1E8FF, 0x1E94C, 0x1E94F, 0x1E95A, 0x1E95D, 0x1E960, 0x1EC70, 0x1ECB5, 0x1ED00,
  0x1ED3E, 0x1EDFF, 0x1EE04, 0x1EE04, 0x1EE20, 0x1EE20, 0x1EE23, 0x1EE23, 0x1EE25, 0x1EE26, 0x1EE28, 0x1EE28,
  0x1EE33, 0x1EE33, 0x1EE38, 0x1EE38, 0x1EE3A, 0x1EE3A, 0x1EE3C, 0x1EE41, 0x1EE43, 0x1EE46, 0x1EE48, 0x1EE48,
  0x1EE4A, 0x1EE4A, 0x1EE4C, 0x1EE4C, 0x1EE50, 0x1EE50, 0x1EE53, 0x1EE53, 0x1EE55, 0x1EE56, 0x1EE58, 0x1EE58,
  0x1EE5A, 0x1EE5A, 0x1EE5C, 0x1EE5C, 0x1EE5E, 0x1EE5E, 0x1EE60, 0x1EE60, 0x1EE63, 0x1EE63, 0x1EE65, 0x1EE66,
  0x1EE6B, 0x1EE6B, 0x1EE73, 0x1EE73, 0x1EE78, 0x1EE78, 0x1EE7D, 0x1EE7D, 0x1EE7F, 0x1EE7F, 0x1EE8A, 0x1EE8A,
  0x1EE9C, 0x1EEA0, 0x1EEA4, 0x1EEA4, 0x1EEAA, 0x1EEAA, 0x1EEBC, 0x1EEEF, 0x1EEF2, 0x1EFFF, 0x1F02C, 0x1F02F,
  0x1F094, 0x1F09F, 0x1F0AF, 0x1F0B0, 0x1F0C0, 0x1F0C0, 0x1F0D0, 0x1F0D0, 0x1F0F6, 0x1F0FF, 0x1F1AE, 0x1F1E5,
  0x1F203, 0x1F20F, 0x1F23C, 0x1F23F, 0x1F249, 0x1F24F, 0x1F252, 0x1F25F, 0x1F266, 0x1F2FF, 0x1F6D8, 0x1F6DB,
  0x1F6ED, 0x1F6EF, 0x1F6FD, 0x1F6FF, 0x1F777, 0x1F77A, 0x1F7DA, 0x1F7DF, 0x1F7EC, 0x1F7EF, 0x1F7F1, 0x1F7FF,
  0x1F80C, 0x1F80F, 0x1F848, 0x1F84F, 0x1F85A, 0x1F85F, 0x1F888, 0x1F88F, 0x1F8AE, 0x1F8AF, 0x1F8B2, 0x1F8FF,
  0x1FA54, 0x1FA5F, 0x1FA6E, 0x1FA6F, 0x1FA7D, 0x1FA7F, 0x1FA89, 0x1FA8F, 0x1FABE, 0x1FABE, 0x1FAC6, 0x1FACD,
  0x1FADC, 0x1FADF, 0x1FAE9, 0x1FAEF, 0x1FAF9, 0x1FAFF, 0x1FB93, 0x1FB93, 0x1FBCB, 0x1FBEF, 0x1FBFA, 0x1FFFF,
  0x2A6E0, 0x2A6FF, 0x2B73A, 0x2B73F, 0x2B81E, 0x2B81F, 0x2CEA2, 0x2CEAF, 0x2EBE1, 0x2F7FF, 0x2FA1E, 0x2FFFF,
  0x3134B, 0x3134F, 0x323B0, 0xE00FF, 0xE01F0, 0x10FFFF,
];

/** Python's `str.isprintable()` for one code point at or above U+0080. */
function pyPrintable(code: number): boolean {
  let lo = 0;
  let hi = PY_NOT_PRINTABLE.length / 2 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (code < PY_NOT_PRINTABLE[2 * mid]) hi = mid - 1;
    else if (code > PY_NOT_PRINTABLE[2 * mid + 1]) lo = mid + 1;
    else return false;
  }
  return true;
}

function hex(code: number, width: number): string {
  return code.toString(16).padStart(width, '0');
}

/**
 * Python's `repr()` of a string, as CPython writes it: in single quotes, or in
 * double quotes when the string holds a single quote and no double quote. The
 * quote and the backslash are escaped, tab, newline and carriage return are
 * `\t`, `\n` and `\r`, other ASCII control characters are `\xHH`, and a
 * character `str.isprintable()` refuses is `\xHH`, `\uHHHH` or `\UHHHHHHHH`
 * (lower-case hex; Python 3.12's Unicode 15.0.0 tables, see
 * `PY_NOT_PRINTABLE`). Everything else is written as it is.
 */
export function pyReprStr(s: string): string {
  const quote = s.includes("'") && !s.includes('"') ? '"' : "'";
  let out = quote;
  // By code point: a lone surrogate comes through on its own, as in Python.
  for (const ch of s) {
    const code = ch.codePointAt(0) as number;
    if (ch === quote || ch === '\\') out += '\\' + ch;
    else if (ch === '\t') out += '\\t';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (code < 0x20 || code === 0x7f) out += '\\x' + hex(code, 2);
    else if (code < 0x7f) out += ch;
    else if (pyPrintable(code)) out += ch;
    else if (code <= 0xff) out += '\\x' + hex(code, 2);
    else if (code <= 0xffff) out += '\\u' + hex(code, 4);
    else out += '\\U' + hex(code, 8);
  }
  return out + quote;
}

/**
 * Python's `repr()` of a parsed JSON value, as the reference writes it into
 * refusal texts: `None`, `True`, `False`, an integer's digits, a float as
 * `repr(float)` (`1.5`, `1e-07`, `nan`, `inf`), a string as {@link pyReprStr},
 * a list as `[a, b]` and an object as `{'k': v}` in Python's key order.
 * Whole numbers are integers (as Python reads `5`); a `PyFloat` is a float.
 * `undefined` (a missing member, read with `dict.get`) is `None`.
 */
export function pyRepr(value: unknown): string {
  if (value === undefined || value === null) return 'None';
  if (value === true) return 'True';
  if (value === false) return 'False';
  if (typeof value === 'string') return pyReprStr(value);
  if (typeof value === 'bigint') return value.toString();
  const float = (n: number): string => {
    if (Number.isNaN(n)) return 'nan';
    if (n === Infinity) return 'inf';
    if (n === -Infinity) return '-inf';
    return pyFloatRepr(n);
  };
  if (value instanceof PyFloat) return float(value.value);
  if (typeof value === 'number') return Number.isInteger(value) ? BigInt(value).toString() : float(value);
  if (Array.isArray(value)) return '[' + Array.from(value, (v) => pyRepr(v)).join(', ') + ']';
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = pyKeys(obj).filter((k) => obj[k] !== undefined);
    return '{' + keys.map((k) => `${pyReprStr(k)}: ${pyRepr(obj[k])}`).join(', ') + '}';
  }
  return String(value);
}

/** A JSON number (a bool counts, as Python's `bool` is an `int`), or null. */
function pyNumeric(value: unknown): number | bigint | null {
  if (typeof value === 'boolean') return value ? 1 : 0;
  if (typeof value === 'number' || typeof value === 'bigint') return value;
  if (value instanceof PyFloat) return value.value;
  return null;
}

/**
 * Python's `==` on parsed JSON values: numbers (and bools) compare by value
 * (`1 == 1.0 == True`, NaN equal to nothing), strings exactly, lists item by
 * item, objects by their members. `undefined` is `None`, the value
 * `dict.get` gives for a missing member, and a member whose value is
 * `undefined` is missing.
 */
export function pyEqual(a: unknown, b: unknown): boolean {
  const x = a === undefined ? null : a;
  const y = b === undefined ? null : b;
  const nx = pyNumeric(x);
  const ny = pyNumeric(y);
  if (nx !== null || ny !== null) {
    if (nx === null || ny === null) return false;
    // A number and a bigint compare mathematically with ==.
    return typeof nx === typeof ny ? nx === ny : nx == ny; // eslint-disable-line eqeqeq
  }
  if (x === null || y === null) return x === y;
  if (typeof x === 'string' || typeof y === 'string') return x === y;
  if (Array.isArray(x) || Array.isArray(y)) {
    if (!Array.isArray(x) || !Array.isArray(y) || x.length !== y.length) return false;
    return x.every((item, i) => pyEqual(item, y[i]));
  }
  if (typeof x !== 'object' || typeof y !== 'object') return x === y;
  const ox = x as Record<string, unknown>;
  const oy = y as Record<string, unknown>;
  const kx = Object.keys(ox).filter((k) => ox[k] !== undefined);
  const ky = new Set(Object.keys(oy).filter((k) => oy[k] !== undefined));
  if (kx.length !== ky.size) return false;
  return kx.every((k) => ky.has(k) && pyEqual(ox[k], oy[k]));
}

/**
 * Python's `copy.deepcopy` of a JSON value: every list and plain object is
 * copied, at every level, so the copy shares no list or object with the
 * original (an object reached twice is copied once, as deepcopy's memo does).
 * Strings, numbers, bigints and other values are immutable here and are kept.
 */
export function pyDeepCopy<T>(value: T): T {
  const memo = new Map<object, unknown>();
  const copy = (v: unknown): unknown => {
    if (v === null || typeof v !== 'object') return v;
    const seen = memo.get(v);
    if (seen !== undefined) return seen;
    if (Array.isArray(v)) {
      const out: unknown[] = [];
      memo.set(v, out);
      for (let i = 0; i < v.length; i++) out.push(copy(v[i]));
      return out;
    }
    const proto = Object.getPrototypeOf(v);
    if (proto !== Object.prototype && proto !== null) return v;
    const out: Record<string, unknown> = {};
    memo.set(v, out);
    for (const k of Object.keys(v)) {
      Object.defineProperty(out, k, {
        value: copy((v as Record<string, unknown>)[k]),
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
    const order = (v as { [PY_KEY_ORDER]?: string[] })[PY_KEY_ORDER];
    if (order) Object.defineProperty(out, PY_KEY_ORDER, { value: [...order], enumerable: false });
    return out;
  };
  return copy(value) as T;
}

/**
 * The first `n` characters of a string as Python counts them (`s[:n]`): code
 * points, so a character above U+FFFF is one character, never cut in half.
 */
export function pyPrefix(s: string, n: number): string {
  let out = '';
  let count = 0;
  for (const ch of s) {
    if (count === n) break;
    out += ch;
    count++;
  }
  return out;
}
