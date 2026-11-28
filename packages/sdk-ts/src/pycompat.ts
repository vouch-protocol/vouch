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
 *
 * Internal to the SDK; not exported from the package index.
 */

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
    if (typeof v === 'string') return pyString(v);
    if (Array.isArray(v)) {
      if (v.length === 0) return '[]';
      const parts = v.map((item) => encode(item === undefined ? null : item, level + 1));
      return wrap('[', ']', parts, level);
    }
    if (typeof v === 'object') {
      let keys = Object.keys(v as Record<string, unknown>).filter(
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
  if (typeof value === 'string') return value.length > 0;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'object') return Object.keys(value as object).length > 0;
  return true;
}

/** True for a JSON object (not an array, not null). */
export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
