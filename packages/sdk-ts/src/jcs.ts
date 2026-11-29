/**
 * JSON Canonicalization Scheme (JCS) per RFC 8785.
 *
 * Produces a deterministic, byte-stable serialization of JSON data so that
 * cryptographic signatures over the canonical form remain valid regardless
 * of how the JSON is parsed and re-serialized between issuers and verifiers.
 *
 * Mirrors `vouch/jcs.py`. Cross-implementation interop is REQUIRED: Python
 * and TypeScript MUST produce byte-identical output for the same input.
 *
 * Conformance: RFC 8785 §3.2.3 (object members sorted by their UTF-16 code
 * units, which is what Array.prototype.sort does with no comparator),
 * §3.2.2.3 (numbers written with ECMAScript's Number::toString), §3.2.2.2
 * (strings escaped as JSON.stringify escapes them).
 *
 * Integers given as bigints are written exactly when they lie in
 * [-2^63, 2^64 - 1], as the Python, Go and Rust implementations write them;
 * beyond that they are written as the nearest double, and one too large for
 * any double is refused.
 *
 * Text must be valid Unicode: a string or member name holding a lone UTF-16
 * surrogate has no UTF-8 form, so the Python, Go and Rust implementations
 * cannot read or write it, and it is refused here too rather than signed in a
 * form only this one would verify.
 */

import { isWellFormedText } from './pycompat';

const NOT_UNICODE = 'JCS: the text is not valid Unicode: it holds a lone surrogate';

/**
 * Canonicalize a JSON-serializable value to a UTF-8 byte sequence per
 * RFC 8785. The output is the canonical form suitable for hashing and
 * signing.
 */
export function canonicalize(value: unknown): Uint8Array {
    const text = canonicalizeToString(value);
    return new TextEncoder().encode(text);
}

/**
 * Canonicalize to a string. Useful for debugging and for cross-language
 * test vector comparison.
 */
export function canonicalizeToString(value: unknown): string {
    return serialize(value);
}

function serialize(value: unknown): string {
    if (value === null) return 'null';
    if (value === undefined) {
        throw new TypeError('JCS cannot serialize undefined');
    }

    const t = typeof value;

    if (t === 'boolean') return value ? 'true' : 'false';

    if (t === 'number') {
        if (!Number.isFinite(value as number)) {
            throw new RangeError('JCS cannot serialize NaN or Infinity');
        }
        return formatNumber(value as number);
    }

    if (t === 'bigint') return formatBigInt(value as bigint);

    if (t === 'string') return writeString(value as string);

    if (Array.isArray(value)) {
        const items = value.map((v) => serialize(v));
        return '[' + items.join(',') + ']';
    }

    if (t === 'object') {
        const obj = value as Record<string, unknown>;
        // RFC 8785 sorts members by their UTF-16 code units (so a character
        // above U+FFFF sorts before U+E000..U+FFFF). The default sort compares
        // UTF-16 code units, which is exactly that.
        const keys = Object.keys(obj).sort();
        const parts: string[] = [];
        for (const k of keys) {
            const v = obj[k];
            if (v === undefined) continue; // RFC 8785: omit undefined members
            parts.push(writeString(k) + ':' + serialize(v));
        }
        return '{' + parts.join(',') + '}';
    }

    throw new TypeError(`JCS cannot serialize value of type ${t}`);
}

/** A string as RFC 8785 §3.2.2.2 writes it, refused when it is not valid Unicode. */
function writeString(text: string): string {
    if (!isWellFormedText(text)) throw new RangeError(NOT_UNICODE);
    return JSON.stringify(text);
}

/**
 * Number formatting per RFC 8785 §3.2.2.3: ECMAScript's Number::toString,
 * which is String(n), with -0 written as 0. Every double, integer-valued or
 * not, goes through String(n): toFixed would write the exact binary value
 * (1.8017545327810408e16 as 18017545327810408) where ECMAScript writes the
 * shortest digits (18017545327810410).
 */
function formatNumber(n: number): string {
    return Object.is(n, -0) ? '0' : String(n);
}

const INT64_MIN = -(BigInt(2) ** BigInt(63));
const UINT64_MAX = BigInt(2) ** BigInt(64) - BigInt(1);

/**
 * An integer given exactly: written exactly within 64 bits, else as the
 * nearest double, and refused when no double is near it (Python's text).
 */
function formatBigInt(n: bigint): string {
    if (n >= INT64_MIN && n <= UINT64_MAX) return n.toString();
    const nearest = Number(n);
    if (!Number.isFinite(nearest)) throw new RangeError('JCS: the number is too large to write');
    return formatNumber(nearest);
}
