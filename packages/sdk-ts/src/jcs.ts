/**
 * JSON Canonicalization Scheme (JCS) per RFC 8785.
 *
 * Produces a deterministic, byte-stable serialization of JSON data so that
 * cryptographic signatures over the canonical form remain valid regardless
 * of how the JSON is parsed and re-serialized between issuers and verifiers.
 *
 * The canonical form is written by the Rust core (`./core`), the same code
 * as every other Vouch Protocol SDK, so Python, TypeScript, Go and Rust are
 * byte-identical by construction. This module only turns a JavaScript value
 * into JSON text for it, refusing what has no JSON form.
 *
 * Conformance: RFC 8785 §3.2.3 (object members sorted by their UTF-16 code
 * units, which is what Array.prototype.sort does with no comparator),
 * §3.2.2.3 (numbers written with ECMAScript's Number::toString), §3.2.2.2
 * (strings escaped as JSON.stringify escapes them).
 *
 * Integers given as bigints are written exactly when they lie in
 * [-2^63, 2^64 - 1], as the Python, Go and Rust implementations write them;
 * beyond that they are written as the nearest double, and one too large for
 * any double is refused. A signed document holds only whole numbers in that
 * range: `buildProof` and `verifyProof` refuse any other.
 *
 * Text must be valid Unicode: a string or member name holding a lone UTF-16
 * surrogate has no UTF-8 form, so the Python, Go and Rust implementations
 * cannot read or write it, and it is refused here too rather than signed in a
 * form only this one would verify.
 */

import { randomBytes } from 'node:crypto';

import { core, outOfRangeMessage, unboxed, WholeNumberError, wideWholeNumber } from './core';
import { isWellFormedText } from './pycompat';

const NOT_UNICODE = 'JCS: the text is not valid Unicode: it holds a lone surrogate';

/**
 * Canonicalize a JSON-serializable value to a UTF-8 byte sequence per
 * RFC 8785. The output is the canonical form suitable for hashing and
 * signing.
 *
 * @example
 * ```ts
 * import { canonicalize } from '@vouch-protocol-official/sdk';
 *
 * const bytes = canonicalize({ b: 2, a: 1 });
 * console.log(new TextDecoder().decode(bytes)); // {"a":1,"b":2}
 * ```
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
    return core().canonicalize(jsonText(value));
}

/**
 * {@link canonicalizeToString} for a value whose hash or signature is kept,
 * such as the arguments a call signs: a whole number outside the 64-bit range
 * is refused with the core's message, as a signed document refuses it.
 */
export function canonicalizeExact(value: unknown): string {
    return core().canonicalize(exactJsonText(value));
}

const INT64_MIN = -(BigInt(2) ** BigInt(63));
const UINT64_MAX = BigInt(2) ** BigInt(64) - BigInt(1);

/**
 * The value as JSON text, refused when it has no JSON form the other
 * languages can read: undefined (alone or in a list; an undefined member is
 * left out), a number that is not finite, text that is not valid Unicode, a
 * function or a symbol. A bigint is written exactly within 64 bits, else as
 * the nearest double, and refused when no double is near it. For a document
 * to sign or verify, use {@link exactJsonText}.
 */
export function jsonText(value: unknown): string {
    return writeJson(value, false);
}

/**
 * {@link jsonText} for a document to sign or verify: a whole number outside
 * 64 bits is refused with the core's message, a bigint or a number. A number
 * read by JSON.parse has lost its exact digits, so 1e21 counts as the whole
 * number it stands for.
 */
export function exactJsonText(value: unknown): string {
    return writeJson(value, true);
}

function writeJson(value: unknown, exact: boolean): string {
    if (value === undefined) throw new TypeError('JCS cannot serialize undefined');
    // An exact integer rides through JSON.stringify as a tagged string, then
    // is written as bare digits. The tag is fresh and random, so no text can
    // be mistaken for one.
    const tag = `jcs-int-${randomBytes(12).toString('hex')}:`;
    let tagged = false;
    const text = JSON.stringify(value, function (this: unknown, _key: string, given: unknown) {
        const v = unboxed(given);
        switch (typeof v) {
            case 'undefined':
                if (Array.isArray(this)) throw new TypeError('JCS cannot serialize undefined');
                return v;
            case 'number':
                if (!Number.isFinite(v)) throw new RangeError('JCS cannot serialize NaN or Infinity');
                if (exact) {
                    const wide = wideWholeNumber(v);
                    if (wide !== null) throw new WholeNumberError(wide);
                }
                return v;
            case 'bigint': {
                if (v >= INT64_MIN && v <= UINT64_MAX) {
                    tagged = true;
                    return tag + v.toString();
                }
                if (exact) throw new WholeNumberError(outOfRangeMessage(v.toString()));
                const nearest = Number(v);
                if (!Number.isFinite(nearest)) throw new RangeError('JCS: the number is too large to write');
                return nearest;
            }
            case 'string':
                if (!isWellFormedText(v)) throw new RangeError(NOT_UNICODE);
                return v;
            case 'boolean':
                return v;
            case 'object':
                if (v !== null && !Array.isArray(v)) {
                    for (const k of Object.keys(v)) if (!isWellFormedText(k)) throw new RangeError(NOT_UNICODE);
                }
                return v;
            default:
                throw new TypeError(`JCS cannot serialize value of type ${typeof v}`);
        }
    });
    if (!tagged) return text;
    return text.replace(new RegExp(`"${tag}(-?[0-9]+)"`, 'g'), '$1');
}
