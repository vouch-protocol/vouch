/**
 * One strict grammar for every protocol time in Vouch Protocol.
 *
 * Credentials, status lists, delegation grants and every other signed object
 * carry their times as strings. If two modules read the same string
 * differently, a time one of them refuses can pass in another. So every module
 * in this SDK that parses a protocol time goes through this one. Mirrors
 * `vouch/timefmt.py`; the shared cases are in test-vectors/time.
 *
 * The grammar (the same in every language):
 *
 *     YYYY-MM-DDTHH:MM:SS[.fraction](Z | +HH:MM | -HH:MM)
 *
 * - `T` and `Z` are upper case, and nothing else may be in the string: no
 *   spaces, no trailing newline, no week dates, no missing offset.
 * - Years run 0001-9999, days are real calendar days (2026-02-29 is refused,
 *   2024-02-29 is fine), hours 00-23, minutes and seconds 00-59 (no leap
 *   second).
 * - The fraction has 1 to 9 digits and is kept at full precision: times are
 *   compared as exact nanosecond counts (BigInt), not as JavaScript `Date`
 *   values, which only hold milliseconds.
 * - The offset is at most 23:59 either way, and the instant it names, moved to
 *   UTC, must still fall in the years 0001-9999.
 *
 * `Date.parse` is never used: it accepts prose dates, reads a string with no
 * offset as local time, and rolls 2026-02-31 over to March.
 *
 * Clock skew is a whole number of seconds from 0 to 120; anything else is
 * refused.
 */

export const MAX_CLOCK_SKEW_SECONDS = 120;

const NS_PER_SECOND = 1_000_000_000n;
const NS_PER_MS = 1_000_000n;

// ASCII digits only ([0-9], never \d with the u flag), anchored at both ends.
const GRAMMAR =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})$/;

// 0001-01-01T00:00:00Z and 9999-12-31T23:59:59.999999999Z.
const MIN_NS = -62135596800n * NS_PER_SECOND;
const MAX_NS = 253402300799n * NS_PER_SECOND + 999_999_999n;

/** A protocol time, a `now` value or a clock skew is not acceptable. */
export class ProtocolTimeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProtocolTimeError';
  }
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) {
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    return leap ? 29 : 28;
  }
  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31;
}

/** Days since 1970-01-01 for a proleptic Gregorian date. */
function daysFromCivil(year: number, month: number, day: number): number {
  const y = year - (month <= 2 ? 1 : 0);
  const era = Math.floor((y >= 0 ? y : y - 399) / 400);
  const yoe = y - era * 400;
  const mp = (month + 9) % 12;
  const doy = Math.floor((153 * mp + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function shown(value: string): string {
  return JSON.stringify(value.slice(0, 64));
}

/**
 * Parse a protocol time into exact nanoseconds since 1970-01-01T00:00:00Z
 * (negative before 1970).
 *
 * @throws ProtocolTimeError the value is not a string or breaks the grammar.
 */
export function parseProtocolTimeNs(value: unknown): bigint {
  if (typeof value !== 'string') {
    throw new ProtocolTimeError(`a protocol time is a string, not ${value === null ? 'null' : typeof value}`);
  }
  const m = GRAMMAR.exec(value);
  if (!m) throw new ProtocolTimeError(`not a protocol time: ${shown(value)}`);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fraction = m[7] ?? '';
  const offset = m[8];
  if (year < 1 || year > 9999) throw new ProtocolTimeError(`year out of range: ${shown(value)}`);
  if (month < 1 || month > 12) throw new ProtocolTimeError(`month out of range: ${shown(value)}`);
  if (day < 1 || day > daysInMonth(year, month)) {
    throw new ProtocolTimeError(`no such calendar day: ${shown(value)}`);
  }
  if (hour > 23 || minute > 59 || second > 59) {
    throw new ProtocolTimeError(`time of day out of range: ${shown(value)}`);
  }
  let offsetSeconds = 0;
  if (offset !== 'Z') {
    const offH = Number(offset.slice(1, 3));
    const offM = Number(offset.slice(4, 6));
    if (offH > 23 || offM > 59) throw new ProtocolTimeError(`offset out of range: ${shown(value)}`);
    offsetSeconds = (offH * 3600 + offM * 60) * (offset[0] === '+' ? 1 : -1);
  }
  const nanos = fraction ? BigInt(fraction.padEnd(9, '0')) : 0n;
  const seconds =
    BigInt(daysFromCivil(year, month, day)) * 86400n +
    BigInt(hour * 3600 + minute * 60 + second - offsetSeconds);
  const total = seconds * NS_PER_SECOND + nanos;
  if (total < MIN_NS || total > MAX_NS) {
    throw new ProtocolTimeError(`instant out of range once moved to UTC: ${shown(value)}`);
  }
  return total;
}

/** Like {@link parseProtocolTimeNs}, but null instead of throwing. */
export function tryParseProtocolTimeNs(value: unknown): bigint | null {
  try {
    return parseProtocolTimeNs(value);
  } catch {
    return null;
  }
}

/** True when `value` is a string that follows the grammar. */
export function isProtocolTime(value: unknown): boolean {
  return tryParseProtocolTimeNs(value) !== null;
}

/**
 * Parse a protocol time into a `Date`. A `Date` holds milliseconds, so digits
 * past the third are dropped (rounded toward the past); they are still checked
 * by the grammar. Compare with {@link parseProtocolTimeNs} when every digit
 * must count.
 */
export function parseProtocolTime(value: unknown): Date {
  const ns = parseProtocolTimeNs(value);
  return new Date(Number(floorDiv(ns, NS_PER_MS)));
}

function floorDiv(a: bigint, b: bigint): bigint {
  const q = a / b;
  return a % b !== 0n && a < 0n !== b < 0n ? q - 1n : q;
}

/** Exact nanoseconds since the epoch for a valid `Date`. */
export function dateToNs(d: Date, name = 'now'): bigint {
  if (!(d instanceof Date) || Number.isNaN(d.getTime())) {
    throw new ProtocolTimeError(`${name} must be a valid Date`);
  }
  return BigInt(d.getTime()) * NS_PER_MS;
}

/**
 * The caller's `now` as nanoseconds: a valid `Date`, a protocol-time string
 * (a string with no offset is refused by the grammar), or the current time
 * when omitted.
 *
 * @throws ProtocolTimeError `now` is an invalid Date, a malformed string or
 *   another type.
 */
export function resolveNowNs(now?: Date | string | null, name = 'now'): bigint {
  if (now === undefined || now === null) return BigInt(Date.now()) * NS_PER_MS;
  if (now instanceof Date) return dateToNs(now, name);
  if (typeof now === 'string') return parseProtocolTimeNs(now);
  throw new ProtocolTimeError(`${name} must be a Date or a protocol-time string`);
}

/**
 * Return `seconds` when it is an allowed clock skew: a whole number from 0 to
 * {@link MAX_CLOCK_SKEW_SECONDS}.
 *
 * @throws ProtocolTimeError anything else (strings, booleans, null, fractions,
 *   negatives, values above 120).
 */
export function checkClockSkew(seconds: unknown): number {
  if (typeof seconds !== 'number' || !Number.isInteger(seconds)) {
    throw new ProtocolTimeError('clock skew must be a whole number of seconds');
  }
  if (seconds < 0 || seconds > MAX_CLOCK_SKEW_SECONDS) {
    throw new ProtocolTimeError(`clock skew must be between 0 and ${MAX_CLOCK_SKEW_SECONDS} seconds`);
  }
  return seconds;
}

/** Sign of `a - b` at full precision. */
export function compareProtocolTimes(a: unknown, b: unknown): -1 | 0 | 1 {
  const x = parseProtocolTimeNs(a);
  const y = parseProtocolTimeNs(b);
  return x < y ? -1 : x > y ? 1 : 0;
}

export type WindowState = 'ok' | 'not_yet_valid' | 'expired' | 'inverted';

/**
 * Place `now` against a validity window at full precision. A bound that is
 * null or undefined is open on that side.
 *
 * Returns `inverted` when validFrom is after validUntil (checked first),
 * `not_yet_valid` when validFrom is more than the skew ahead of now, `expired`
 * when now is more than the skew past validUntil, otherwise `ok`.
 *
 * @throws ProtocolTimeError a bound is malformed, `now` is not acceptable or
 *   the skew is out of range.
 */
export function windowState(
  now: Date | string | bigint,
  validFrom: unknown,
  validUntil: unknown,
  clockSkewSeconds: number = 0
): WindowState {
  const skew = BigInt(checkClockSkew(clockSkewSeconds)) * NS_PER_SECOND;
  const nowNs = typeof now === 'bigint' ? now : resolveNowNs(now);
  const from = validFrom === undefined || validFrom === null ? null : parseProtocolTimeNs(validFrom);
  const until = validUntil === undefined || validUntil === null ? null : parseProtocolTimeNs(validUntil);
  if (from !== null && until !== null && from > until) return 'inverted';
  if (from !== null && from - nowNs > skew) return 'not_yet_valid';
  if (until !== null && nowNs - until > skew) return 'expired';
  return 'ok';
}

/** Render a `Date` as `YYYY-MM-DDTHH:MM:SSZ` (whole seconds, UTC). */
export function formatProtocolTime(d: Date): string {
  if (!(d instanceof Date) || Number.isNaN(d.getTime())) {
    throw new ProtocolTimeError('cannot format an invalid Date');
  }
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** Nanoseconds in one second, for callers that do window arithmetic. */
export const NANOS_PER_SECOND = NS_PER_SECOND;
