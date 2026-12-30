/**
 * The verbose switch: `NODE_DEBUG=vouch` (Node's own way to ask a package
 * for more lines). With it, the guard logs every refused line as it happens
 * and every identity made in memory is listed; without it, a repeat is
 * counted and said once.
 */

/** True when NODE_DEBUG names vouch. */
export function vouchDebug(): boolean {
  const named = typeof process === 'undefined' ? undefined : process.env?.NODE_DEBUG;
  return typeof named === 'string' && /(^|[\s,])vouch($|[\s,])/i.test(named);
}
