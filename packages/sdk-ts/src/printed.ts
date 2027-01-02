/**
 * Printing a value that holds a private key shows its public parts only.
 * Node's console.log and util.inspect read the symbol below, and
 * JSON.stringify reads toJSON, so neither ever shows a seed or a secret key.
 */
export const inspectCustom: unique symbol = Symbol.for('nodejs.util.inspect.custom') as never;

/** The printed form: the class name and its public parts. */
export function printed(name: string, parts: Record<string, string>): string {
  const shown = Object.entries(parts).map(([key, value]) => `${key}: ${JSON.stringify(value)}`);
  return `${name} { ${[...shown, 'secret keys: hidden'].join(', ')} }`;
}

/**
 * Make these own fields of `target` non-enumerable, so the spread operator,
 * Object.assign, Object.keys, Object.entries and for...in leave them out.
 * A field not set yet is made too, so a later assignment keeps it hidden.
 */
export function hideFields(target: object, names: readonly string[]): void {
  for (const name of names) {
    Object.defineProperty(target, name, {
      value: (target as Record<string, unknown>)[name],
      writable: true,
      enumerable: false,
      configurable: true,
    });
  }
}
