/**
 * Reading a key that is given as JSON text.
 *
 * Node's own `JSON.parse` error quotes the text around the place it stopped.
 * For a key that text is the key, and an error ends up in logs. So the error
 * here says what is wrong in fixed words.
 */

/**
 * The JSON of a key.
 *
 * @throws SyntaxError the text is not JSON. The message holds none of it.
 */
export function parseKeyJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new SyntaxError('the key is not valid JSON');
  }
}
