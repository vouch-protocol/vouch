/**
 * What an entry says when the MCP SDK it runs on is not installed: the exact
 * line that installs it, in place of a bare "cannot find package".
 *
 * @internal
 */

/** The install line for the entry that runs on `sdk`. */
export function installLine(sdk: string): string {
  return `npm install @vouch-protocol-official/mcp-guard @vouch-protocol-official/sdk ${sdk} zod`;
}

/**
 * The error to throw for `error`, met while loading `sdk` for `entry`: one that
 * says how to install the SDK when it is missing, and `error` itself otherwise.
 */
export function missingSdk(error: unknown, sdk: string, entry: string): unknown {
  for (let e: unknown = error, depth = 0; e && depth < 4; e = (e as { cause?: unknown }).cause, depth++) {
    const { code, message } = e as { code?: unknown; message?: unknown };
    const notFound = code === 'ERR_MODULE_NOT_FOUND' || code === 'MODULE_NOT_FOUND';
    if (notFound && String(message).includes(`'${sdk}`)) {
      return new Error(`${entry} runs on ${sdk}, which is not installed. Install it with:\n\n  ${installLine(sdk)}\n`, {
        cause: error,
      });
    }
  }
  return error;
}
