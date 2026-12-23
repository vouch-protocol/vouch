/**
 * `sdk-two.ts` for the CommonJS build, which cannot wait at the top level.
 *
 * @internal
 */
import type { McpServer as SdkMcpServer } from '@modelcontextprotocol/server';

import { missingSdk } from './sdk-missing.js';

let loaded: { McpServer: typeof SdkMcpServer };
try {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  loaded = require('@modelcontextprotocol/server');
} catch (error) {
  throw missingSdk(error, '@modelcontextprotocol/server', '@vouch-protocol-official/mcp-guard/server');
}

export const McpServer: typeof SdkMcpServer = loaded.McpServer;
