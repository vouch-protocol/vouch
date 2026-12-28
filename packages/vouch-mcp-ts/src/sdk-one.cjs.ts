/**
 * `sdk-one.ts` for the CommonJS build, which cannot wait at the top level.
 *
 * @internal
 */
import type { McpServer as SdkMcpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

import { missingSdk } from './sdk-missing.js';

let loaded: { McpServer: typeof SdkMcpServer };
try {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  loaded = require('@modelcontextprotocol/sdk/server/mcp.js');
} catch (error) {
  throw missingSdk(error, '@modelcontextprotocol/sdk', '@vouch-protocol-official/mcp-guard');
}

export const McpServer: typeof SdkMcpServer = loaded.McpServer;
