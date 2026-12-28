/**
 * The MCP TypeScript SDK's 1.x `McpServer`, for the root entry. Loaded here so
 * that a missing SDK says how to install it. The CommonJS build takes
 * `sdk-one.cjs.ts` in place of this file.
 *
 * @internal
 */
import type { McpServer as SdkMcpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

import { missingSdk } from './sdk-missing.js';

let loaded: { McpServer: typeof SdkMcpServer };
try {
  loaded = await import('@modelcontextprotocol/sdk/server/mcp.js');
} catch (error) {
  throw missingSdk(error, '@modelcontextprotocol/sdk', '@vouch-protocol-official/mcp-guard');
}

export const McpServer: typeof SdkMcpServer = loaded.McpServer;
