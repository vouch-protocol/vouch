/**
 * The MCP TypeScript SDK's 2.x `McpServer`, for the `/server` entry. Loaded
 * here so that a missing SDK says how to install it. The CommonJS build takes
 * `sdk-two.cjs.ts` in place of this file.
 *
 * @internal
 */
import type { McpServer as SdkMcpServer } from '@modelcontextprotocol/server';

import { missingSdk } from './sdk-missing.js';

let loaded: { McpServer: typeof SdkMcpServer };
try {
  loaded = await import('@modelcontextprotocol/server');
} catch (error) {
  throw missingSdk(error, '@modelcontextprotocol/server', '@vouch-protocol-official/mcp-guard/server');
}

export const McpServer: typeof SdkMcpServer = loaded.McpServer;
