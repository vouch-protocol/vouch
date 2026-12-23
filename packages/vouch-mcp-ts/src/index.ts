/**
 * Vouch Protocol guarded MCP servers: change one import, every tool checks first.
 *
 * This entry is for `@modelcontextprotocol/sdk` 1.x. On the 2.x line
 * (`@modelcontextprotocol/server`), import from
 * `@vouch-protocol-official/mcp-guard/server` instead: it works the same way.
 *
 * `McpServer` is a drop-in replacement for the MCP SDK's `McpServer` in which
 * every registered tool is guarded by default:
 *
 * ```ts
 * import { McpServer } from '@vouch-protocol-official/mcp-guard';
 * // was: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
 *
 * const server = new McpServer({ name: 'files', version: '1.0.0' });   // reads vouch-policy.json
 *
 * server.registerTool(
 *   'read_file',
 *   { inputSchema: { path: z.string() }, resource: 'reports/{path}' },
 *   async ({ path }) => ({ content: [{ type: 'text', text: read(path) }] }),
 * );
 * ```
 *
 * The decision is the SDK's guard engine (`Guard` from
 * `@vouch-protocol-official/sdk`); this package is the MCP plumbing only. The
 * credential travels in the request's `_meta` under
 * `com.vouch-protocol/credential`, or in the optional `credential` argument.
 * The policy comes from `options.policy`, `options.guard`, or the policy file
 * (`VOUCH_POLICY`, else `./vouch-policy.json`). A server that cannot protect
 * anything refuses to start.
 *
 * `guardServer(server, { guard })` guards a server this package did not build
 * (an SDK `McpServer` or low-level `Server`) by gating its `tools/call`
 * handler. The `tools/call` handler table is held: a handler set later by
 * `setRequestHandler`, written into the table, or swapped in by any other
 * route runs only behind the check (or, on `McpServer`, is refused). The
 * `tools/call` entry stays in the table, and a fallback handler serves
 * `tools/call` only behind the check.
 */

import type { McpServer as BaseMcpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

import { McpServer as SdkMcpServer } from './sdk-one.js';

import {
  guardServerFor,
  guardedMcpServer,
  type GuardServerOptions,
  type SdkLine,
  type VouchServerOptions,
  type VouchToolConfig,
} from './core.js';
import type { Guard } from '@vouch-protocol-official/sdk';

export {
  CREDENTIAL_ARG,
  CREDENTIAL_META_KEY,
  DETAIL_OWN_CREDENTIAL,
  Guard,
  PolicyError,
  REASON_NOT_PROTECTED,
  SESSION_VOUCHER_META_KEY,
  VouchRefusedError,
  credentialInstructions,
} from './core.js';
export type { Decision, GuardServerOptions, Policy, VouchServerOptions, VouchToolConfig, VouchToolOptions } from './core.js';

/** On this line each web request comes with its TLS connection, so `peerCertificate` works here. */
const LINE: SdkLine = { tlsConnection: true };

/**
 * An MCP server whose tools are protected by default.
 *
 * A thin subclass. The constructor takes everything the SDK's `McpServer`
 * takes; `registerTool` and `tool` take everything theirs take plus
 * `unprotected`, `resource` and `amount`. Registration, schema generation, and dispatch
 * all stay with the SDK.
 *
 * Only a body this server wrapped runs. A handler put in place any other way
 * (`update({ callback })` on a registered tool, or a write straight into the
 * tool registry) is refused when it is called, with "tool is not protected",
 * and `connect()` refuses to start while such a tool is registered. Task tools
 * (`experimental.tasks.registerToolTask`) are refused with a TypeError when
 * they are registered.
 */
export interface McpServer extends BaseMcpServer {
  /** The guard deciding this server's calls. */
  readonly vouchGuard: Guard;
  /** The names of registered tools whose body this server did not wrap. */
  vouchUnprotectedTools(): string[];
  /**
   * Register a tool. Protected unless `unprotected: true` is set in the config,
   * which also takes `resource` and `amount`.
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  registerTool(name: string, config: VouchToolConfig<any>, cb: any): any;
  /**
   * The SDK's older `tool()` entry point, kept working and protected. Takes
   * what the SDK takes; `unprotected: true`, `resource` and `amount` may sit in
   * either object.
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool(name: string, ...rest: any[]): any;
}

/** The guarded server class, on `@modelcontextprotocol/sdk` 1.x. */
export const McpServer: {
  new (serverInfo: ConstructorParameters<typeof BaseMcpServer>[0], options?: VouchServerOptions, ...rest: unknown[]): McpServer;
  readonly prototype: McpServer;
} = guardedMcpServer(SdkMcpServer, LINE);

/**
 * Guard an already-built server's tool dispatch.
 *
 * Works on the SDK's `McpServer` and its low-level `Server`: the `tools/call`
 * handler is gated, so every call to every tool, including tools and handlers
 * added later, is checked before the SDK runs anything. The credential comes
 * from `_meta` (or a `credential` argument, removed before the SDK sees the
 * arguments), and the call binds to the arguments exactly as the client sent
 * them. A tool with a `credential` argument of its own would never receive it:
 * a call that sends one beside the credential in `_meta` is refused before
 * anything is checked, with a detail that says what to change. Any other object
 * with a `callTool` method is guarded through that method. Calling it again on
 * the same server, or on `McpServer`, does nothing. With other settings than the
 * first time it is an error, since they would not count.
 *
 * `resource` says what calls act on, by tool name, so that a grant for `reports`
 * covers them: `{ read_report: 'reports/{path}' }`. `amount` names, by tool, the
 * argument that holds what a call spends. Agents read both in the server's tool
 * listing, and an argument a call leaves out counts with the tool's default.
 *
 * Prefer `McpServer` where you can: a wrapper someone has to remember to apply
 * is a wrapper someone will forget.
 */
export const guardServer: <T extends object>(server: T, options?: GuardServerOptions) => T = guardServerFor(McpServer, LINE);
