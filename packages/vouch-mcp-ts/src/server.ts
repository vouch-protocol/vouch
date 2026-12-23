/**
 * Vouch Protocol guarded MCP servers on the MCP SDK's 2.x line
 * (`@modelcontextprotocol/server`), which speaks the 2026-07-28 revision of MCP:
 * change one import, every tool checks first.
 *
 * ```ts
 * import { McpServer } from '@vouch-protocol-official/mcp-guard/server';
 * // was: import { McpServer } from '@modelcontextprotocol/server';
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
 * It does what `@vouch-protocol-official/mcp-guard` does on the 1.x line. Each
 * `tools/call` is checked on its own, so a call with no handshake is checked
 * the same way. A tool that asks the client a question returns, and the client
 * sends the call again with the answers: that is a new call, and it needs a
 * new credential. A credential covers the call: the tool, the target and the
 * arguments. So let the tool itself act on the answers.
 *
 * Do any work a tool needs in the tool body, where it runs after the call is
 * checked. Middleware for `tools/call` (`use('tools/call', ...)`) would run
 * before the check, so a guarded server does not take it.
 */
import type { McpServer as BaseMcpServer } from '@modelcontextprotocol/server';

import { McpServer as SdkMcpServer } from './sdk-two.js';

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

/**
 * On this line a request comes without its TLS connection. So this entry
 * refuses `peerCertificate` when a server is built or guarded: it is for the
 * root entry, on the 1.x line.
 */
const LINE: SdkLine = { tlsConnection: false };

/**
 * An MCP server whose tools are protected by default, on `@modelcontextprotocol/server` 2.x.
 *
 * A thin subclass. The constructor takes the server's name and version, then
 * the Vouch options, then everything the SDK's `McpServer` takes as options.
 * `registerTool` takes everything the SDK's takes plus `unprotected`, `resource`
 * and `amount`. Registration, schema generation, and dispatch all stay with the SDK.
 *
 * Only a body this server wrapped runs. A handler put in place any other way
 * (`update({ callback })` on a registered tool, or a write straight into the
 * tool registry) is refused when it is called, with "tool is not protected",
 * and `connect()` refuses to start while such a tool is registered.
 *
 * A tool that an extension's `setup` registers while the server is being
 * built is registered with the check as soon as the server is built. What
 * `registerTool` gives for it stands for the tool from then on.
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
}

/** The guarded server class, on `@modelcontextprotocol/server` 2.x. */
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
