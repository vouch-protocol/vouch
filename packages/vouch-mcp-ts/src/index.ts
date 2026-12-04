/**
 * Vouch Protocol guarded MCP servers: change one import, every tool checks first.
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
 *   { inputSchema: { path: z.string() }, resource: (args) => args.path as string },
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
 * route runs only behind the check (or, on `McpServer`, is refused).
 */

import { McpServer as BaseMcpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';

import {
  CREDENTIAL_ARG,
  CREDENTIAL_META_KEY,
  SESSION_VOUCHER_META_KEY,
  Guard,
  PolicyError,
  argsDigest,
  callResource,
  refusalPayload,
  resolvePolicy,
  type Decision,
  type Policy,
} from '@vouch-protocol-official/sdk';

export { CREDENTIAL_ARG, CREDENTIAL_META_KEY, SESSION_VOUCHER_META_KEY, Guard, PolicyError };
export type { Decision, Policy };

/** The refusal for a tool whose body was put in place without this server's check. */
export const REASON_NOT_PROTECTED = 'tool is not protected';

/** Thrown when a call is refused. Carries the structured refusal. */
export class VouchRefusedError extends Error {
  readonly decision: Decision;
  readonly tool: string;

  constructor(decision: Decision, tool: string) {
    super(JSON.stringify(refusalPayload(decision, tool)));
    this.name = 'VouchRefusedError';
    this.decision = decision;
    this.tool = tool;
  }
}

/**
 * Options of `McpServer` and `guardServer`: a policy (a loaded Policy, or the
 * path of a policy file) or a ready guard. With neither, the policy file is
 * found by the search order: `VOUCH_POLICY`, else `./vouch-policy.json`.
 */
export interface VouchServerOptions {
  policy?: Policy | string;
  guard?: Guard;
}

function buildGuard(options: VouchServerOptions): Guard {
  if (options.guard && options.policy) throw new PolicyError('pass guard or policy, not both');
  if (options.guard) {
    if (!(options.guard instanceof Guard)) throw new PolicyError('guard must be a Guard');
    return options.guard;
  }
  return new Guard(resolvePolicy(options.policy));
}

type Obj = Record<string, unknown>;

function asObj(value: unknown): Obj | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Obj) : undefined;
}

/** `_meta` first; only an absent, null or empty entry falls through to the argument. */
function pickCredential(meta: unknown, argument: unknown): unknown {
  const value = asObj(meta)?.[CREDENTIAL_META_KEY];
  if (value === undefined || value === null || value === '') {
    return argument === undefined || argument === null || argument === '' ? undefined : argument;
  }
  return value;
}

function withoutCredential(args: Obj): Obj {
  const out: Obj = {};
  for (const [key, value] of Object.entries(args)) if (key !== CREDENTIAL_ARG) out[key] = value;
  return out;
}

async function decide(
  guard: Guard,
  tool: string,
  args: Obj,
  meta: unknown,
  target: string,
  resourceFn?: (args: Obj) => string,
): Promise<Decision> {
  const credential = pickCredential(meta, args[CREDENTIAL_ARG]);
  const payload = withoutCredential(args);
  let resource = '';
  let resourceError: string | undefined;
  try {
    resource = callResource(payload, resourceFn);
  } catch (error) {
    resourceError = error instanceof Error ? error.name : 'Error';
  }
  let shown = argsDigest(payload);
  if (resourceFn && !resourceError && resource.length <= 128 && /^[\x20-\x7e]*$/.test(resource)) shown = `${resource} ${shown}`;
  return guard.check(credential, {
    action: tool,
    resource,
    target,
    transport: 'mcp',
    sessionVoucher: asObj(meta)?.[SESSION_VOUCHER_META_KEY],
    logResource: shown,
    resourceError,
  });
}

function notProtected(tool: string): never {
  // eslint-disable-next-line no-console
  console.error(`DENY   -  ${tool}  -  ${REASON_NOT_PROTECTED}`);
  throw new VouchRefusedError({ allowed: false, reason: REASON_NOT_PROTECTED }, tool);
}

// -- the tools/call handler table ---------------------------------------------

type Handler = (request: unknown, extra: unknown) => unknown;
type Admit = (handler: Handler) => Handler;

/**
 * Hold a protocol object's `tools/call` entry: every handler written into the
 * table, however it is written, or found there on read, is replaced by what
 * `admit` gives for it (tracked by identity). The table itself cannot be
 * replaced.
 */
function holdToolsCall(low: Obj, admit: Admit): void {
  const current = low._requestHandlers as Map<string, Handler> | undefined;
  if (!(current instanceof Map)) throw new TypeError('this server has no request handler table to guard');
  const admitted = new WeakSet<Handler>();
  const hold = (value: Handler): Handler => {
    if (typeof value !== 'function' || admitted.has(value)) return value;
    const held = admit(value);
    admitted.add(held);
    return held;
  };
  class HeldHandlers extends Map<string, Handler> {
    set(key: string, value: Handler): this {
      return super.set(key, key === 'tools/call' ? hold(value) : value);
    }
    get(key: string): Handler | undefined {
      const value = super.get(key);
      if (key !== 'tools/call' || value === undefined) return value;
      const held = hold(value);
      if (held !== value) super.set(key, held);
      return held;
    }
  }
  const table = new HeldHandlers();
  for (const [key, value] of current) table.set(key, value);
  Object.defineProperty(low, '_requestHandlers', { value: table, writable: false, configurable: false, enumerable: false });
}

/** The handler accessors a protected server installed on its registry entries. */
const GUARDED_ACCESSORS = new WeakSet<object>();

/** Extra options a Vouch-protected tool accepts, on top of the SDK's config. */
export interface VouchToolOptions {
  /**
   * Skip protection entirely. Logs a warning at registration and on every call,
   * because an unprotected tool on a protected server is a decision someone
   * should be able to see in the logs.
   */
  unprotected?: boolean;
  /**
   * Map the argument object to the resource string. Without it the resource is
   * the JCS canonicalisation of all arguments, so a credential authorises
   * exactly one call with exactly those arguments. Supplying this is a
   * deliberate loosening, and a policy decision the tool author is making.
   */
  resource?: (args: Record<string, unknown>) => string;
}

/** The config object a Vouch-protected tool takes: the SDK's, plus ours. */
export type VouchToolConfig<InputArgs> = VouchToolOptions & {
  title?: string;
  description?: string;
  inputSchema?: InputArgs;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  outputSchema?: any;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  annotations?: any;
  _meta?: Record<string, unknown>;
};

/**
 * An MCP server whose tools are protected by default.
 *
 * A thin subclass. The constructor takes everything the SDK's `McpServer`
 * takes; `registerTool` and `tool` take everything theirs take plus
 * `unprotected` and `resource`. Registration, schema generation, and dispatch
 * all stay with the SDK.
 *
 * Only a body this server wrapped runs. A handler put in place any other way
 * (`update({ callback })` on a registered tool, or a write straight into the
 * tool registry) is refused when it is called, with "tool is not protected",
 * and `connect()` refuses to start while such a tool is registered. Task tools
 * (`experimental.tasks.registerToolTask`) are refused with a TypeError when
 * they are registered.
 */
export class McpServer extends BaseMcpServer {
  readonly vouchGuard: Guard;
  readonly #target: string;

  /** The tool bodies this server made, each with the one tool name it serves. */
  readonly #own = new WeakMap<object, string>();

  constructor(serverInfo: ConstructorParameters<typeof BaseMcpServer>[0], options: VouchServerOptions = {}, ...rest: unknown[]) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    super(serverInfo as any, ...(rest as []));

    const name = (serverInfo as { name?: string })?.name ?? 'mcp';
    this.vouchGuard = buildGuard(options);
    this.#target = this.vouchGuard.policy.target ?? name;

    // eslint-disable-next-line no-console
    console.error(`Vouch Protocol: guarding '${name}' (${this.vouchGuard.describe()})`);

    // Register the SDK's own tools/call handler now, and hold the table: no
    // other tools/call handler can serve this server, however it is set.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const self = this as any;
    self.setToolRequestHandlers();
    const low = self.server as Obj;
    const original = (low._requestHandlers as Map<string, Handler>).get('tools/call');
    holdToolsCall(low, (handler) =>
      handler === original
        ? handler
        : async (request: unknown) => {
            const raw = asObj(asObj(request)?.params)?.name;
            const tool = typeof raw === 'string' ? raw : '-';
            // eslint-disable-next-line no-console
            console.error(`DENY   -  ${tool}  -  ${REASON_NOT_PROTECTED}`);
            const decision: Decision = { allowed: false, reason: REASON_NOT_PROTECTED };
            return { content: [{ type: 'text', text: JSON.stringify(refusalPayload(decision, tool)) }], isError: true };
          },
    );
    this.#protectRegistry();
  }

  /**
   * Start serving, after checking that every registered tool runs through
   * this server's check.
   *
   * @throws PolicyError a tool was put in place without protection.
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  async connect(transport: any): Promise<void> {
    const missing = this.vouchUnprotectedTools();
    if (missing.length > 0) {
      throw new PolicyError(
        `Vouch Protocol: refusing to start: tool(s) ${missing.join(', ')} were registered without ` +
          "protection. Register tools through this server's registerTool() or tool(), or " +
          'mark them unprotected: true.',
      );
    }
    return super.connect(transport);
  }

  /** The names of registered tools whose body this server did not wrap. */
  vouchUnprotectedTools(): string[] {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const registry = (this as any)._registeredTools as Record<string, { handler?: unknown }>;
    return Object.keys(registry).filter((name) => !this.#isOwn(registry[name]?.handler, name));
  }

  /** True when `handler` is a body this server made for the tool `name`. */
  #isOwn(handler: unknown, name: string): boolean {
    return typeof handler === 'function' && this.#own.get(handler) === name;
  }

  /** Mark a body this server made for `name`, and freeze it so nothing can be hung on it. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  #adopt<F extends (...a: any[]) => unknown>(fn: F, name: string): F {
    this.#own.set(fn, name);
    return Object.freeze(fn);
  }

  /**
   * Make the SDK's tool registry refuse what this server cannot check.
   *
   * Every entry written to the registry, by any route, gets a guarded
   * accessor on its handler; a task tool, or any handler that is not a
   * function, is refused with a TypeError. The registry object itself cannot
   * be replaced, and dispatch runs only a body this server made.
   */
  #protectRegistry(): void {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const self = this as any;
    const store = self._registeredTools as Record<string, unknown>;
    for (const [name, entry] of Object.entries(store)) this.#protectEntry(name, entry);
    const registry = new Proxy(store, {
      defineProperty: (target, key, descriptor) => {
        if (typeof key === 'string') {
          if (!('value' in descriptor)) {
            throw new TypeError(`Vouch: the tool ${JSON.stringify(key.slice(0, 80))} must be stored as a value`);
          }
          this.#protectEntry(key, descriptor.value);
        }
        return Reflect.defineProperty(target, key, descriptor);
      },
      setPrototypeOf: () => {
        throw new TypeError('Vouch: the tool registry cannot be given a prototype');
      },
    });
    Object.defineProperty(self, '_registeredTools', {
      value: registry,
      writable: false,
      configurable: false,
      enumerable: true,
    });

    // Dispatch: the SDK calls these with the registry entry. Anything this
    // server did not make is refused before it runs, whatever the entry holds.
    const name = (tool: unknown): string =>
      Object.keys(store).find((key) => store[key] === tool) ?? '-';
    const refuse = (tool: unknown): never => notProtected(name(tool));
    const baseExecute = BaseMcpServer.prototype as unknown as {
      executeToolHandler: (tool: unknown, args: unknown, extra: unknown) => Promise<unknown>;
    };
    Object.defineProperty(self, 'executeToolHandler', {
      value: async (tool: { handler?: unknown; inputSchema?: unknown }, args: unknown, extra: unknown) => {
        // Read the handler once, so the body that runs is the one checked.
        const handler = tool?.handler;
        if (!this.#isOwn(handler, name(tool))) refuse(tool);
        return baseExecute.executeToolHandler.call(self, { handler, inputSchema: tool.inputSchema }, args, extra);
      },
      writable: false,
      configurable: false,
    });
    Object.defineProperty(self, 'handleAutomaticTaskPolling', {
      // Only a task tool takes this route, and this server makes none.
      value: async (tool: unknown) => refuse(tool),
      writable: false,
      configurable: false,
    });
  }

  /**
   * Put a guarded accessor on a registry entry's handler (and callback).
   *
   * @throws TypeError the entry has no function handler (a task tool, for
   *   example), or cannot take the accessor.
   */
  #protectEntry(name: string, entry: unknown): void {
    const refuse = (): never => {
      throw new TypeError(
        `Vouch: the tool ${JSON.stringify(name.slice(0, 80))} cannot be protected: its handler is ` +
          'not a plain function (a task tool, for example). A Vouch-protected server does not ' +
          'take task tools; register the tool with registerTool().',
      );
    };
    const checked = (value: unknown): unknown => {
      if (typeof value !== 'function' || 'createTask' in value) refuse();
      return value;
    };
    if (!entry || typeof entry !== 'object') refuse();
    const tool = entry as Record<string, unknown>;
    if (!Object.prototype.hasOwnProperty.call(tool, 'handler')) refuse();
    for (const field of ['handler', 'callback']) {
      const descriptor = Object.getOwnPropertyDescriptor(tool, field);
      if (!descriptor) continue;
      if (descriptor.get && GUARDED_ACCESSORS.has(descriptor.get)) continue;
      let current = checked(descriptor.get ? descriptor.get.call(tool) : descriptor.value);
      const get = (): unknown => current;
      GUARDED_ACCESSORS.add(get);
      // Not configurable: the accessor cannot be defined away or deleted.
      Object.defineProperty(tool, field, {
        get,
        set(next: unknown) {
          current = checked(next);
        },
        enumerable: descriptor.enumerable ?? true,
        configurable: false,
      });
    }
  }

  /**
   * Register a tool. Protected unless `unprotected: true` is set in the config.
   *
   * The generics mirror the SDK's own, so a tool body still gets its arguments
   * typed from `inputSchema`. The Vouch options are added to the config object
   * rather than the positional signature, so the call shape is unchanged.
   */
  // The base method is overloaded and generic, so an override that narrows it
  // would not be assignable. The config is documented by VouchToolConfig and
  // the example annotates its callbacks; see the README.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  registerTool(name: string, config: VouchToolConfig<any>, cb: any): any {
    const { unprotected, resource, ...sdkConfig } = (config ?? {}) as VouchToolOptions &
      Record<string, unknown>;

    if (unprotected && resource) {
      throw new Error('the resource callback has no meaning on an unprotected tool');
    }

    if (unprotected) {
      // eslint-disable-next-line no-console
      console.error(
        `Vouch: tool '${name}' is registered UNPROTECTED; calls to it are not checked`,
      );
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const warned = this.#adopt(async (...callArgs: any[]) => {
        // eslint-disable-next-line no-console
        console.error(`Vouch: UNPROTECTED call to '${name}'`);
        return cb(...callArgs);
      }, name);
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      return (super.registerTool as any)(name, sdkConfig, warned);
    }

    // Add `credential` to the tool's declared schema so a client that knows
    // nothing about Vouch Protocol fails loudly on a required argument rather
    // than silently omitting it.
    const inputSchema = {
      ...((sdkConfig.inputSchema as Record<string, unknown>) ?? {}),
      // Optional in the schema so a client can send the credential in the
      // request's _meta instead; the guard refuses a call that has neither.
      [CREDENTIAL_ARG]: z
        .string()
        .optional()
        .describe(
          'A Vouch Credential authorising exactly this call, as JSON. ' +
            `May instead be sent in the request _meta under "${CREDENTIAL_META_KEY}".`,
        ),
    };

    const guard = this.vouchGuard;
    const target = this.#target;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const guarded = this.#adopt(async (args: any, extra: any) => {
      const supplied = (args ?? {}) as Obj;
      const decision = await decide(guard, name, supplied, extra?._meta, target, resource);
      if (!decision.allowed) throw new VouchRefusedError(decision, name);
      return cb(withoutCredential(supplied), extra);
    }, name);

    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return (super.registerTool as any)(name, { ...sdkConfig, inputSchema }, guarded);
  }

  /**
   * The SDK's older `tool()` entry point, kept working and protected.
   *
   * The SDK deprecates it in favour of `registerTool`, and its overloads make
   * the argument positions ambiguous, so this normalises the common shapes and
   * hands them to `registerTool`.
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool(name: string, ...rest: any[]): any {
    const cb = rest[rest.length - 1];
    const middle = rest.slice(0, -1);

    let description: string | undefined;
    let schemaOrOptions: Record<string, unknown> = {};
    for (const part of middle) {
      if (typeof part === 'string') description = part;
      else if (part && typeof part === 'object') schemaOrOptions = part as Record<string, unknown>;
    }

    const { unprotected, resource, ...maybeSchema } = schemaOrOptions as VouchToolOptions &
      Record<string, unknown>;

    const config: Record<string, unknown> = {};
    if (description) config.description = description;
    if (unprotected !== undefined) config.unprotected = unprotected;
    if (resource !== undefined) config.resource = resource;
    if (Object.keys(maybeSchema).length > 0) config.inputSchema = maybeSchema;

    return this.registerTool(name, config, cb);
  }
}

/**
 * Guard an already-built server's tool dispatch.
 *
 * Works on the SDK's `McpServer` and its low-level `Server`: the `tools/call`
 * handler is gated, so every call to every tool, including tools and handlers
 * added later, is checked before the SDK runs anything. The credential comes
 * from `_meta` (or a `credential` argument, removed before the SDK sees the
 * arguments), and the call binds to the arguments exactly as the client sent
 * them. Any other object with a `callTool` method is guarded through that
 * method. Calling it twice is a no-op, and so is calling it on `McpServer`.
 *
 * Prefer `McpServer` where you can: a wrapper someone has to remember to apply
 * is a wrapper someone will forget.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function guardServer<T extends object>(server: T, options: VouchServerOptions = {}): T {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const s = server as any;
  if (server instanceof McpServer || s.vouchGuarded) return server;
  const guard = buildGuard(options);
  const name = s.name ?? s._serverInfo?.name ?? s.server?._serverInfo?.name ?? 'mcp';
  const target = guard.policy.target ?? name;
  const low: Obj | undefined = s._requestHandlers instanceof Map ? s : s.server?._requestHandlers instanceof Map ? s.server : undefined;

  if (low) {
    // An SDK McpServer registers its tools/call handler lazily: register it now.
    if (low !== s && typeof s.setToolRequestHandlers === 'function') s.setToolRequestHandlers();
    holdToolsCall(low, (original) => async (request: unknown, extra: unknown) => {
      const params = asObj(asObj(request)?.params) ?? {};
      const tool = typeof params.name === 'string' ? params.name : '';
      const args = asObj(params.arguments) ?? {};
      const decision = await decide(guard, tool, args, params._meta, target);
      if (!decision.allowed) {
        return { content: [{ type: 'text', text: JSON.stringify(refusalPayload(decision, tool)) }], isError: true };
      }
      const passed = { ...(request as Obj), params: { ...params, arguments: withoutCredential(args) } };
      return original(passed, extra);
    });
    if (low !== s) {
      // The SDK McpServer's own dispatch helpers cannot be replaced either.
      const proto = Object.getPrototypeOf(s);
      for (const method of ['executeToolHandler', 'handleAutomaticTaskPolling']) {
        if (typeof proto[method] === 'function') {
          Object.defineProperty(s, method, { value: proto[method].bind(s), writable: false, configurable: false });
        }
      }
    }
  } else {
    const original = s.callTool;
    if (typeof original !== 'function') {
      throw new TypeError(`${s.constructor?.name ?? 'server'} has no callTool to guard; use McpServer instead`);
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    s.callTool = async (tool: string, args: Obj, ...more: any[]) => {
      const supplied = args ?? {};
      let meta: unknown;
      for (const extra of more) {
        const candidate = asObj(extra)?._meta;
        if (asObj(candidate)) meta = candidate;
      }
      const decision = await decide(guard, tool, supplied, meta, target);
      if (!decision.allowed) throw new VouchRefusedError(decision, tool);
      return original.call(server, tool, withoutCredential(supplied), ...more);
    };
  }
  Object.defineProperty(s, 'vouchGuard', { value: guard, writable: false, configurable: false });
  Object.defineProperty(s, 'vouchGuarded', { value: true, writable: false, configurable: false });
  return server;
}
