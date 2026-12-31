/**
 * OpenAI adapter: check the credential for one model-requested tool call.
 * Mirrors vouch/guard/openai.py and _tool_calls.py.
 *
 * The call binds to the function name and the JCS of the parsed arguments
 * (`resource` maps them to another string), with the policy's target. A call
 * whose arguments name one thing twice is refused, and so is one whose
 * arguments nest more than 64 levels deep.
 */

import { nestingTooDeep, parsePyJson, PY_INT_MAX_DIGITS, PyFloat, PyRepeatedMember, pyRepr } from '../pycompat';
import { checkResource, NAMES_NO_ARGUMENT, namesNoArgument, resourceProblem, type Resource } from '../template';
import { callSpend, checkAmount, type Amount } from './amount';
import { argsDigest, callResource, Guard, type Decision } from './engine';

export interface CheckToolCallOptions {
  /** What the call acts on: a template such as `reports/{path}`, or a function of the arguments. */
  resource?: Resource;
  /** The argument that holds what the call spends, or a function of the arguments. */
  amount?: Amount;
}

const MAX_ARGUMENT_NESTING = 64;

type Obj = Record<string, unknown>;
const isObject = (value: unknown): value is Obj => value !== null && typeof value === 'object' && !Array.isArray(value);

/** The function's name, and its arguments as the model wrote them. */
function parts(toolCall: unknown): [string, unknown] {
  const call = isObject(toolCall) ? toolCall : undefined;
  const fn = call && call.function !== undefined ? call.function : call;
  if (!isObject(fn) || typeof fn.name !== 'string' || !fn.name) {
    throw new Error('tool_call is missing a function name');
  }
  return [fn.name, fn.arguments];
}

/** Whether a value nests lists and objects more than `limit` deep, level by level. */
function nestedTooDeep(value: unknown, limit: number): boolean {
  let level: unknown[] = [value];
  for (let i = 0; i <= limit; i++) {
    const held = new Set(level.filter((item) => item !== null && typeof item === 'object') as object[]);
    if (held.size === 0) return false;
    level = [];
    for (const item of held) for (const inner of Object.values(item)) level.push(inner);
  }
  return true;
}

/** A parsed value with each float as a plain number. */
function plain(value: unknown): unknown {
  if (value instanceof PyFloat) return value.value;
  if (Array.isArray(value)) return value.map(plain);
  if (!isObject(value)) return value;
  // fromEntries defines own members, so a "__proto__" argument stays one.
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, plain(v)]));
}

/** The arguments, or why they cannot be read one way, in a few fixed words. */
function readArguments(raw: unknown): { args: unknown } | { problem: string } {
  const tooDeep = { problem: 'arguments are nested too deeply' };
  if (raw === undefined || raw === null) return { args: {} };
  if (typeof raw === 'object') return nestedTooDeep(raw, MAX_ARGUMENT_NESTING) ? tooDeep : { args: raw };
  if (typeof raw !== 'string') return { args: { _raw: pyRepr(raw) } };
  // Counted in the text, before it is parsed.
  if (nestingTooDeep(raw, MAX_ARGUMENT_NESTING)) return tooDeep;
  try {
    return {
      args: plain(parsePyJson(raw, { constants: true, uniqueMembers: true, maxIntDigits: PY_INT_MAX_DIGITS })),
    };
  } catch (error) {
    if (error instanceof PyRepeatedMember) return { problem: 'an argument is named twice' };
    // Python's str.strip: a byte order mark is not a blank.
    // eslint-disable-next-line no-control-regex
    if (/[^\t\n\v\f\r\x1c-\x1f \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/.test(raw)) {
      return { problem: 'arguments are not JSON' };
    }
    return { args: { _raw: raw } };
  }
}

/**
 * The name and the arguments a tool call gives its function (the `credential`
 * argument left out), or undefined when no function may run.
 *
 * @internal
 */
export function readToolCall(toolCall: unknown): { name: string; args: Obj } | undefined {
  try {
    const [name, raw] = parts(toolCall);
    const read = readArguments(raw);
    if (!('args' in read) || !isObject(read.args)) return undefined;
    const { credential: _credential, ...args } = read.args;
    return { name, args };
  } catch {
    return undefined;
  }
}

/**
 * Decide whether `credential` authorises `toolCall` (the OpenAI SDK's tool call
 * object). The model may leave an argument out: one that `resource` or `amount`
 * names and the call does not pass refuses the call.
 *
 * @example
 * ```ts
 * import { AgentIdentity, Guard, checkToolCall, policyFromObject } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * // The credential carries two signatures, so the pin names both keys.
 * const pin = { ed25519: await agent.signer.getPublicKeyMultikey(), mldsa: agent.signer.publicKeyMLDSAMultikey() };
 * const guard = new Guard(policyFromObject({
 *   version: 1,
 *   target: 'bookings',
 *   trust: { keys: { [agent.did]: pin } },
 *   rules: [{ did: agent.did, allow: [{ action: 'book_table', resource: '**' }] }],
 * }));
 * const toolCall = { function: { name: 'book_table', arguments: '{"city":"Oslo"}' } };
 * const credential = await agent.sign({
 *   intent: { action: 'book_table', target: 'bookings', resource: '{"city":"Oslo"}' },
 * });
 * console.log((await checkToolCall(guard, toolCall, credential)).allowed); // true
 * ```
 */
export async function checkToolCall(
  guard: Guard,
  toolCall: unknown,
  credential: unknown,
  options: CheckToolCallOptions = {},
): Promise<Decision> {
  if (!(guard instanceof Guard)) throw new TypeError('checkToolCall takes a Guard');
  let name = '';
  let raw: unknown = [];
  try {
    [name, raw] = parts(toolCall);
  } catch {
    // No function: refused below.
  }
  const read = readArguments(raw);
  const { resource, amount } = options;
  checkResource(resource, name);
  checkAmount(amount, name);
  const args = 'args' in read ? read.args : undefined;
  if (!isObject(args)) {
    const problem = 'problem' in read ? read.problem : 'arguments are not an object';
    return guard.check(credential, { action: name || '-', resource: '', transport: 'openai', resourceError: problem });
  }
  let value = '';
  let error: string | undefined;
  try {
    value = callResource(args, resource);
  } catch (thrown) {
    error = resourceProblem(thrown);
  }
  if (namesNoArgument(resource, Object.keys(args))) {
    // One credential must not cover calls with any arguments.
    value = '';
    error = `TemplateError: ${NAMES_NO_ARGUMENT}`;
  }
  return guard.check(credential, {
    action: name,
    resource: value,
    transport: 'openai',
    logArgs: argsDigest(args),
    resourceError: error,
    arguments: args,
    amount: callSpend(args, amount),
  });
}
