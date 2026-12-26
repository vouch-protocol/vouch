/**
 * A2A Agent Card helpers: the card field, the card digest, the addresses a card
 * gives, and whether they belong to the agent that signs it. Mirrors
 * vouch/guard/_cards.py.
 */

import { createHash } from 'node:crypto';
import { isIPv4, isIPv6 } from 'node:net';

import { canonicalizeToString } from '../jcs';
import { pyKeys } from '../pycompat';

/** The additive field carrying the Vouch Credential on an Agent Card. */
export const VOUCH_CARD_FIELD = 'vouchCredential';

type Obj = Record<string, unknown>;

const isObject = (value: unknown): value is Obj => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (object: Obj, name: string): unknown =>
  Object.prototype.hasOwnProperty.call(object, name) ? object[name] : undefined;

/** `sha256:<hex>` of the card's JCS form, without its vouchCredential. */
export function cardDigest(card: Obj): string {
  const { [VOUCH_CARD_FIELD]: _credential, ...body } = card;
  return `sha256:${createHash('sha256').update(canonicalizeToString(body), 'utf8').digest('hex')}`;
}

/** Where an A2A 1.0 card lists its endpoints: it has no top-level `url`. */
const INTERFACE_FIELDS = ['supportedInterfaces', 'supported_interfaces'];

/** The url an Agent Card speaks for: its `url`, else that of its first interface. */
export function cardUrl(card: Obj): string | undefined {
  const url = own(card, 'url');
  if (typeof url === 'string' && url) return url;
  for (const field of INTERFACE_FIELDS) {
    const interfaces = own(card, field);
    if (Array.isArray(interfaces) && interfaces.length > 0) {
      const first: unknown = interfaces[0];
      const found = isObject(first) ? own(first, 'url') : undefined;
      return typeof found === 'string' && found ? found : undefined;
    }
  }
  return undefined;
}

/** What a card's credential binds to (its `intent.target`): its url, else its name. */
export function cardIdentity(card: Obj): string {
  const name = own(card, 'name');
  return cardUrl(card) ?? (typeof name === 'string' && name ? name : 'a2a:agent');
}

// -- the addresses a card gives ------------------------------------------------

type Path = readonly [Path, string | number] | null;

/** One address in a card. */
export class CardAddress {
  constructor(
    private readonly path: Path,
    /** What it says there: text, in a card that follows A2A. */
    readonly value: unknown,
    /** Whether A2A has callers read it: the card's `url` and its interfaces. */
    readonly called: boolean,
    /** `address`, or `list` (not a list of interfaces), or `tenant` (not one plain name). */
    readonly kind: 'address' | 'list' | 'tenant' = 'address',
  ) {}

  /** Where the card says it, such as `supportedInterfaces[0].url`. */
  place(): string {
    const steps: Array<string | number> = [];
    for (let path = this.path; path !== null; path = path[0]) steps.push(path[1]);
    let text = '';
    for (const step of steps.reverse()) {
      text += typeof step === 'number' ? `[${step}]` : text ? `.${step}` : step;
    }
    return text;
  }
}

const INTERFACE_LISTS = ['supportedinterfaces', 'additionalinterfaces'];

const TEXT = 'text';
const TEXTS = 'texts';
const ANY = 'any';
type Shape = typeof TEXT | typeof TEXTS | typeof ANY | Shapes | Objects;
type Shapes = Map<string, Shape>;
/** A list of objects, each one with these members. */
class Objects {
  constructor(readonly shapes: Shapes) {}
}

/** The shapes under each name as A2A writes it, and in snake_case too. */
function spellings(shapes: Record<string, Shape>): Shapes {
  const both = new Map(Object.entries(shapes));
  for (const [name, shape] of Object.entries(shapes)) {
    const snake = name.replace(/(?<=[a-z0-9])([A-Z])/g, '_$1').toLowerCase();
    if (!both.has(snake)) both.set(snake, shape);
  }
  return both;
}

const SKILL = spellings({
  description: TEXT,
  examples: TEXTS,
  id: TEXT,
  inputModes: TEXTS,
  name: TEXT,
  outputModes: TEXTS,
  security: ANY,
  securityRequirements: ANY,
  tags: TEXTS,
});
const EXTENSION: Shapes = new Map<string, Shape>([
  ['description', TEXT],
  ['params', ANY],
  ['uri', TEXT],
]);
const INTERFACE = spellings({ protocolBinding: TEXT, protocolVersion: TEXT, transport: TEXT });
/** The card itself, next to its url and its interfaces. */
const CARD = spellings({
  $schema: TEXT,
  '@context': ANY,
  authentication: ANY,
  capabilities: new Map<string, Shape>([['extensions', new Objects(EXTENSION)]]),
  defaultInputModes: TEXTS,
  defaultOutputModes: TEXTS,
  description: TEXT,
  documentationUrl: TEXT,
  iconUrl: TEXT,
  name: TEXT,
  preferredTransport: TEXT,
  protocolVersion: TEXT,
  // Who runs the agent: its name and its website.
  provider: new Map<string, Shape>([
    ['organization', TEXT],
    ['url', TEXT],
  ]),
  security: ANY,
  securityRequirements: ANY,
  securitySchemes: ANY,
  signatures: ANY,
  skills: new Objects(SKILL),
  version: TEXT,
});
CARD.set(VOUCH_CARD_FIELD, ANY);

// What Python's str.isspace and \s take.
const SPACE = '\\t\\n\\v\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
// Python's [a-z] under IGNORECASE also takes the dotted and the dotless i.
const AZ = 'a-z\\u0130\\u0131';
const STARTS_AS_ADDRESS = new RegExp(
  `^(?:(?:https?|wss?|grpcs?|dns|[i\\u0130\\u0131]pv4|[i\\u0130\\u0131]pv6):[^${SPACE}]|[${AZ}][${AZ}0-9+.-]*:[/\\\\]{2}|[/\\\\]{2})`,
  'iu',
);
const HOST_AND_PORT = new RegExp(
  `^(?:[${AZ}][${AZ}0-9+.-]*:)?(?:[^${SPACE}/\\\\?#@]*@)?` +
    `(?<host>\\[[^${SPACE}\\]]+\\]|localhost|(?:0x[0-9a-f]*|[0-9]+)(?:\\.(?:0x[0-9a-f]*|[0-9]+)){0,3}` +
    `|(?:[^${SPACE}/\\\\?#@:\\[\\].\\u3002]+[.\\u3002])+(?:[\\p{L}\\p{Nl}\\p{No}]{2,}|xn--[${AZ}0-9-]+)[.\\u3002]?)` +
    `:[0-9]{1,5}(?:[/\\\\?#][^${SPACE}]*)?$`,
  'iu',
);
const NUMBERS = /^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}$/i;
const NAMES_AN_ADDRESS =
  /(?:^|[^A-Za-z]|(?<=[a-z0-9])(?=[A-Z])|(?=[A-Z][a-z]))(?:[uU][rR][iIlL\u0130\u0131]|[eE][nN][dD][pP][oO][iI\u0130\u0131][nN][tT])[sS\u017f]?(?=\n?$)/;
const TENANT = /^[A-Za-z0-9._~!$&'()*+,=-]+$/;
const ANY_SPACE = new RegExp(`[${SPACE}]`);
const BLANK = new RegExp(`^[${SPACE}\\p{Cc}\\p{Cf}\\p{Zs}\\p{Zl}\\p{Zp}]$`, 'u');

/** A member's name as the loosest reader takes it. */
function folded(name: string): string {
  return name.toLowerCase().toUpperCase().toLowerCase().replace(/[_-]/g, '');
}

/** Every address in the card where the agent may be called. */
export function cardAddresses(card: Obj): CardAddress[] {
  const found: CardAddress[] = [];
  for (const name of pyKeys(card)) {
    const value = card[name];
    if (value === undefined) continue;
    const member = folded(name);
    const place: Path = [null, name];
    if (member === 'url') {
      if (value !== null && value !== '') found.push(new CardAddress(place, value, true));
    } else if (INTERFACE_LISTS.includes(member)) {
      if (Array.isArray(value)) value.forEach((entry, index) => addInterface(found, [place, index], entry));
      else if (value !== null) found.push(new CardAddress(place, value, true, 'list'));
    } else {
      addMember(found, null, name, value, CARD);
    }
  }
  return found;
}

function addInterface(found: CardAddress[], place: Path, entry: unknown): void {
  let named = false;
  const object = isObject(entry) ? entry : {};
  for (const name of pyKeys(object)) {
    const value = object[name];
    if (value === undefined) continue;
    const member = folded(name);
    if (member === 'url') {
      named = true;
      found.push(new CardAddress([place, name], value, true));
    } else if (member === 'tenant') {
      // A client writes it into the path of the address it calls.
      if (!isPlainTenant(value)) found.push(new CardAddress([place, name], value, true, 'tenant'));
    } else {
      addMember(found, place, name, value, INTERFACE);
    }
  }
  if (!named) found.push(new CardAddress([place, 'url'], null, true));
}

function isPlainTenant(value: unknown): boolean {
  if (value === null || value === '') return true;
  return typeof value === 'string' && TENANT.test(value) && !/^\.+$/.test(value);
}

/** The addresses in the member `name` of an object A2A defines. */
function addMember(found: CardAddress[], within: Path, name: string, value: unknown, shapes: Shapes): void {
  const shape = shapes.get(name);
  const place: Path = [within, name];
  if (shape instanceof Map) {
    if (isObject(value)) {
      for (const inner of pyKeys(value)) {
        if (value[inner] !== undefined) addMember(found, place, inner, value[inner], shape);
      }
      return;
    }
  } else if (shape instanceof Objects) {
    if (Array.isArray(value)) {
      value.forEach((entry: unknown, index) => {
        if (!isObject(entry)) return addOthers(found, [place, index], name, entry);
        for (const inner of pyKeys(entry)) {
          if (entry[inner] !== undefined) addMember(found, [place, index], inner, entry[inner], shape.shapes);
        }
      });
      return;
    }
  } else if (holds(shape, value)) {
    return;
  }
  addOthers(found, place, name, value);
}

function holds(shape: Shape | undefined, value: unknown): boolean {
  if (shape === ANY) return true;
  if (shape === TEXT) return typeof value === 'string';
  if (shape === TEXTS) return Array.isArray(value) && value.every((v) => typeof v === 'string');
  return false;
}

/** The addresses under a member A2A does not define, at any depth. */
function addOthers(found: CardAddress[], place: Path, name: string, value: unknown): void {
  // A list of its own, so a deeply nested card cannot use up the call stack.
  const stack: Array<[Path, string, unknown]> = [[place, name, value]];
  while (stack.length > 0) {
    const [at, called, node] = stack.pop()!;
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) stack.push([[at, i], called, node[i]]);
    } else if (isObject(node)) {
      const keys = pyKeys(node);
      for (let i = keys.length - 1; i >= 0; i--) stack.push([[at, keys[i]], keys[i], node[keys[i]]]);
    } else if (typeof node === 'string' && isAddress(called, node)) {
      found.push(new CardAddress(at, node, false));
    }
  }
}

/** Whether text in a member A2A does not define is an address. */
function isAddress(name: string, value: string): boolean {
  const text = trimmed(value.normalize('NFKC').replace(/\p{Cf}/gu, ''));
  if (!text) return false;
  if (STARTS_AS_ADDRESS.test(text)) return true;
  const space = text.search(ANY_SPACE);
  const alone = space < 0;
  const match = HOST_AND_PORT.exec(alone ? text : text.slice(0, space));
  if (match !== null) {
    const host = match.groups!.host;
    if (!NUMBERS.test(host)) return true;
    // Numbers in prose or a time are no address: a reader takes them only alone.
    if (alone && ipv4Number(host) !== undefined) return true;
  }
  return alone && NAMES_AN_ADDRESS.test(name);
}

/** The IPv4 address numbers stand for, as `inet_aton` reads them, outside 0.0.0.0/8. */
function ipv4Number(host: string): number | undefined {
  const parts = host.split('.');
  const numbers: number[] = [];
  for (const part of parts) {
    let digits = part;
    let base = 10;
    if (part.slice(0, 2).toLowerCase() === '0x') {
      digits = part.slice(2) || '0';
      base = 16;
    } else if (part.length > 1 && part.startsWith('0')) {
      digits = part.slice(1);
      base = 8;
    }
    const allowed = base === 16 ? /^[0-9a-fA-F]+$/ : base === 8 ? /^[0-7]+$/ : /^[0-9]+$/;
    if (digits.length > 12 || !allowed.test(digits)) return undefined;
    numbers.push(parseInt(digits, base));
  }
  const last = numbers[numbers.length - 1];
  if (numbers.slice(0, -1).some((n) => n > 255) || last >= 256 ** (5 - parts.length)) return undefined;
  const value = numbers.slice(0, -1).reduce((sum, n, i) => sum + n * 2 ** (24 - 8 * i), last);
  return value >= 2 ** 24 ? value : undefined;
}

/** The text without what the loosest URL reader drops. */
function trimmed(value: string): string {
  const text = value.replace(/[\t\r\n]/g, '');
  let start = 0;
  let end = text.length;
  while (start < end && BLANK.test(text[start])) start++;
  while (end > start && BLANK.test(text[end - 1])) end--;
  return text.slice(start, end);
}

const PLAIN =
  /^(?:([Hh][Tt][Tt][Pp][Ss]?):\/\/)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(?::([1-9][0-9]{0,4}))?(\/[!"$-[\]-~]*)?$/;

/** Whether every reader takes `value` for the same https address (http on this computer). */
export function isPlainAddress(value: unknown): value is string {
  const parts = typeof value === 'string' ? PLAIN.exec(value) : null;
  if (parts === null || parts[0] !== value) return false;
  const [, scheme, host, port, rest] = parts;
  if ((port && Number(port) > 65535) || !isPlainHost(host)) return false;
  if (scheme === undefined) return isLoopback(host) && port !== undefined && rest === undefined;
  return scheme.toLowerCase() === 'https' || isLoopback(host);
}

function isPlainHost(host: string): boolean {
  if (host.startsWith('[')) return isIPv6(host.slice(1, -1));
  const labels = host.split('.');
  if (host.length > 253 || !labels.every((label) => label.length > 0 && label.length < 64)) return false;
  if (!/^(?:[0-9]+|0[xX][0-9A-Fa-f]*)$/.test(labels[labels.length - 1])) return true;
  // Numbers: some readers take 127.1 or 0x7f.1 for 127.0.0.1.
  return isIPv4(host);
}

function isLoopback(host: string): boolean {
  if (host.toLowerCase() === 'localhost') return true;
  const bare = host.replace(/^\[+|\]+$/g, '');
  if (isIPv4(bare)) return bare.startsWith('127.');
  if (!isIPv6(bare)) return false;
  return new URL(`http://[${bare}]`).hostname === '[::1]';
}

/** A plain address that starts with `https://`: the only kind a did:web speaks for. */
export function isHttpsAddress(value: unknown): boolean {
  return isPlainAddress(value) && value.slice(0, 8).toLowerCase() === 'https://';
}

/** The first thing callers read that is not a plain address. */
export function unreadableAddress(addresses: CardAddress[]): CardAddress | undefined {
  return addresses.find((a) => a.called && (a.kind !== 'address' || !isPlainAddress(a.value)));
}

/** The first address that does not belong to `signer`, by its did:web or by every grant. */
export function foreignAddress(addresses: CardAddress[], signer: unknown, grants: unknown[] = []): CardAddress | undefined {
  return addresses.find(
    (a) => !issuerOwnsUrl(signer, a.value) && !(grants.length > 0 && grants.every((g) => grantCovers(g, a.value))),
  );
}

/** A grant that names no target covers what the grant before it does. */
function grantCovers(intent: unknown, url: unknown): boolean {
  if (!isObject(intent) || typeof url !== 'string') return false;
  if (!Object.prototype.hasOwnProperty.call(intent, 'target')) return true;
  const target = intent.target;
  return Array.isArray(target) ? target.includes(url) : url === target;
}

// -- what a did:web speaks for -------------------------------------------------

/** Python's `unquote`: each run of %XX read as UTF-8, a broken escape left as it is. */
function unquote(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => Buffer.from(run.replace(/%/g, ''), 'hex').toString('utf8'));
}

/** ASCII letters, digits, `.`, `_`, `~` and `-`, and not dots alone. */
function isPlainName(segment: string): boolean {
  return /^[A-Za-z0-9._~-]+$/.test(segment) && !/^\.+$/.test(segment);
}

function didWebParts(did: unknown): [string, string[]] | undefined {
  if (typeof did !== 'string' || !did.startsWith('did:web:')) return undefined;
  const [host, ...path] = did.slice('did:web:'.length).split(':');
  if (!host) return undefined;
  const segments = path.map(unquote);
  return segments.every(isPlainName) ? [host, segments] : undefined;
}

function urlDidParts(url: unknown): [string, string[]] | undefined {
  if (!isHttpsAddress(url)) return undefined;
  const [, , name, port, rest] = PLAIN.exec(url as string)!;
  let host = name.replace(/^\[|\]$/g, '').toLowerCase();
  if (port && Number(port) !== 443) host = `${host}%3A${Number(port)}`;
  const segments = (rest ?? '').split('?')[0].split('/').slice(1).map(unquote);
  if (segments.length > 0 && segments[segments.length - 1] === '') segments.pop();
  return [host, segments];
}

/** True when the did:web `issuer` speaks for the https `url`. */
export function issuerOwnsUrl(issuer: unknown, url: unknown): boolean {
  const did = didWebParts(issuer);
  const where = urlDidParts(url);
  if (did === undefined || where === undefined || did[0] !== where[0]) return false;
  const [didPath, urlPath] = [did[1], where[1]];
  if (didPath.length === 0) return true;
  return didPath.every((segment, i) => urlPath[i] === segment) && urlPath.every(isPlainName);
}
