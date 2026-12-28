/**
 * The shared names, against the list every Vouch Protocol SDK is checked with:
 * test-vectors/names/names.json.
 *
 * For each TypeScript entry of the list: the name is there, in the place the
 * list says, and so is the earlier name beside it. A name the list leaves out
 * on purpose is not there. The texts for "both given" are the list's own.
 *
 * Options and types have no form at run time, so they are read from the
 * source: what `src/index.ts` exports, and the members each interface
 * declares.
 */

import * as fs from 'fs';
import * as path from 'path';

import * as ts from 'typescript';
import { describe, expect, test } from 'vitest';

import * as sdk from '../src';
import { SidecarClient, Verifier, generateDidKeyIdentity, verify } from '../src';

interface Entry {
  name: string;
  kind: 'option' | 'call' | 'type' | 'field' | 'constant';
  of?: string;
  old?: string;
  already?: boolean;
  note?: string;
}

interface Row {
  row: number;
  shared: string;
  typescript?: Entry[];
}

const ROOT = path.join(__dirname, '..');
const SRC = path.join(ROOT, 'src');
const VECTOR = JSON.parse(
  fs.readFileSync(path.join(ROOT, '..', '..', 'test-vectors', 'names', 'names.json'), 'utf8')
) as {
  version: string;
  bothGiven: Record<string, string>;
  linked: Row[];
  notAdded: Record<string, Array<{ name: string }>>;
};

function parse(file: string): ts.SourceFile {
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.ES2022, true);
}

/** Where a name exported from `src/index.ts` comes from: the file, and its name there. */
interface Origin {
  file: string;
  local: string;
}

/** The file a module path of `src/index.ts` names. */
function moduleFile(specifier: string): string {
  const base = path.join(SRC, specifier);
  return fs.existsSync(`${base}.ts`) ? `${base}.ts` : path.join(base, 'index.ts');
}

/** Every name `src/index.ts` exports by name, types included. */
function indexExports(): Map<string, Origin> {
  const names = new Map<string, Origin>();
  for (const statement of parse(path.join(SRC, 'index.ts')).statements) {
    if (
      ts.isExportDeclaration(statement) &&
      statement.exportClause &&
      ts.isNamedExports(statement.exportClause) &&
      statement.moduleSpecifier &&
      ts.isStringLiteral(statement.moduleSpecifier)
    ) {
      const file = moduleFile(statement.moduleSpecifier.text);
      for (const element of statement.exportClause.elements) {
        names.set(element.name.text, { file, local: (element.propertyName ?? element.name).text });
      }
    }
  }
  return names;
}

/**
 * The members of an interface the package exports, read from the file it is
 * declared in. Undefined when the package exports no interface of that name.
 */
function membersOf(name: string): Set<string> | undefined {
  const origin = EXPORTS.get(name);
  if (!origin) return undefined;
  for (const statement of parse(origin.file).statements) {
    if (!ts.isInterfaceDeclaration(statement) || statement.name.text !== origin.local) continue;
    const members = new Set<string>();
    for (const member of statement.members) {
      if (member.name && (ts.isIdentifier(member.name) || ts.isStringLiteral(member.name))) {
        members.add(member.name.text);
      }
    }
    return members;
  }
  return undefined;
}

const EXPORTS = indexExports();
const VALUES = sdk as unknown as Record<string, unknown>;
const ENTRIES = VECTOR.linked.flatMap((row) => (row.typescript ?? []).map((entry) => ({ row, entry })));

/** The methods of an exported class, or undefined when `name` is no class. */
function prototypeOf(name: string): Record<string, unknown> | undefined {
  const value = VALUES[name];
  return typeof value === 'function' ? (value.prototype as Record<string, unknown>) : undefined;
}

describe('the names list (test-vectors/names/names.json)', () => {
  test('is the version this test reads, and lists TypeScript names', () => {
    expect(VECTOR.version).toBe('1.0');
    expect(ENTRIES.length).toBeGreaterThanOrEqual(20);
    // The source was read: the names below are checked against something.
    expect(EXPORTS.size).toBeGreaterThan(300);
    expect(membersOf('VerifyOptions')?.has('trustedRoots')).toBe(true);
    expect(membersOf('NoSuchInterface')).toBeUndefined();
  });

  for (const { row, entry } of ENTRIES) {
    const where = entry.of ? `${entry.of}.${entry.name}` : entry.name;
    test(`row ${row.row}, ${entry.kind} ${where}`, () => {
      if (entry.kind === 'option' || entry.kind === 'field') {
        expect(entry.of, 'the list names where an option or field is').toBeTruthy();
        const members = membersOf(entry.of!);
        expect(members, `${entry.of} is an interface the package exports`).toBeDefined();
        expect(members!.has(entry.name), `${entry.of} has ${entry.name}`).toBe(true);
        if (entry.old) expect(members!.has(entry.old), `${entry.of} still has ${entry.old}`).toBe(true);
      } else if (entry.kind === 'call' && entry.of) {
        const methods = prototypeOf(entry.of);
        expect(methods, `${entry.of} is an exported class`).toBeDefined();
        expect(typeof methods![entry.name]).toBe('function');
        if (entry.old) expect(typeof methods![entry.old], `${entry.of} still has ${entry.old}`).toBe('function');
      } else if (entry.kind === 'call') {
        expect(typeof VALUES[entry.name]).toBe('function');
        // A function with two names is one function, so both give the same answer.
        if (entry.old) expect(VALUES[entry.name], `${entry.old} is the same function`).toBe(VALUES[entry.old]);
      } else if (entry.kind === 'type') {
        expect(EXPORTS.has(entry.name), `${entry.name} is exported from the package`).toBe(true);
        if (entry.old) expect(EXPORTS.has(entry.old), `${entry.old} is still exported`).toBe(true);
      } else if (entry.kind === 'constant') {
        expect(entry.name in VALUES).toBe(true);
      } else {
        throw new Error(`the list has a kind this test does not know: ${String(entry.kind)}`);
      }
    });
  }

  test('an entry marked as already there names no earlier spelling', () => {
    const already = ENTRIES.filter(({ entry }) => entry.already);
    expect(already.length).toBeGreaterThan(5);
    for (const { entry } of already) expect(entry.old, `${entry.name} has no earlier name`).toBeUndefined();
  });

  test('the names left out on purpose are not there', () => {
    const left = VECTOR.notAdded.typescript ?? [];
    expect(left.map((n) => n.name)).toContain('verifyDual');
    for (const { name } of left) {
      expect(name in VALUES, `${name} is not exported`).toBe(false);
      expect(EXPORTS.has(name), `${name} is not exported as a type`).toBe(false);
    }
  });

  test('VERSION is the version in package.json', () => {
    const entry = ENTRIES.find(({ entry: e }) => e.name === 'VERSION');
    expect(entry?.entry.note).toBe('equal to the version in package.json');
    expect(sdk.VERSION).toBe(JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version);
  });
});

describe('both names given: the texts of the names list', () => {
  /** The list writes the trusted root in Python's spelling; each language uses its own. */
  const trustedRootText = VECTOR.bothGiven.trustedRoot
    .replace('trusted_roots', 'trustedRoots')
    .replace('trusted_root', 'trustedRoot');
  const otherText = (made: string, old: string): string =>
    VECTOR.bothGiven.other.replace('<new>', made).replace('<old>', old);

  test('the list says how TypeScript refuses', () => {
    expect(VECTOR.bothGiven.typescript).toBe('TypeError (async calls reject)');
    expect(trustedRootText).toBe('name the trusted root once, as trustedRoot or trustedRoots, not both');
  });

  test('the trusted root, in verify and on a Verifier', async () => {
    const me = await generateDidKeyIdentity();
    await expect(verify({}, undefined, { trustedRoot: me.did, trustedRoots: [me.did] })).rejects.toThrow(
      new TypeError(trustedRootText)
    );
    expect(() => new Verifier({ trustedRoot: me.did, trustedRoots: {} })).toThrow(new TypeError(trustedRootText));
    await expect(sdk.verifyDelegatedChain([], { trustedRoot: me.did, trustedRoots: {} })).rejects.toThrow(
      new TypeError(trustedRootText)
    );
  });

  test('every other pair', async () => {
    await expect(
      sdk.verifyIdentityChain({}, {}, { trustedRoot: 'did:web:a.example', pinnedKeys: {}, trustedRoots: {} })
    ).rejects.toThrow(new TypeError(otherText('pinnedKeys', 'trustedRoots')));
    const client = new SidecarClient({ url: 'http://127.0.0.1:9', token: 'tok' });
    await expect(client.sign({ action: 'read' }, { postQuantum: true, hybrid: true })).rejects.toThrow(
      new TypeError(otherText('postQuantum', 'hybrid'))
    );
    expect(() => new SidecarClient({ token: 'tok', timeoutSeconds: 1, timeout: 1000 })).toThrow(
      new TypeError(otherText('timeoutSeconds', 'timeout'))
    );
    const signer = { sign: async () => ({}) as never };
    expect(() => sdk.signAiSdkTools({}, { signer, parentCredential: {}, parent: {} })).toThrow(
      new TypeError(otherText('parentCredential', 'parent'))
    );
  });

  test('the identity chain check takes trustedRoot and the key map together', async () => {
    // The list says so: they are two different things there. The call is not
    // refused for the two names; it goes on to check the credentials.
    expect(VECTOR.bothGiven.identityChain).toContain('giving both is accepted there');
    const result = await sdk.verifyIdentityChain({}, {}, { trustedRoot: 'did:web:a.example', trustedRoots: {} });
    expect(result.ok).toBe(false);
    expect(typeof result.reason).toBe('string');
  });
});
