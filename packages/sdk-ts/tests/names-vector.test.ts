/**
 * The shared names, against the list every Vouch Protocol SDK is checked with:
 * test-vectors/names/names.json.
 *
 * For each TypeScript entry of the list: the name is there, in the place the
 * list says. A name the list leaves out on purpose is not there.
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

interface Entry {
  name: string;
  kind: 'option' | 'call' | 'type' | 'field' | 'constant';
  of?: string;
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
    expect(membersOf('VerifyOptions')?.has('trustedRoot')).toBe(true);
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
      } else if (entry.kind === 'call' && entry.of) {
        const methods = prototypeOf(entry.of);
        expect(methods, `${entry.of} is an exported class`).toBeDefined();
        expect(typeof methods![entry.name]).toBe('function');
      } else if (entry.kind === 'call') {
        expect(typeof VALUES[entry.name]).toBe('function');
      } else if (entry.kind === 'type') {
        expect(EXPORTS.has(entry.name), `${entry.name} is exported from the package`).toBe(true);
      } else if (entry.kind === 'constant') {
        expect(entry.name in VALUES).toBe(true);
      } else {
        throw new Error(`the list has a kind this test does not know: ${String(entry.kind)}`);
      }
    });
  }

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

  test('the identity chain check takes trustedRoot and the key map together', async () => {
    // They are two different things there, so the call is not refused for
    // having both; it goes on to check the credentials.
    const result = await sdk.verifyIdentityChain({}, {}, { trustedRoot: 'did:web:a.example', pinnedKeys: {} });
    expect(result.ok).toBe(false);
    expect(typeof result.reason).toBe('string');
  });
});
