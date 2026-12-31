/**
 * Every `@example` in the SDK's doc comments runs, exactly as written.
 *
 * The examples are what the TypeScript API reference on the website shows
 * (TypeDoc renders them). Each fenced block after an `@example` tag is copied
 * into its own module under tests/.doc-examples, with the package import
 * pointed at this source tree, and run. An example that throws fails here.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

import { describe, expect, test, vi } from 'vitest';

import { withRealDefaults } from './pq-defaults-helper';


const ROOT = path.resolve(__dirname, '..');
const SRC = path.join(ROOT, 'src');
const OUT = path.join(__dirname, '.doc-examples');
const PACKAGE = '@vouch-protocol-official/sdk';

interface DocExample {
  file: string;
  line: number;
  code: string;
}

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sourceFiles(full));
    else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) out.push(full);
  }
  return out.sort();
}

/** The fenced code after each @example tag in each doc comment. */
function docExamples(): DocExample[] {
  const found: DocExample[] = [];
  for (const file of sourceFiles(SRC)) {
    const text = fs.readFileSync(file, 'utf8');
    for (const block of text.matchAll(/\/\*\*([\s\S]*?)\*\//g)) {
      const body = block[1]
        .split('\n')
        .map((line) => line.replace(/^\s*\* ?/, ''))
        .join('\n');
      const startLine = text.slice(0, block.index).split('\n').length;
      for (const ex of body.matchAll(/@example\s*\n```(?:ts|typescript)\n([\s\S]*?)\n```/g)) {
        found.push({ file: path.relative(ROOT, file), line: startLine, code: ex[1] });
      }
    }
  }
  return found;
}

/**
 * An example line `console.log(x); // true` (or `// false`) says what it
 * prints: the module checks that it prints exactly that.
 */
const PRINTS = /^(\s*)console\.log\((.+)\);\s*\/\/\s*(true|false)\s*$/;

/** The check a line that says what it prints runs, in each module. */
const SAYS = [
  'function __prints(value: unknown, said: string, line: string): void {',
  '  console.log(value);',
  '  if (String(value) !== said) throw new Error(`the example says ${said}, and it prints ${String(value)}: ${line}`);',
  '}',
].join('\n');

/** The line, with its printed value checked when it says what it prints. */
function saysWhatItPrints(line: string): string {
  const found = PRINTS.exec(line);
  if (!found) return line;
  const [, indent, value, said] = found;
  return `${indent}__prints((${value}), '${said}', ${JSON.stringify(line.trim())});`;
}

/** A module that runs one example: its imports at the top, the rest in run(). */
function moduleFor(example: DocExample, modulePath: string): string {
  const index = path.relative(path.dirname(modulePath), path.join(SRC, 'index')).split(path.sep).join('/');
  const imports: string[] = [];
  const body: string[] = [];
  for (const line of example.code.split('\n')) {
    if (/^import\s/.test(line)) imports.push(line.replace(`'${PACKAGE}'`, `'${index}'`));
    else body.push(saysWhatItPrints(line));
  }
  return `${imports.join('\n')}\n\n${SAYS}\n\nexport async function run(): Promise<void> {\n${body.join('\n')}\n}\n`;
}

const examples = docExamples();

describe('doc comment examples', () => {
  test('the main entry points carry examples', () => {
    expect(examples.length).toBeGreaterThanOrEqual(18);
  });

  test.each(examples.map((e) => [`${e.file}:${e.line}`, e] as const))('%s runs', async (_name, example) => {
    fs.mkdirSync(OUT, { recursive: true });
    const modulePath = path.join(OUT, `${example.file.replace(/[^A-Za-z0-9]+/g, '_')}_${example.line}.ts`);
    fs.writeFileSync(modulePath, moduleFor(example, modulePath));
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      const mod = (await import(modulePath)) as { run: () => Promise<void> };
      // Every example runs with the package's real post-quantum defaults, as a reader's code would.
      await withRealDefaults(() => mod.run());
    } finally {
      log.mockRestore();
    }
  });
});
